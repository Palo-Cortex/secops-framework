"""Render one case verdict to the War Room and build its execution row.

Runs inside SOC Case Analysis Phase, after the AI task, once per case. Two jobs:
the operator-facing entry, and the dataset row that carries the verdict.

The row has to be built here rather than in SOCFWBuildCasePayload, because that
runs before the analysis and can only describe what was sent, never what was
concluded.

War Room rendering facts this relies on: markdown and emoji render, HTML does
not, whitespace is preserved in a monospace face so columns align, and an entry
past roughly 25-30 lines trips the truncation warning. The story array is the
part analysts read, so it gets the line budget and everything else is kept tight.
"""

import json
import re

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

VERDICT_MARK = {
    'malicious': '🔴',
    'suspicious': '🟠',
    'benign': '🟢',
    'inconclusive': '⚪',
}

CONFIDENCE_MARK = {'high': '●●●', 'medium': '●●○', 'low': '●○○'}

# Past this the entry trips XSIAM's Partial View truncation.
MAX_STORY_LINES = 12


VERDICT_TAG = 'socfw-case-verdict'
SUPERSEDED_TAG = 'socfw-superseded'
# Posted by SOCFWAssessmentDecisions while the case held one issue. The first
# case verdict supersedes it like an earlier verdict.
ISSUE_NOTE_TAG = 'socfw-case-issue-assessment'
# The response plans are written as their own entry after the verdict. The case
# War Room shows about thirty rows of an entry and replaces the rest with
# "Partial View: Too many rows", which on a full verdict hid the eradication and
# recovery plans.
PLAN_TAG = 'socfw-case-response-plan'
ENTRY_LINE_BUDGET = 26


def api(uri, body):
    """POST to the XSOAR API from inside a playbook via the Core REST API.

    core-api-post does not raise on a failed call, so a write that never landed
    used to return success. Every caller now gets the response and can tell.
    """
    res = demisto.executeCommand('core-api-post',
                                 {'uri': uri, 'body': json.dumps(body)})
    entry = res[0] if isinstance(res, list) and res else res
    if isinstance(entry, dict) and entry.get('Type') == entryTypes['error']:
        raise DemistoException(str(entry.get('Contents'))[:200])
    return res


def is_verdict(entry: dict, case_id: str) -> bool:
    """Whether a War Room entry is a verdict this script wrote for the case.

    Tagged since verdicts were tagged; before that, untagged and recognised by
    the header every verdict opens with, so the verdicts already on a case are
    superseded too.
    """
    tags = entry.get('tags') or []
    if VERDICT_TAG in tags or ISSUE_NOTE_TAG in tags:
        return True
    return f'**CASE {case_id}** —' in str(entry.get('contents') or '')


def plan_header(case_id: str) -> str:
    """What every response plan entry opens with, after the verdict's mark."""
    return f'**CASE {case_id} \u00b7 RESPONSE PLAN**'


def is_plan(entry: dict, case_id: str) -> bool:
    """True for a response plan entry, by tag or, if the tag never landed, by its header."""
    if PLAN_TAG in (entry.get('tags') or []):
        return True
    return plan_header(case_id) in str(entry.get('contents') or '')


def supersede_prior(case_id: str) -> int:
    """Mark earlier verdict entries on this case as superseded.

    Entries cannot be deleted - the delete endpoints return 303 - so the current
    verdict is made findable by tag instead. Without this a re-analysed case
    accumulates verdicts with no indication which one is live.
    """
    # INCIDENT-<id> is where the case War Room's entries are: on deathstar
    # (23 Nov) it held the verdicts while the bare id read back no entries.
    bare = str(case_id).replace('INCIDENT-', '', 1)
    tagged = 0
    try:
        # No paging arguments: page is ignored and pageSize silently caps the read.
        res = api(f'/xsoar/public/v1/investigation/INCIDENT-{bare}', {})
        if isinstance(res, list):
            res = res[0] if res else {}
        entries = demisto.get(res, 'Contents.response.entries') or \
            demisto.get(res, 'response.entries') or []
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: could not read prior entries: {e}')
        return tagged
    for e in entries:
        tags = e.get('tags') or []
        # A verdict's plan entries are retired with it and are not verdicts
        # themselves, so they keep their own tag and are left out of the count.
        plan = is_plan(e, bare)
        if not (plan or is_verdict(e, bare)) or SUPERSEDED_TAG in tags:
            continue
        own = PLAN_TAG if plan else VERDICT_TAG
        try:
            # The tags endpoint replaces the entry's tags, so send them all.
            api('/xsoar/public/v1/entry/tags',
                {'id': e.get('id'), 'investigationId': f'INCIDENT-{bare}',
                 'tags': [x for x in tags if x != own] + [own, SUPERSEDED_TAG]})
            tagged += 0 if plan else 1
        except Exception as err:
            # Counted only when the tag landed, so the run row's
            # prior_verdicts_superseded is what actually happened.
            demisto.debug(f'SOCFWCaseVerdictReport: could not tag entry {e.get("id")}: {err}')
    return tagged


# Where the case-scoped analysis contract lives on the case, and the leaf that
# commits it. analysed_at is written last and alone: readers gate on it, so a
# run that dies part way through leaves a contract that reads as absent rather
# than as a half-populated verdict.
CONTRACT_ROOT = 'SOCFramework.Analysis.AI'
BARRIER_LEAF = 'analysed_at'


def clear_case_contract(case_id):
    """Remove the whole contract subtree from the case before rewriting it.

    setParentIncidentContext APPENDS on every repeat write and ignores
    append=false - two writes leave ["first","second"] and a reader resolves the
    oldest. Measured on the tenant: append=false is accepted and silently does
    nothing, and individual leaves accumulate the same way, so clearing the
    subtree is the only route that leaves exactly one value.

    Runs IN the case investigation. !Set there returns a nil pointer panic,
    which is why the write goes up from a member issue - but DeleteContext runs
    there fine. That asymmetry is why the clear went missing.
    """
    try:
        api('/xsoar/public/v1/entry/execute/sync',
            {'investigationId': f'INCIDENT-{case_id}',
             'data': f'!DeleteContext key={CONTRACT_ROOT}'})
        return True, ''
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: case contract clear failed: {e}')
        return False, str(e)[:80]


def load_analysis_contract():
    """Return the analysis write targets declared by SOCFrameworkPhaseContract_V3.

    The field list is not this script's to choose. Hard-coding it creates a
    second definition of the analysis contract that drifts the first time the
    schema changes; reading it means a new field propagates by re-emitting the
    List, with no code change here.
    """
    try:
        raw = demisto.executeCommand('getList',
                                     {'listName': 'SOCFrameworkPhaseContract_V3'})
        if isinstance(raw, list):
            raw = raw[0] if raw else {}
        contents = raw.get('Contents')
        d = json.loads(contents) if isinstance(contents, str) else contents
        return (d.get('writes_by_phase') or {}).get('analysis') or []
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: phase contract unreadable: {e}')
        return []


def write_case_contract(case_id, ai, case, payload):
    """Write the case-scoped analysis contract to the case context.

    Seeded from the phase contract so every declared target exists with its typed
    init value. That preserves the absent / at-init / populated distinction:
    Containment can tell "analysis never ran" from "analysis ran and found
    nothing", which a sparse dict would collapse.

    The prompt produces the AI targets, including the scope and the three
    plans. The rest are deterministic case facts, and Containment reads two of
    them - case_score and case_host_count - so a contract built from AI output
    alone would hand it empties.
    """
    spec = load_analysis_contract()
    if not spec:
        return False, 'phase contract unavailable'

    # Deterministic targets, from the case record rather than the model.
    deterministic = {
        'Analysis.case_issue_count': case.get('IssueCount'),
        'Analysis.case_host_count': len(payload.get('hosts') or []),
        'Analysis.case_user_count': payload.get('user_count'),
        'Analysis.case_score': payload.get('predicted_score'),
        'Analysis.global_hash_prevalence_count': len(payload.get('file_hashes') or []),
    }

    contract = {}
    populated = 0
    for w in spec:
        target = w.get('target') or ''
        leaf = target.split('.', 1)[1] if '.' in target else target
        value = w.get('init')
        if target in deterministic and deterministic[target] is not None:
            value = deterministic[target]
            populated += 1
        elif leaf in ai and ai.get(leaf) not in (None, ''):
            value = ai.get(leaf)
            populated += 1
        contract[leaf] = value

    contract['analysed_by'] = 'ai'

    # The contract describes its own coverage. max_analyses caps re-analysis at
    # 2, so a case that keeps attracting issues gets a verdict over the issue
    # set it actually saw and then stops being revisited - correctly, since
    # re-reasoning on volume alone is not worth the spend. That is only honest
    # if the contract says what it covered: a reader comparing these against the
    # case's current alert_count can tell a current verdict from one that covers
    # half the case. Without them a stale verdict and a fresh one are
    # indistinguishable, which matters more now every field is individually
    # bindable and therefore reads as authoritative.
    coverage = case.get('ContractCoverage') or {}
    contract['analysed_issue_count'] = case.get('IssueCount')
    contract['analysed_covered_issues'] = coverage.get('covered_issues')
    contract['analysed_total_issues'] = coverage.get('total_issues')

    # Framework-derived, not model output, and deliberately not a merge. Cases
    # opened from one batch of issues can be a single intrusion split across
    # several records, and the platform groups issues into cases but never cases
    # into cases - so nothing on the tenant will ever reconcile them. Surfaced on
    # the case for an analyst to decide, on the same principle that dedup marks
    # duplicates rather than self-closing them: marking is recoverable, merging
    # is not.
    siblings = [str(s) for s in (case.get('Siblings') or [])]
    if siblings:
        contract['sibling_cases'] = siblings
        contract['sibling_review'] = 'suggested'

    # Shadow: the AI verdict lands under Analysis.AI on the case, not bare
    # Analysis. There is no deterministic case producer to compare against yet,
    # so writing to Analysis would make the first AI output authoritative by
    # default. Promoting it to Analysis is not this script's decision.
    # Written from a member issue with setParentIncidentContext, not from the
    # case. Executing !Set inside a case investigation returns a nil pointer
    # panic, so the case is reached upward from one of its issues instead.
    issue = member_issue(case_id, payload)
    if not issue:
        return False, 'no member issue to write from'

    cleared, clear_err = clear_case_contract(case_id)
    if not cleared:
        # Writing on top of an uncleared subtree reinstates the accumulation
        # this whole path exists to remove, so stop rather than append.
        return False, f'clear failed, write skipped: {clear_err}'

    # The barrier rides last in the same write. Leaves land in order inside
    # SOCFWCaseContractWrite, so a reader that sees analysed_at has every data
    # leaf before it. Fail absent, never fail plausible.
    contract[BARRIER_LEAF] = datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')

    ok, note = write_contract(issue, contract)
    if not ok:
        return False, note
    return True, (f'{populated}/{len(spec)} targets populated, '
                  f'{len(contract)} leaves written, barrier set')


def write_contract(issue, contract):
    """Write every leaf in one execution, from a member issue.

    One execute/sync call runs SOCFWCaseContractWrite inside the issue, and that
    script makes the thirty-odd setParentIncidentContext calls in-process. The
    old loop made one HTTP round trip per leaf from here, and with a real
    verdict to write that pushed the whole report past the platform's
    five-minute script limit - which is how a case with a good answer in the
    aiTask entry ended up on the ledger as no_output.
    """
    blob = json.dumps(contract, separators=(',', ':'))
    # The blob rides a command line inside backticks; a backtick inside it ends
    # the argument early. Newlines are already escaped by json.dumps.
    blob = blob.replace('`', "'")
    try:
        res = api('/xsoar/public/v1/entry/execute/sync',
                  {'investigationId': str(issue),
                   'data': f'!SOCFWCaseContractWrite contract=`{blob}`'})
    except Exception as e:
        return False, f'contract write failed: {str(e)[:80]}'
    entry = res[0] if isinstance(res, list) and res else res
    said = str((entry or {}).get('Contents') or '')
    if 'leaves written' not in said or 'failed:' in said:
        return False, f'contract write: {said[:140] or "no response"}'
    return True, said


def star_case(issue):
    """Hand the case to a person: soc-star-case through the Universal Command.

    Runs from the member issue so the wrapper resolves the parent case, with
    actor ai so shadow mode decides whether the star is real or simulated. The
    row the wrapper writes is the record of the handoff either way.
    """
    try:
        res = api('/xsoar/public/v1/entry/execute/sync',
                  {'investigationId': str(issue),
                   'data': '!SOCCommandWrapper action=soc-star-case Phase=analysis '
                           'Action_Actor=ai'})
    except Exception as e:
        return False, f'star failed: {str(e)[:80]}'
    entry = res[0] if isinstance(res, list) and res else res
    if isinstance(entry, dict) and entry.get('Type') == entryTypes['error']:
        return False, f'star failed: {str(entry.get("Contents"))[:80]}'
    return True, 'star requested'


def needs_person(ai):
    """True when the plan or the verdict says a person has to own the case."""
    if str(ai.get('needs_analyst')).lower() == 'true':
        return True
    for plan in ('containment_plan', 'eradication_plan', 'recovery_plan'):
        for step in ai.get(plan) or []:
            if isinstance(step, dict) and str(step.get('requires_human')).lower() == 'true':
                return True
    return False


def member_issue(case_id, payload):
    """An issue investigation belonging to this case, to write upward from.

    A case investigation accepts entries but not command execution - !Set inside
    one returns a nil pointer panic. setParentIncidentContext run from a member
    issue reaches the case instead, which is the only route that works.
    """
    for shape in (payload.get('shapes') or []):
        sid = shape.get('contract_from') or shape.get('sample_alert_id')
        if sid:
            return str(sid)
    try:
        res = api('/xsoar/public/v1/incidents/search',
                  {'filter': {'page': 0, 'size': 1,
                              'query': f'caseid:{case_id}'}})
        entry = res[0] if isinstance(res, list) and res else res
        contents = (entry or {}).get('Contents')
        if isinstance(contents, str):
            contents = json.loads(contents)
        # core-api-post nests the API body under response on some paths and
        # returns it bare on others.
        for node in (contents, (contents or {}).get('response')):
            data = (node or {}).get('data') if isinstance(node, dict) else None
            if data:
                return str(data[0].get('id'))
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: no member issue for {case_id}: {e}')
    return ''


def post_to_case(case_id: str, markdown: str, tag: str = VERDICT_TAG) -> tuple[bool, str]:
    """Write one entry to the case's own War Room: the verdict, or a response plan entry.

    The JOB runs in its own investigation, so a return_results here lands where
    no analyst looks.

    Uses /entry, not /entry/execute/sync. The sync endpoint's `data` field is a
    command line, so markdown beginning with "##" was parsed as a command and
    wrote nothing, while core-api-post's silence let the caller report success.

    Never fatal. A case that cannot be written to still has its dataset row.
    """
    try:
        # INCIDENT-<case_id>, not the bare id. Both are addressable and both
        # accept entries, but only this one is what the case War Room renders -
        # entries written to the bare investigation exist and are invisible.
        res = api('/xsoar/public/v1/entry', {
            'investigationId': f'INCIDENT-{case_id}',
            'data': markdown,
            'markdown': True,
        })
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: could not write to case {case_id}: {e}')
        return False, str(e)[:120]
    return True, tag_as_verdict(case_id, res, tag)


def post_report(case_id: str, verdict_entry: str, plan_entries: list) -> tuple[bool, str]:
    """Write the verdict entry, then its plan entries in order. (verdict written, what went wrong)."""
    written, note = post_to_case(case_id, verdict_entry)
    notes = [note] if note else []
    for i, entry in enumerate(plan_entries if written else [], 1):
        ok, plan_note = post_to_case(case_id, entry, PLAN_TAG)
        if not ok or plan_note:
            notes.append(f'response plan entry {i}: {plan_note if ok else "not written: " + plan_note}')
    return written, '; '.join(notes)


def compose(blocks: list, budget: int = ENTRY_LINE_BUDGET) -> str:
    """Blocks of lines as one entry, blank lines between them only while the entry stays in budget."""
    blocks = [b for b in blocks if b]
    airy = sum(len(b) for b in blocks) + len(blocks) - 1 <= budget
    return ('\n\n' if airy else '\n').join('\n'.join(b) for b in blocks)


def plan_entries_for(header: str, plans: list, budget: int = ENTRY_LINE_BUDGET) -> list:
    """The response plans as War Room entries, each opening with the header and within budget.

    Plans share an entry while they fit and move to the next when they do not.
    A single plan longer than an entry is continued under the same label.
    """
    room = budget - 2          # the header and one label
    pieces = []
    for label, steps in plans:
        for at in range(0, len(steps), room):
            pieces.append([label if at == 0 else label[:-2] + ' (continued)**']
                          + steps[at:at + room])
    entries, current = [], []
    for piece in pieces:
        if current and 1 + sum(len(p) for p in current) + len(piece) > budget:
            entries.append(compose([[header]] + current, budget))
            current = []
        current.append(piece)
    if current:
        entries.append(compose([[header]] + current, budget))
    return entries


def tag_as_verdict(case_id: str, res: object, tag: str = VERDICT_TAG) -> str:
    """Tag the entry just written as this case's verdict; '' when it took, else why not.

    /entry ignores a tags field (deathstar, 23 Nov), so the tag goes on
    afterwards by the id the write returns. Untagged, the next analysis of the
    case still finds it by its header, so a failure here is reported, not fatal.
    """
    entry = res[0] if isinstance(res, list) and res else res
    entry_id = demisto.get(entry, 'Contents.response.id') or demisto.get(entry, 'response.id')
    if not entry_id:
        return 'entry not tagged: the write returned no entry id'
    problems = []
    try:
        api('/xsoar/public/v1/entry/tags',
            {'id': entry_id, 'investigationId': f'INCIDENT-{case_id}', 'tags': [tag]})
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: could not tag the verdict on case {case_id}: {e}')
        problems.append(f'entry not tagged: {str(e)[:100]}')
    # A note, so the Case War Room's Notes filter shows the AI verdicts alone.
    try:
        api('/xsoar/public/v1/entry/note',
            {'id': entry_id, 'investigationId': f'INCIDENT-{case_id}', 'data': 'true'})
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: could not mark the verdict as a note on case {case_id}: {e}')
        problems.append(f'entry not marked as a note: {str(e)[:100]}')
    return '; '.join(problems)


# Markers the AI gateway and the task runner use when a prompt call fails.
# LLM-specific only. 'Error from Scripts' matches any script failure in the
# investigation, and reading the war room picks up errors from other tasks and
# earlier iterations - which produced a stale traceback being reported as the
# model's failure. A diagnostic that reports the wrong cause is worse than one
# that reports nothing.
AI_ERROR_MARKERS = ('failed to execute LLM', 'AI Gateway failed to generate content')


def ai_error_text(raw, limit=320):
    """Pull the model-call failure out of the aiTask's entries, if there was one.

    The aiTask runs continueonerror, so a gateway rejection becomes an error
    entry and the playbook moves on with an empty Analysis.AI - which at this
    point is indistinguishable from a prompt that ran and returned nothing.

    That ambiguity is expensive. Measured: a full day reading "model returned
    nothing" as an unreliable model, while every call on the tenant was coming
    back `AI Gateway failed to generate content: 400 Bad Request` on a 200-byte
    input. The error was specific, immediate and swallowed.
    """
    text = str(raw or '')
    for marker in AI_ERROR_MARKERS:
        start = text.find(marker)
        if start >= 0:
            return ' '.join(text[start:start + limit].split())
    return ''


def read_run_entries(limit=300):
    """This run's War Room entries, oldest first. Empty on any failure.

    lastCompletedTaskEntries arrives empty through a task argument, so anything
    that needs the aiTask's entries reads the investigation directly.

    Everything stays inside the try, including the unwrap. api() returns the raw
    core-api-post list, and calling .get() on it outside the guard raised
    AttributeError mid-render - which killed the whole entry rather than
    degrading to "no entries", so the case silently stopped being reported at
    all. A diagnostic must never be able to suppress the thing it reports on.
    """
    try:
        inv = (demisto.investigation() or {}).get('id')
        if not inv:
            return []
        # A large page deliberately. pageSize returns entries from the start of
        # the investigation, and the aiTask fires late in a run that emits
        # twenty-plus entries - a small window reads the beginning of the JOB
        # and misses the task entirely.
        res = api('/xsoar/public/v1/investigation/' + str(inv),
                  {'pageSize': limit})
        entry = res[0] if isinstance(res, list) and res else res
        body = entry.get('Contents') if isinstance(entry, dict) else entry
        if isinstance(body, str):
            body = json.loads(body)
        if isinstance(body, dict):
            body = body.get('response') or body
        return [e for e in ((body or {}).get('entries') or [])
                if isinstance(e, dict)]
    except Exception as exc:
        demisto.debug(f'SOCFWCaseVerdictReport: entry read failed: {exc}')
        return []


def recent_ai_error(case_id: str) -> str:
    """The model-call failure from this case's own aiTask entries, if any.

    A binding that resolves to nothing looks exactly like a model that returned
    nothing - the precise ambiguity this is supposed to remove.

    Only this case's aiTask entries are read. The JOB War Room also holds the
    reports written for earlier cases in the run, and each one quotes its own
    model error, so reading every entry handed an earlier case's failure to a
    case that simply returned nothing.
    """
    for item in reversed(read_run_entries()):
        parent = str(item.get('parentContent') or '')
        if not parent.startswith('!SOCFWCaseAnalysis ') or \
                f'case_id="{case_id}"' not in parent:
            continue
        found = ai_error_text(item.get('contents'))
        if found:
            return found
    return ''


# The aiTask entry is the rendered prompt, then this marker, then the answer.
ANSWER_MARKER = '\nAnswer:\n'


def task_entry_text(case_id: str) -> str:
    """This case's aiTask entry: the rendered prompt, the answer marker, the answer. Empty if none.

    The aiTask writes its output to Analysis.AI, but inside this separatecontext
    sub-playbook demisto.context() only sees that key on the first forEach
    iteration: once SOCFWCaseIterationSetup clears it for the next case, every
    later iteration reads null while the War Room entry still carries the full
    answer. Binding Analysis.AI as a task argument is not a way out - an array
    argument fires the task once per element. The entry is written per task and
    per case, so it is the one surface that can neither accumulate nor fall out
    of scope.
    """
    for item in reversed(read_run_entries()):
        parent = str(item.get('parentContent') or '')
        if not parent.startswith('!SOCFWCaseAnalysis ') or \
                f'case_id="{case_id}"' not in parent:
            continue
        text = item.get('contents')
        if isinstance(text, str) and ANSWER_MARKER in text:
            return text
    return ''


def answer_from(text: str) -> dict:
    """The JSON object after the answer marker, or {}."""
    if ANSWER_MARKER not in (text or ''):
        return {}
    answer = text.rsplit(ANSWER_MARKER, 1)[1]
    start, end = answer.find('{'), answer.rfind('}')
    if start < 0 or end < start:
        return {}
    return as_obj(answer[start:end + 1])


def ai_from_task_entry(case_id: str) -> dict:
    """The model's answer for this case, read from the aiTask's own entry."""
    return answer_from(task_entry_text(case_id))


def evidence_block(text: str) -> str | None:
    """The evidence block of the prompt the model received, or None if it has none."""
    prompt = (text or '').rsplit(ANSWER_MARKER, 1)[0]
    end = prompt.find('</evidence>')
    start = prompt.rfind('<evidence>', 0, end) if end >= 0 else -1
    return prompt[start:end] if start >= 0 else None


CASE_ID_IN_PAYLOAD = re.compile(r'"case_id"\s*:\s*"?([^",}\s]+)')


def evidence_problem(text: str, case_id: str) -> str:
    """Why the prompt the model received cannot stand for this case, or ''.

    The aiTask's inputs are read from shared CaseIter keys inside the forEach
    loop, and on a production tenant they resolved to another iteration's case
    or to nothing. The model answers either way - a fluent "no data"
    inconclusive, or a full verdict on the other case - and the answer would be
    written to this case, counted by the watermark and handed to the response
    phases. So the prompt is checked against the case before its answer is used.

    The collapsed case is a JSON object carrying its own case_id. No brace in
    the evidence block means nothing reached the model; a case_id that is not
    this one means another case's evidence did. A prompt with no evidence block,
    or a payload without a case_id, is not judged, so a prompt laid out
    differently never blocks a verdict.
    """
    block = evidence_block(text)
    if block is None:
        return ''
    if '{' not in block:
        return 'empty'
    found = CASE_ID_IN_PAYLOAD.findall(block)
    if found and str(case_id) not in found:
        return f'case {found[0]}'
    return ''


def as_obj(value):
    """Coerce a context value to a dict.

    A list arrives when a key accumulated across forEach iterations instead of
    being assigned. Take the last element - that is this iteration's output -
    rather than letting a list reach .get() and read as a missing verdict.
    """
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return {}
    if isinstance(value, list):
        value = value[-1] if value else {}
    return value if isinstance(value, dict) else {}


EXECUTION_WRITER = 'socfw_ir_execution_writer'


def payload_object(raw: object) -> dict:
    """The case payload as a dict, whether it arrived as one or as JSON text; {} when unreadable."""
    if isinstance(raw, dict):
        return raw
    try:
        obj = json.loads(raw or '{}')
    except Exception:
        return {}
    return obj if isinstance(obj, dict) else {}


def risk_line(risks: object) -> str | None:
    """Each looked-up entity with its level, or one line when the tenant gave no scores; None when none."""
    rows = [r for r in (risks or []) if isinstance(r, dict)] if isinstance(risks, list) else []
    if not rows:
        return None
    if all(r.get('status') == 'unavailable' for r in rows):
        return f"unavailable on this tenant ({str(rows[0].get('why') or 'no reason given')[:80]})"
    parts = []
    for r in rows:
        if r.get('status') == 'found':
            parts.append(f"{r.get('id')} {r.get('risk_level')} {r.get('norm_risk_score')}")
        elif r.get('status') == 'not_found':
            parts.append(f"{r.get('id')} no history")
        else:
            parts.append(f"{r.get('id')} unknown")
    return ' · '.join(parts)


def risk_counts(risks: object) -> dict:
    """Row fields for entity risk: found, HIGH and unknown counts, or None each when nothing was looked up."""
    rows = [r for r in (risks or []) if isinstance(r, dict)] if isinstance(risks, list) else []
    if not rows:
        return {'entity_risk_found': None, 'entity_risk_high': None, 'entity_risk_unknown': None}
    found = [r for r in rows if r.get('status') == 'found']
    return {'entity_risk_found': len(found),
            'entity_risk_high': sum(1 for r in found if str(r.get('risk_level')).upper() == 'HIGH'),
            'entity_risk_unknown': sum(1 for r in rows if r.get('status') == 'unavailable')}


def post_execution_row(row: dict) -> tuple[bool, str]:
    """Write the verdict row to xsiam_socfw_ir_execution_raw from this script.

    Verified on the tenant: socfw-post-to-dataset accepts the full row - 45 of
    47 fields landed on a direct call, the two missing being the ones sent as
    None. So the command and the dataset were never the problem; the task
    binding was.

    Not fatal. A case that cannot write its row still has its contract and its
    War Room entry - but the note is returned so the failure is visible in the
    entry instead of being swallowed by continueonerror, which is how this went
    unnoticed across 12,527 rows.
    """
    try:
        blob = json.dumps(row, separators=(',', ':'), default=str)
        res = demisto.executeCommand('socfw-post-to-dataset',
                                     {'JSON': blob, 'using': EXECUTION_WRITER})
        if isinstance(res, list):
            res = res[0] if res else {}
        res = res if isinstance(res, dict) else {}
        said = str(res.get('Contents') or '')
        # An error entry is the writer saying the row did not go. Its text is
        # not searched for a confirmation: "Failed to execute
        # socfw-post-to-dataset" contains "post".
        if res.get('Type') == entryTypes['error']:
            return False, said[:100] or 'the writer returned an error entry with no text'
        # The writer answers "Posted N event(s) to the HTTP Collector." It has
        # also answered with empty contents while the row landed, so a missing
        # confirmation is reported as that and not as a row that was not written.
        size = f'{len(row)} fields, {len(blob)}B'
        if 'posted' not in said.lower():
            return True, f'{size}, sent with no confirmation from the writer'
        return True, size
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: execution row post failed: {e}')
        return False, str(e)[:100]


# A visible mark on the case title so an analyst scanning the case list can see
# which cases the reasoner has already worked.
AI_MARK = '\u2731'


def mark_case_title(case_id, issue):
    """Prefix the case title once, from a member issue.

    The case title in XSIAM is `description`. setParentIncidentFields rejects
    `name` outright and accepts `description`; `incident_name` is the generated
    "X along with N other issues" string and is not what the UI shows.

    Idempotent by checking the current title rather than a flag, so a case
    analysed three times carries one mark and a hand-edited title stays correct.
    """
    try:
        body = json.dumps({'request_data': {'filters': [
            {'field': 'incident_id_list', 'operator': 'in',
             'value': [str(case_id)]}]}})
        res = demisto.executeCommand(
            'core-api-post',
            {'uri': '/public_api/v1/incidents/get_incidents/', 'body': body})
        if isinstance(res, list):
            res = res[0] if res else {}
        # core-api-post returns the body as a JSON string under Contents.
        reply = res.get('Contents') if isinstance(res, dict) else res
        if isinstance(reply, str):
            reply = json.loads(reply)
        rows = (demisto.get(reply, 'response.reply.incidents')
                or demisto.get(reply, 'reply.incidents') or [])
        row = rows[0] if rows else {}
        title = str(row.get('description') or row.get('incident_name') or '').strip()
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: cannot read case title: {e}')
        return False, str(e)[:80]

    if not title:
        return False, 'case title unavailable'
    if title.startswith(AI_MARK):
        return True, 'already marked'

    marked = f'{AI_MARK} {title}'.replace('"', "'")
    try:
        api('/xsoar/public/v1/entry/execute/sync',
            {'investigationId': str(issue),
             'data': f'!setParentIncidentFields description="{marked}"'})
        return True, 'marked'
    except Exception as e:
        demisto.debug(f'SOCFWCaseVerdictReport: case retitle failed: {e}')
        return False, str(e)[:80]


def main() -> None:
    """Report one case verdict: supersede earlier ones, then write the contract, War Room entry and row."""
    args = demisto.args()

    # Scalars only. An object or array argument makes XSIAM run this task once
    # per element, which is what produced 118 entries for 16 cases.
    case_id = str(args.get('case_id') or 'unknown')

    # The verdict comes from this case's own aiTask entry and nowhere else. The
    # task argument and Analysis.AI in context are shared across forEach
    # iterations: when this case's call failed they still held an earlier
    # case's answer, and on a production tenant one answer was written to three
    # cases in a row. No entry for this case means no verdict for this case.
    entry_text = task_entry_text(case_id)
    ai = answer_from(entry_text)

    # Arrives comma-joined because an array argument would run this task
    # once per sibling.
    siblings = [x.strip() for x in str(args.get('siblings') or '').split(',')
                if x.strip()]
    ai_error = ai_error_text(args.get('ai_error'))
    # An answer to a prompt that did not carry this case is not a verdict on
    # it, however well formed.
    wrong_evidence = evidence_problem(entry_text, case_id)
    if wrong_evidence:
        ai = {}
        ai_error = ('the prompt carried no case evidence' if wrong_evidence == 'empty'
                    else f'the prompt carried the evidence of {wrong_evidence}, not this case')
    case = {
        'ID': case_id,
        'Siblings': siblings,
        'IssueCount': args.get('issue_count'),
        'Categories': args.get('categories'),
        'ShapeCoverage': as_obj(args.get('shape_coverage')),
        'ContractCoverage': as_obj(args.get('contract_coverage')),
        'Payload': args.get('payload') or '',
    }
    # Payload arrives as a dict when the JOB passes it through context and as a
    # string when it round-trips through an argument. json.loads on a dict raises,
    # which silently produced an empty payload - and with no shapes there was no
    # member issue, so the contract and the title both went unwritten while the
    # War Room entry succeeded.
    payload_obj = payload_object(case.get('Payload'))
    risks = payload_obj.get('entity_risk')
    verdict = str(ai.get('verdict') or '').lower() or 'inconclusive'
    confidence = str(ai.get('confidence') or '').lower()
    responded = ai.get('response_recommended')

    mark = VERDICT_MARK.get(verdict, '⚪')
    conf = CONFIDENCE_MARK.get(confidence, '○○○')

    shape_cov = case.get('ShapeCoverage') or {}
    contract_cov = case.get('ContractCoverage') or {}
    categories = case.get('Categories') or []
    if isinstance(categories, str):
        try:
            categories = json.loads(categories)
        except Exception:
            categories = [c.strip() for c in categories.split(',') if c.strip()]

    # A run that produced nothing must not render as a verdict. INCONCLUSIVE is
    # a judgement the model did not make, and reading it as one is how a case the
    # reasoner could not handle passes for a clean bill of health.
    story = ai.get('story') or []
    if isinstance(story, str):
        story = [story]

    # Binding first, self-read as the fallback. Either way the entry states why.
    if not story and not ai_error:
        ai_error = recent_ai_error(case_id)

    headline = (f"{verdict.upper()}   {conf} {confidence or 'unknown'}"
                if story else "NO VERDICT — the prompt did not carry this case"
                if wrong_evidence else "NO VERDICT — model returned nothing")
    title = [f"{mark} **CASE {case_id}** — {headline}"]
    facts = [
        f"  issues        {case.get('IssueCount')}"
        f"   ·  shapes {shape_cov.get('kept')}/{shape_cov.get('total')}"
        f"   ·  contract {contract_cov.get('pct')}%",
        f"  categories    {', '.join(categories) if categories else '—'}",
        f"  response      {'recommended' if responded else 'not recommended'}",
    ]
    if siblings:
        facts.append(f"  siblings      {', '.join(siblings)}")
    risk = risk_line(risks)
    if risk:
        facts.append(f"  risk          {risk}")

    scope = [
        ('compromise', ai.get('compromise_level')),
        ('spread', ai.get('spread_level')),
        ('persistence', ai.get('persistence_type')),
        ('primary', ai.get('primary_entity_name')),
        ('mitre', ai.get('mitre_tactic')),
    ]
    scope = [f"  {k:<13} {v}" for k, v in scope if v]

    # The plans are what the later phases execute, so the analyst sees exactly
    # what will happen, in order, with the handoff marked.
    names = {r.get('id'): r.get('name') for r in (ai.get('scope') or [])
             if isinstance(r, dict)}
    plans = []
    for plan, label in (('containment_plan', 'CONTAIN'), ('eradication_plan', 'ERADICATE'),
                        ('recovery_plan', 'RECOVER')):
        steps = [x for x in (ai.get(plan) or []) if isinstance(x, dict)]
        if not steps:
            continue
        rendered = []
        for x in steps:
            flag = "  \u270B human" if str(x.get('requires_human')).lower() == 'true' else ""
            rendered.append(f"  {x.get('step', '?')}. {x.get('action')} \u2192 "
                            f"{names.get(x.get('target'), x.get('target'))}{flag} \u2014 {x.get('why', '')}")
        plans.append((f"  **{label}**", rendered))

    needs_analyst = (["  \u2B50 needs an analyst"]
                     if str(ai.get('needs_analyst')).lower() == 'true' else [])
    merge = []
    if siblings:
        merge = [f"  \U0001F517 **POSSIBLE MERGE** \u2014 shares hosts or users and an "
                 f"opening time with case {', '.join(siblings)}.",
                 "     Likely one intrusion across several case records. Evidence "
                 "for earlier or later stages may sit there rather than here.",
                 "     The framework marks and does not merge \u2014 an analyst decides."]

    failure = []
    if verdict == 'inconclusive' and not story:
        if wrong_evidence:
            failure = ["  \u26ab The AI task's inputs did not resolve to this case: "
                       f"{ai_error}. The answer was discarded."]
        elif ai_error:
            failure = ["  \u26ab The model call failed. This is not an empty payload — "
                       "the prompt never ran.", f"     {ai_error}"]
        else:
            failure = ["  \u26ab No reasoning returned with no call error. The prompt ran "
                       "and produced nothing; check the inputs resolved."]

    # The story gets what the verdict entry has left after everything else in
    # it, so the entry never runs past what the case War Room shows.
    analysis = []
    if story:
        fixed = sum(len(b) for b in (title, facts, scope, needs_analyst, merge)) + 2
        shown = story[:max(1, min(MAX_STORY_LINES, ENTRY_LINE_BUDGET - fixed))]
        analysis = ["  **ANALYSIS**"] + [f"  {i}. {step}" for i, step in enumerate(shown, 1)]
        if len(story) > len(shown):
            analysis.append(f"  … {len(story) - len(shown)} further step(s) omitted")

    # The execution row, now carrying what was concluded rather than only what
    # was sent. event_type matches the existing convention (dedup, auto_triage,
    # ai_reasoning) so the dataset stays queryable by type.
    row = {
        'event_type': 'case_analysis',
        'lifecycle': 'NIST_IR',
        'phase': 'analysis',
        'action_actor': 'ai',
        'timestamp': datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
        'case_id': case_id,
        'issue_count': case.get('IssueCount'),
        'distinct_shapes': shape_cov.get('total'),
        'shapes_kept': shape_cov.get('kept'),
        'shape_issue_coverage_pct': shape_cov.get('issue_coverage_pct'),
        'contract_coverage_pct': contract_cov.get('pct'),
        'contract_covered_issues': contract_cov.get('covered_issues'),
        'contract_total_issues': contract_cov.get('total_issues'),
        'payload_bytes': len(str(case.get('Payload') or '')),
        'categories': categories,
        'verdict': verdict,
        'confidence': confidence,
        'response_recommended': bool(responded),
        'compromise_level': ai.get('compromise_level'),
        'compromise_decision': ai.get('compromise_decision'),
        'spread_level': ai.get('spread_level'),
        'persistence_type': ai.get('persistence_type'),
        'primary_entity_id': ai.get('primary_entity_id'),
        'primary_entity_name': ai.get('primary_entity_name'),
        'primary_entity_type': ai.get('primary_entity_type'),
        'primary_entity_user': ai.get('primary_entity_user'),
        'case_category': ai.get('case_category'),
        'mitre_tactic': ai.get('mitre_tactic'),
        'mitre_tactic_id': ai.get('mitre_tactic_id'),
        'mitre_technique': ai.get('mitre_technique'),
        'mitre_technique_id': ai.get('mitre_technique_id'),
        # Cost accounting. XQL returns its own charge; the AI call does not, so
        # this is the only place the prompt's size is recorded. Bytes are exact,
        # tokens are a /4 estimate, and output is what came back - together they
        # bound the per-case AI spend well enough to budget from.
        'prompt_input_bytes': len(str(case.get('Payload') or '')),
        'prompt_input_tokens_est': len(str(case.get('Payload') or '')) // 4,
        'prompt_output_bytes': len(json.dumps(ai, separators=(',', ':'))),
        'prompt_output_tokens_est': len(json.dumps(ai, separators=(',', ':'))) // 4,
        'sibling_cases': siblings,
        'sibling_count': len(siblings),
        'sibling_review': 'suggested' if siblings else None,
        'story_steps': len(story),
        'reasoning_status': ('empty_evidence' if wrong_evidence == 'empty'
                             else 'wrong_case_evidence' if wrong_evidence
                             else 'promoted' if story
                             else 'call_failed' if ai_error else 'no_output'),
        'ai_error': ai_error or None,
        **risk_counts(risks),
    }

    # The entry belongs on the case, not in the JOB's own War Room. Wrap the
    # rendered block so the receiving investigation prints it verbatim.
    # The case gets the verdict and the plans as separate entries. The JOB's own
    # War Room gets one entry with everything, for whoever is debugging a run.
    verdict_entry = compose([title, facts, scope, analysis, needs_analyst, merge, failure])
    plan_entries = plan_entries_for(f"{mark} {plan_header(case_id)} \u2014 {verdict}, {confidence or 'unknown'} "
                                    "confidence; verdict in the entry above",
                                    plans)
    body = compose([title, facts, scope, analysis] + [[label] + steps for label, steps in plans]
                   + [needs_analyst, merge, failure], budget=10 ** 6)
    superseded = supersede_prior(case_id)

    # Context before War Room. The contract is what downstream phases and the
    # case layout read; the entry is for a human. If only one lands, it should
    # be the one the framework depends on.
    #
    # A run that produced no story writes neither. Flash returns an empty object
    # often enough that publishing an inconclusive contract would overwrite a
    # good verdict from an earlier attempt - last write wins in the context.

    # Most of the case contract does not come from the model. Issue count,
    # shapes, entities, categories and coverage are read from the SOCFW contracts
    # the lifecycle already wrote. Gating all of it on the model meant a Flash
    # failure erased work that was already done, and left the case looking as
    # though nothing had touched it.
    #
    # So: every analysed case gets a contract and a War Room entry. The AI fields
    # are filled only when there is a story. A run with no verdict never
    # overwrites one that had a verdict - superseded counts prior verdict entries,
    # and a case that already has one is left alone.
    has_verdict = bool(story)
    marked, mark_note = False, 'no verdict'
    starred, star_note = False, 'not needed'

    # Only a run with a verdict touches the case contract. A no_output run still
    # gets a War Room entry so the case cannot read as a clean bill of health,
    # but the contract an earlier run wrote stays exactly as it was.
    if has_verdict:
        contract_written, contract_note = write_case_contract(
            case_id, ai, case, payload_obj)
        written, err = post_report(case_id, verdict_entry, plan_entries)
        issue = member_issue(case_id, payload_obj)
        if issue:
            marked, mark_note = mark_case_title(case_id, issue)
            if contract_written and needs_person(ai):
                starred, star_note = star_case(issue)
    else:
        contract_written, contract_note = False, 'no verdict, case contract untouched'
        written, err = post_report(case_id, verdict_entry, [])

    row['case_warroom_written'] = written
    # Written but untagged, or why the write failed.
    row['case_warroom_note'] = err or None
    row['case_contract_written'] = contract_written
    row['case_contract_note'] = contract_note
    row['prior_verdicts_superseded'] = superseded
    row['case_title_marked'] = marked
    row['case_title_note'] = mark_note
    row['case_star_requested'] = starred
    row['case_star_note'] = star_note

    demisto.setContext('CaseAnalysis.ExecutionRow', row)
    demisto.setContext('CaseAnalysis.case_id', case_id)
    demisto.setContext('CaseAnalysis.verdict', verdict)

    # Post the row here rather than through a task binding. The sub-playbook
    # runs separatecontext: true, and the task that used to read
    # CaseAnalysis.ExecutionRow never received it - so the dataset recorded the
    # JOB's PRE-analysis row (action_actor: framework, written before the prompt
    # runs) and never a verdict. prompt_output_bytes was therefore null on every
    # row ever written, which makes the watermark's
    #   analyses = if(prompt_output_bytes > 100, 1, 0)
    # compute 0 for every case - so max_analyses has never once fired and only
    # max_attempts ever limited a case.
    #
    # setContext above is kept for anything reading the key, but nothing is
    # allowed to depend on a binding resolving it. This is the second silent
    # failure from a Stringify task binding on this JOB; the contract write and
    # the War Room entry already go direct from here, and now so does this.
    row_posted, row_note = post_execution_row(row)
    demisto.setContext('CaseAnalysis.RowPosted', row_posted)

    if not has_verdict:
        trace = "\n\n  ⚫ no verdict produced — case contract untouched"
    elif written:
        trace = (f"\n\n  ↳ case {case_id}: contract {contract_note}, War Room entry written"
                 f"{f', title {mark_note}' if marked else ''}"
                 f"{f', {star_note}' if starred else ''}"
                 f"{f', {superseded} prior verdict(s) superseded' if superseded else ''}"
                 f"{f', {err}' if err else ''}")
    else:
        trace = f"\n\n  ⚫ case write failed: {err}"

    # The ledger is the scaling path, so a dropped row is a first-class failure,
    # not a detail. Said out loud either way.
    trace += (f"\n  ↳ ledger row: {row_note}" if row_posted
              else f"\n  ⚫ LEDGER ROW NOT WRITTEN — {row_note}")
    return_results(CommandResults(readable_output=body + trace))


if __name__ in ('__main__', '__builtin__', 'builtins'):
    main()

