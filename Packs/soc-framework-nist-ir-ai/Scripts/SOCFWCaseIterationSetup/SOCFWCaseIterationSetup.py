"""Pin one case to scalar context keys before the AI task runs.

XSIAM runs a task once per element when an argument resolves to an array. The
sub-playbook input accumulates across forEach iterations, so by the fourteenth
case `inputs.Case` is a fourteen-element array and every downstream task fires
fourteen times - a triangular series that produced 118 verdict entries for 16
cases, with later elements rendering under earlier cases' headers.

The fix is to stop passing objects and arrays to tasks. This script takes the
current iteration's case, writes each field to its own scalar key with
setContext, and clears the previous verdict. Everything downstream binds those
scalars, so there is no array left for a task to iterate.

Current means last: an accumulating input appends, so the newest element is this
iteration's.
"""

import json

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

FIELDS = ('ID', 'IssueCount', 'Categories', 'Window', 'ShapeCoverage',
          'ContractCoverage', 'ShapeContracts', 'Payload')

# Fields of a previous verdict worth carrying forward. Not the whole contract -
# the story is long and the reasoner should re-derive it, not edit it.
PRIOR_FIELDS = ('verdict', 'confidence', 'response_recommended',
                'compromise_level', 'spread_level', 'primary_entity_name',
                'mitre_tactic', 'issue_count', 'analysed_at')


# The case's Analysis contract, asked for by context query. The $ is sent as the
# JSON escape \u0024. With a literal ${SOCFramework.Analysis.AI} in the body,
# every read made from the JOB came back {"response": ""}, while the same call
# from outside returned the contract: the ${...} is resolved against the
# calling investigation's own context before the call goes out. The endpoint
# decodes the escape back to the same query.
CONTRACT_QUERY_BODY = json.dumps({'query': '${SOCFramework.Analysis.AI}'}).replace('$', '\\u0024')


def current_case(raw):
    """Return the case object for this iteration, from whatever shape arrives."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            return {}
    if isinstance(raw, list):
        raw = raw[-1] if raw else {}
    return raw if isinstance(raw, dict) else {}


def read_prior_verdict(case_id: str) -> dict:
    """Read the verdict this case already carries, if any.

    A growing case is re-analysed, and what an analyst wants is not a fresh
    opinion but what changed. Carrying the previous verdict forward lets the
    reasoner say "escalated from suspicious to malicious because C2 appeared on a
    second host" instead of silently replacing one answer with another.

    Reference only. The prompt is instructed to treat the evidence as
    authoritative and reassess independently, or a wrong first verdict anchors
    every run after it.
    """
    try:
        res = demisto.executeCommand('core-api-post', {
            'uri': f'/xsoar/public/v1/investigation/INCIDENT-{case_id}/context',
            'body': CONTRACT_QUERY_BODY,
        })
        if isinstance(res, list):
            res = res[0] if res else {}
        prior = demisto.get(res, 'Contents.response') or \
            demisto.get(res, 'response') or {}
        if isinstance(prior, list):
            prior = prior[-1] if prior else {}
        if not isinstance(prior, dict) or not prior.get('verdict'):
            return {}
        return {k: prior.get(k) for k in PRIOR_FIELDS if prior.get(k) not in (None, '')}
    except Exception as e:
        demisto.debug(f'SOCFWCaseIterationSetup: no prior verdict readable: {e}')
        return {}


PLAN_PHASES = ('containment', 'eradication', 'recovery')


def action_catalogue():
    """The response actions the plans may name, from SOCFrameworkActions_V3.

    The prompt plans against this catalogue and nothing else, so a plan step can
    only ever name an action the Universal Command knows how to run on this
    tenant. It rides inside the payload rather than as a prompt input, so adding
    or removing an action changes nothing in the prompt configuration.
    """
    try:
        res = demisto.executeCommand('getList', {'listName': 'SOCFrameworkActions_V3'})
        raw = res[0].get('Contents') if isinstance(res, list) and res else res
        actions = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except Exception as e:
        demisto.debug(f'SOCFWCaseIterationSetup: action catalogue unavailable: {e}')
        return []
    out = []
    for name, row in actions.items():
        if not isinstance(row, dict) or row.get('phase') not in PLAN_PHASES:
            continue
        entry = {'action': name, 'phase': row['phase'],
                 'entity_scope': row.get('entity_scope') or ''}
        for flag in ('destroys_evidence', 'reversed_by'):
            if row.get(flag):
                entry[flag] = row[flag]
        out.append(entry)
    return sorted(out, key=lambda a: (a['phase'], a['action']))


def with_catalogue(payload):
    """Add available_actions to the payload JSON string, leaving it untouched on any failure."""
    try:
        obj = json.loads(payload or '{}')
        if not isinstance(obj, dict):
            return payload
        obj['available_actions'] = action_catalogue()
        return json.dumps(obj, separators=(',', ':'))
    except Exception as e:
        demisto.debug(f'SOCFWCaseIterationSetup: payload left without catalogue: {e}')
        return payload


# ── entity risk ──────────────────────────────────────────────────────────────

MAX_RISK_ENTITIES = 5  # per kind: a case of a hundred hosts costs ten lookups


def _is_machine_account(user: str) -> bool:
    """bannik$ or hobgoblin$@skt.local: a host acting as a user, covered by the host's own score."""
    return user.split('@', 1)[0].endswith('$')


def risk_entities(payload: dict) -> list[tuple[str, str]]:
    """The users and hosts to look up: users as the case holds them, hosts with the most issues first.

    Five of each, machine accounts skipped, each entity once whatever its case.
    """
    out, seen = [], set()

    def add(kind: str, name: object) -> None:
        if not isinstance(name, str) or not name.strip():
            return
        key = (kind, name.strip().lower())
        if key in seen or sum(1 for k, _ in out if k == kind) >= MAX_RISK_ENTITIES:
            return
        seen.add(key)
        out.append((kind, name.strip()))

    users = payload.get('users') if isinstance(payload.get('users'), list) else []
    for user in users:
        if isinstance(user, str) and not _is_machine_account(user):
            add('user', user)
    hosts = payload.get('hosts') if isinstance(payload.get('hosts'), list) else []
    rows = [h for h in hosts if isinstance(h, dict)]
    for row in sorted(rows, key=lambda h: int(h.get('n') or 0), reverse=True):
        add('host', row.get('host_name'))
    return out


RISK_URI = '/public_api/v1/get_risk_score'
MAX_RISK_REASONS = 5
NOT_FOUND_MARK = 'was not found'


def _reason(reason: dict) -> dict:
    """One reason as the payload carries it: the case it came from, its points, severity and status."""
    case = str(reason.get('description') or '')
    return {'date': reason.get('date created'), 'points': reason.get('points'),
            'severity': reason.get('severity'), 'status': reason.get('status'),
            'case': case[1:].strip() if case.startswith('✱') else case}


def lookup_risk(kind: str, entity: str, execute: object = None) -> dict:
    """One entity's risk score: status found, not_found (no history) or unavailable (unknown, with why).

    Through core-api-post, not getRiskyUsers/getRiskyHosts, which the playbook user is refused (403).
    Without the licence the call is refused too; that reads as unavailable, never as low risk.
    """
    execute = execute or demisto.executeCommand
    base = {'type': kind, 'id': entity}
    try:
        res = execute('core-api-post', {'uri': RISK_URI,
                                        'body': json.dumps({'request_data': {'id': entity}})})
    except Exception as e:
        return dict(base, status='unavailable', why=f'call failed: {str(e)[:120]}')
    entry = res[0] if isinstance(res, list) and res else res
    contents = entry.get('Contents') if isinstance(entry, dict) else entry
    if isinstance(entry, dict) and entry.get('Type') == entryTypes['error']:
        text = str(contents)
        if NOT_FOUND_MARK in text:
            return dict(base, status='not_found')
        return dict(base, status='unavailable', why=text[:160])
    reply = demisto.get(contents, 'response.reply') if isinstance(contents, dict) else None
    if not isinstance(reply, dict) or reply.get('risk_level') is None:
        return dict(base, status='unavailable', why=f'unreadable reply: {str(contents)[:120]}')
    reasons = [_reason(r) for r in (reply.get('reasons') or []) if isinstance(r, dict)]
    return dict(base, status='found', risk_level=reply.get('risk_level'),
                norm_risk_score=reply.get('norm_risk_score'), reasons=reasons[:MAX_RISK_REASONS])


def case_risk(entities: list[tuple[str, str]], execute: object = None) -> list[dict]:
    """Look up each entity; after the first unavailable the rest are unavailable for the same reason."""
    out, stopped = [], None
    for kind, entity in entities:
        if stopped:
            out.append({'type': kind, 'id': entity, 'status': 'unavailable', 'why': stopped})
            continue
        risk = lookup_risk(kind, entity, execute)
        if risk['status'] == 'unavailable':
            stopped = risk['why']
        out.append(risk)
    return out


ENTITY_RISK_NOTE = (
    'entity_risk is the XSIAM risk score of the users and hosts in this case, with the cases behind it. '
    'The score includes this case\'s own alerts, which you already have as evidence: what it adds is '
    'the history in other cases. Weigh a user or host with recent cases elsewhere more seriously; give '
    'less weight to reasons already resolved or marked as security testing. An entity whose status is '
    'not_found has no history. One that is unavailable is unknown, not low risk: never treat a '
    'missing score as evidence of safety.')


def with_entity_risk(payload: str) -> str:
    """Add entity_risk and how to weigh it to the payload JSON string, leaving it untouched on any failure."""
    try:
        obj = json.loads(payload or '{}')
        if not isinstance(obj, dict):
            return payload
        entities = risk_entities(obj)
        if not entities:
            return payload
        obj['entity_risk'] = case_risk(entities)
        obj['entity_risk_note'] = ENTITY_RISK_NOTE
        return json.dumps(obj, separators=(',', ':'))
    except Exception as e:
        demisto.debug(f'SOCFWCaseIterationSetup: payload left without entity risk: {e}')
        return payload


def main() -> None:
    """Write the current case's fields to context for the case analysis task, or stop if none resolved."""
    case = current_case(demisto.args().get('case'))

    if not case.get('ID'):
        return_error(
            'SOCFWCaseIterationSetup: no case resolved from the iteration input. '
            'The AI task would run with empty variables and return an '
            'inconclusive verdict that reads like reasoning. Stopping instead.')

    # Assign, never append. setContext replaces; command outputs accumulate, and
    # an accumulated key is what makes a downstream task iterate.
    for f in FIELDS:
        value = case.get(f)
        if isinstance(value, (dict, list)):
            value = json.dumps(value, separators=(',', ':'))
        if f == 'Payload':
            value = with_entity_risk(with_catalogue(value))
        demisto.setContext(f'CaseIter.{f}', value if value is not None else '')

    # Comma-joined scalar, deliberately. An array argument makes XSIAM run the
    # consuming task once per element - the trap that produced 118 entries for
    # 16 cases - so the sibling list travels as a string and is split on arrival.
    sibs = case.get('Siblings') or []
    demisto.setContext(
        'CaseIter.Siblings',
        ','.join(str(x) for x in sibs) if isinstance(sibs, list) else str(sibs or ''))

    prior = read_prior_verdict(case.get('ID'))
    demisto.setContext('CaseIter.PriorVerdict',
                       json.dumps(prior, separators=(',', ':')) if prior else '')

    # Each iteration reasons from scratch. Without this a later case can read an
    # earlier case's verdict, and a re-analysed case keeps its first answer.
    try:
        demisto.executeCommand('DeleteContext', {'key': 'Analysis.AI'})
    except Exception as e:
        demisto.debug(f'SOCFWCaseIterationSetup: could not clear Analysis.AI: {e}')

    # The Payload arrives as JSON text from SOCFWBuildCasePayload, but count an
    # object too: json.loads() on a dict raises, and the summary read 0 shapes.
    shapes = 0
    try:
        payload = case.get('Payload') or '{}'
        if isinstance(payload, str):
            payload = json.loads(payload)
        if isinstance(payload, dict):
            shapes = len(payload.get('shapes') or [])
    except Exception:
        pass

    return_results(CommandResults(
        readable_output=tableToMarkdown('Case pinned for analysis', [{
            'case_id': case.get('ID'),
            'issues': case.get('IssueCount'),
            'shapes': shapes,
            'payload bytes': len(str(case.get('Payload') or '')),
            'prior verdict': prior.get('verdict') or 'none',
        }])))


if __name__ in ('__main__', '__builtin__', 'builtins'):
    main()
