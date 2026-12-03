import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
import json
import time
import re


# 100 is the get_incidents per-request ceiling. War-room arrays may show a
# cosmetic truncation note at this size; it does not affect processing.
BATCH_SIZE = 100
GET_INCIDENTS_URI = '/public_api/v1/incidents/get_incidents'
UPDATE_INCIDENT_URI = '/public_api/v1/incidents/update_incident'
# update_incident has NO bulk mode: posting incident_id_list returns
# 400 "incident_id field is missing or incorrect" (verified against tenant,
# Jun 2026). We close one ID per call, in a tight Python loop here rather than a
# playbook forEach, to avoid per-iteration context spin-up.
RESOLVE_STATUS = 'resolved_other'
RESOLVE_COMMENT = ('SOC Framework Auto Triage: case exceeded age threshold, '
                   'aggregated_score below threshold, no analyst activity '
                   'detected. Auto-closed by JOB.')
API_URI = GET_INCIDENTS_URI  # back-compat alias
# Per-run wall-clock budget. Two O(n) costs share it: offset pagination during
# fetch (deep search_from makes get_incidents progressively slower) and the
# per-case close loop (one update_incident call each). When the budget is hit
# the run stops cleanly and returns what it has — partial progress is safe
# because closed cases leave status=new and the next scheduled run resumes.
#
# MUST stay safely under the script's automation timeout (Settings > the
# automation's timeout). Leave ~10% headroom for the dataset write + return.
# Current automation timeout: 600s.
MAX_RUNTIME_SECONDS = 540

# Execution metrics are written through the SOC Framework Dataset Writer
# integration. The instance name is addressed explicitly so a tenant can point
# separate lifecycles at separate collectors.
DATASET_WRITER_COMMAND = 'socfw-post-to-dataset'
DATASET_WRITER_INSTANCE = 'socfw_ir_execution_writer'
FIELDS = [
    'incident_id', 'aggregated_score', 'creation_time',
    'status', 'starred', 'manual_score', 'incident_domain'
]

# Case domain scoping. get_incidents returns incident_domain (native XSIAM case
# field, e.g. DOMAIN_SECURITY) but does NOT allow it as a server-side filter
# (allowed filter fields: incident_id, incident_id_list, starred, status,
# modification_time, alert_sources, creation_time, description — verified
# against tenant). So the domain scope is enforced client-side on the returned
# incident_domain. Friendly names map to the enum; 'all' disables the gate.
# The case verdicts written by NIST IR Case Analysis. A case the AI said a
# person has to see is never auto-closed: on a tenant whose threshold is set
# high to drain noisy sources, the platform score cannot tell those cases apart,
# and the star that would protect them is shadowed with everything else.
EXECUTION_DATASET = 'xsiam_socfw_ir_execution_raw'
XQL_START_URI = '/public_api/v1/xql/start_xql_query'
XQL_RESULTS_URI = '/public_api/v1/xql/get_query_results'
XQL_POLLS = 60
AI_VERDICT_LOOKBACK_MS = 30 * 24 * 3600 * 1000
AI_FLAGGED_QUERY = (
    f'dataset = {EXECUTION_DATASET}'
    ' | filter event_type = "case_analysis" and action_actor = "ai"'
    ' and reasoning_status = "promoted"'
    ' | filter verdict in ("malicious", "suspicious")'
    ' or to_string(response_recommended) = "true"'
    ' or to_string(case_star_requested) = "true"'
    ' | comp count() as flags, values(verdict) as verdicts by case_id'
    ' | limit 10000')

DOMAIN_ALIASES = {
    'security': 'DOMAIN_SECURITY',
    'posture': 'DOMAIN_POSTURE',
    'health': 'DOMAIN_HEALTH',
    'cloud': 'DOMAIN_CLOUD',
    'data': 'DOMAIN_DATA',
}


def parse_domains(raw):
    """Resolve the `domains` arg to (match_all, allowed_enum_set).

    - None/empty -> defaults to 'security'.
    - 'all' anywhere -> (True, set()): gate disabled, every case eligible
      regardless of domain, INCLUDING cases with no domain.
    - otherwise -> (False, {DOMAIN_*}): friendly names mapped, raw DOMAIN_*
      passed through, unknown tokens raise ValueError.
    Accepts a list or a comma/space-separated string (multiple domains).
    """
    if raw is None:
        raw = 'security'
    if isinstance(raw, (list, tuple)):
        tokens = [str(t) for t in raw]
    else:
        tokens = [t for t in re.split(r'[,\s]+', str(raw).strip()) if t]
    if not tokens:
        tokens = ['security']
    allowed = set()
    for tok in tokens:
        low = tok.strip().lower()
        if low == 'all':
            return True, set()
        if low in DOMAIN_ALIASES:
            allowed.add(DOMAIN_ALIASES[low])
        elif tok.strip().upper().startswith('DOMAIN_'):
            allowed.add(tok.strip().upper())
        else:
            raise ValueError(
                f"Unknown domain '{tok}'. Use all, security, posture, or a "
                f"DOMAIN_* value (comma-separated for multiple)."
            )
    return False, allowed


def _norm_domain(value):
    """Reduce a domain value to a bare lowercase token for comparison.
    get_incidents returns the case domain as 'DOMAIN_SECURITY' on some tenants
    and 'SECURITY' on others; comparing bare tokens makes the gate work across
    both instead of failing an exact-string match on the prefix."""
    token = str(value).strip().upper()
    if token.startswith('DOMAIN_'):
        token = token[len('DOMAIN_'):]
    return token.lower()


def is_writer_unavailable(err):
    """True when the failure is a missing command or instance rather than a
    transport error. Covers the integration not being installed, having no
    configured instance, or not being registered in the module support list."""
    text = str(err).lower()
    return any(marker in text for marker in (
        'module support list',
        'unsupported command',
        'could not find command',
        'no instance',
        'instance not found',
        'does not exist',
    ))


def domain_allowed(incident_domain, match_all, allowed):
    """Scope gate. match_all -> always eligible (undomained included).
    Otherwise the case must carry a domain that is in the allowed set; a
    missing/empty domain fails the gate, so undomained cases are only ever
    cleaned by an 'all' run. Comparison is prefix- and case-insensitive so a
    tenant returning 'SECURITY' still matches an allowed 'DOMAIN_SECURITY'."""
    if match_all:
        return True
    if not incident_domain:
        return False
    allowed_norm = {_norm_domain(a) for a in allowed}
    return _norm_domain(incident_domain) in allowed_norm


def close_case(incident_id):
    """Close one case via update_incident (single incident_id — the API rejects
    incident_id_list). Returns (success: bool, error_message: str). Never raises;
    one failed close must not abort the rest of the batch."""
    body = json.dumps({
        'request_data': {
            'incident_id': str(incident_id),
            'update_data': {
                'status': RESOLVE_STATUS,
                'resolve_comment': RESOLVE_COMMENT
            }
        }
    })
    try:
        execute_command('core-api-post', {'uri': UPDATE_INCIDENT_URI, 'body': body})
        return True, ''
    except Exception as e:
        return False, str(e)


def _xql_reply(result: object) -> object:
    """The reply of a core-api-post call to the XQL API, or None."""
    if isinstance(result, list):
        result = result[0] if result else {}
    if not isinstance(result, dict):
        return None
    body = result.get('response') if isinstance(result.get('response'), dict) else result
    return body.get('reply')


def ai_flagged_cases(sleep=time.sleep) -> tuple:  # noqa: ANN001
    """({case_id: reason}, '') for cases the AI said a person must see, or (None, why not).

    Any promoted case_analysis row counts, not only the latest: a case that was
    once judged suspicious stays open until a person closes it. That can keep a
    case open that a later pass judged benign, and never closes one.

    Runs the query through the XQL API and polls for the result, because
    xdr-xql-generic-query answers "still running" to a script and never returns
    rows.
    """
    try:
        started = execute_command('core-api-post', {'uri': XQL_START_URI, 'body': json.dumps({
            'request_data': {'query': AI_FLAGGED_QUERY,
                             'timeframe': {'relativeTime': AI_VERDICT_LOOKBACK_MS}}})})
        query_id = _xql_reply(started)
        if not query_id or not isinstance(query_id, str):
            return None, f'verdict check did not start: {str(started)[:200]}'
        for _ in range(XQL_POLLS):
            reply = _xql_reply(execute_command('core-api-post', {'uri': XQL_RESULTS_URI, 'body': json.dumps({
                'request_data': {'query_id': query_id, 'pending_flag': True,
                                 'limit': 10000, 'format': 'json'}})}))
            if not isinstance(reply, dict):
                return None, f'verdict check returned nothing readable: {str(reply)[:200]}'
            if reply.get('status') == 'PENDING':
                sleep(1)
                continue
            if reply.get('status') != 'SUCCESS':
                return None, f'verdict check ended {reply.get("status")}'
            results = reply.get('results') or {}
            data = results.get('data') if isinstance(results, dict) else results
            flagged = {}
            for row in data or []:
                if not isinstance(row, dict) or row.get('case_id') in (None, ''):
                    continue
                verdicts = row.get('verdicts')
                if isinstance(verdicts, list):
                    verdicts = ', '.join(sorted({str(v) for v in verdicts if v}))
                flagged[str(row['case_id'])] = (
                    f'AI verdict says a person must see this case ({verdicts or "response or analyst requested"})')
            return flagged, ''
        return None, f'verdict check did not finish in {XQL_POLLS}s'
    except Exception as e:
        return None, f'verdict check failed: {str(e)[:200]}'


def _to_float(value):
    """Best-effort float; returns None if not parseable."""
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def _is_unstarred(value):
    """Positively confirm a case is NOT starred.

    Destructive-action guard: this must FAIL CLOSED. It returns True only when
    the value can be unambiguously read as 'not starred'. Anything we cannot
    confirm (None, missing, unexpected type, any truthy/starred representation)
    returns False, so the case is skipped rather than closed.
    """
    if isinstance(value, bool):
        return value is False
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in ('false', '0', 'no')
    return False


TENANT_CONFIG_LIST = 'SOCFWTenantConfig'


def tenant_triage():
    """The 'triage' overrides in SOCFWTenantConfig, or {} when there are none.

    Set with !SOCFWConfig command=triage. They live in the tenant's own list, so a
    pack upgrade that rewrites SOCOptimizationConfig_V3 cannot undo them. Read
    with demisto.executeCommand rather than execute_command: a tenant that never
    created the list is the normal case, not an error.
    """
    try:
        res = demisto.executeCommand('getList', {'listName': TENANT_CONFIG_LIST})
    except Exception as e:  # noqa: BLE001
        demisto.debug(f'{TENANT_CONFIG_LIST} unreadable, using the JOB values: {e}')
        return {}
    entry = res[0] if isinstance(res, list) and res and isinstance(res[0], dict) else {}
    raw = entry.get('Contents')
    if entry.get('Type') == 4 or not raw:
        return {}
    try:
        doc = raw if isinstance(raw, dict) else json.loads(raw)
    except (ValueError, TypeError):
        return {}
    section = doc.get('triage') if isinstance(doc, dict) else None
    return section if isinstance(section, dict) else {}


TIME_MAP_LIST = 'SOCActionTimeMap_V3'
CLOSE_ACTION = 'soc-auto-triage-close'
# What SOCCommandWrapper records for a core-api-post call, so these rows sit with
# the wrapper's on the value dashboards' vendor and task widgets.
CLOSE_VENDOR = 'Core REST API'
CLOSE_COMMAND = 'core-api-post'
# The value dashboards count one row per incident, run id and command. A dry run
# reports the same open case every time it runs, so the run id is fixed: a case
# counts once however many runs reported it.
RUN_ID = 'auto_triage'
# The entry type the platform gives a command that failed, such as getList on a
# list the tenant does not have.
ERROR_ENTRY_TYPE = 4


def list_document(name: str) -> dict:
    """The named list as a dict, or {} when it is missing or cannot be read.

    Read with demisto.executeCommand rather than execute_command, for the reason
    tenant_triage gives: a list the tenant does not have is not an error.
    """
    try:
        res = demisto.executeCommand('getList', {'listName': name})
    except Exception as e:  # noqa: BLE001
        demisto.debug(f'{name} unreadable: {e}')
        return {}
    entry = res[0] if isinstance(res, list) and res and isinstance(res[0], dict) else {}
    raw = entry.get('Contents')
    if entry.get('Type') == ERROR_ENTRY_TYPE or not raw:
        return {}
    try:
        doc = raw if isinstance(raw, dict) else json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def minutes_of(entry: dict) -> int:
    """Whole minutes from a value entry, or -1 when it holds none that can be used."""
    try:
        minutes = int(str(entry.get('time_minutes')).strip())
    except (TypeError, ValueError):
        return -1
    return minutes if minutes >= 0 else -1


def close_value() -> tuple:
    """(minutes, category) an auto-triage close is credited with.

    The tenant's value (SOCFWTenantConfig 'value', set with setValueTags) wins
    over SOCActionTimeMap_V3, field by field, as it does for every action
    SOCCommandWrapper records. With neither, a close records 0 minutes.
    """
    tenant_values = list_document(TENANT_CONFIG_LIST).get('value')
    tenant = tenant_values.get(CLOSE_ACTION) if isinstance(tenant_values, dict) else None
    shipped = list_document(TIME_MAP_LIST).get(CLOSE_ACTION)
    entries = [entry for entry in (tenant, shipped) if isinstance(entry, dict)]
    minutes = next((m for m in map(minutes_of, entries) if m >= 0), 0)
    category = next((str(e['action_category']) for e in entries if e.get('action_category')), '')
    return minutes, category


def resolve_settings(args, overrides):
    """(threshold, window_hours, sources). threshold None means the score is off.

    A tenant override beats the argument the JOB passes from SOCOptimizationConfig_V3.
    Raises ValueError on a value that is not usable; the run then closes nothing.
    """
    sources = {'score_threshold': 'argument', 'window_hours': 'argument'}
    raw_threshold = args.get('score_threshold', '40')
    raw_window = args.get('window_hours', '6')
    if overrides.get('score_threshold') not in (None, ''):
        raw_threshold, sources['score_threshold'] = overrides['score_threshold'], TENANT_CONFIG_LIST
    if overrides.get('window_hours') not in (None, ''):
        raw_window, sources['window_hours'] = overrides['window_hours'], TENANT_CONFIG_LIST

    if str(raw_threshold).strip().lower() == 'off':
        threshold = None
    else:
        threshold = _to_float(raw_threshold)
        if threshold is None:
            raise ValueError(f'Invalid score_threshold value from {sources["score_threshold"]}: '
                             f'{raw_threshold!r}')
    window_hours = _to_float(raw_window)
    if window_hours is None or window_hours <= 0:
        raise ValueError(f'Invalid window_hours value from {sources["window_hours"]}: {raw_window!r}')
    return threshold, window_hours, sources


def fetch_batch(cutoff_ms: int, search_from: int, batch_size: int) -> dict:
    """Fetch one page of unstarred New incidents created at or before cutoff_ms.

    OFFSET pagination. get_incidents has NO sort capability — any sort_by_*
    key in request_data is silently ignored (verified against the tenant API,
    Jun 2026), so results come back in arbitrary order. Keyset pagination on
    creation_time is therefore unsafe: on an unordered page, advancing a cursor
    below the page's minimum creation_time skips every un-returned row above it,
    which is exactly how the age-eligible low-score backlog went unscanned.
    Plain offset pagination (fixed filter, growing search_from) is the only way
    to cover the whole age-eligible set when the API will not order results.
    Deep offsets do get progressively slower, but max_batches bounds the cost
    and closed cases drop out of status=new between runs, so the offset window
    keeps advancing through fresh cases run over run.

    Contract notes (confirmed against tenant, Jun 2026):
      - status enum is case-insensitive here: both "new" and "New" match (the
        earlier "New matches zero rows" claim was wrong).
      - `in` operator -> array value; `lte` -> scalar value.
      - creation_time is epoch milliseconds; filterable server-side.
      - aggregated_score is NOT filterable server-side -> gated client-side.
    """
    body = json.dumps({
        'request_data': {
            'filters': [
                {'field': 'status', 'operator': 'in', 'value': ['new']},
                {'field': 'starred', 'operator': 'eq', 'value': False},
                {'field': 'creation_time', 'operator': 'lte', 'value': int(cutoff_ms)},
            ],
            'fields': FIELDS,
            'search_from': int(search_from),
            'search_to': int(search_from) + int(batch_size)
        }
    })
    result = execute_command('core-api-post', {'uri': API_URI, 'body': body})
    if isinstance(result, list):
        result = result[0] if result else {}
    return result


def main() -> None:
    """Select the cases eligible for auto-close, close them (or report them in a dry run) and write the rows."""
    args = demisto.args()

    # Policy default is 40 (close cases scored 40 or below) and 6 hours. The JOB
    # passes both from SOCOptimizationConfig_V3; a tenant value set with
    # SOCFWConfig command=triage wins over either.
    try:
        threshold, window_hours, sources = resolve_settings(args, tenant_triage())
    except ValueError as e:
        return_error(str(e))
        return
    threshold_label = 'off' if threshold is None else threshold
    if sources['score_threshold'] != 'argument':
        threshold_label = f'{threshold_label} ({sources["score_threshold"]})'
    window_label = f'{window_hours}h'
    if sources['window_hours'] != 'argument':
        window_label = f'{window_label} ({sources["window_hours"]})'
    # max_batches caps offset depth per run. With offset pagination each batch
    # is O(offset), so this is a COST ceiling, not a "drain the whole backlog in
    # one run" knob — large backlogs drain over repeated scheduled runs as closed
    # cases leave status=new. Keep it modest (deepest offset = max_batches*100);
    # the wall-clock guard (MAX_RUNTIME_SECONDS) is the real timeout backstop.
    max_batches = args.get('max_batches', '20')

    try:
        max_batches = int(max_batches)
    except (ValueError, TypeError):
        max_batches = 20
    if max_batches < 1:
        max_batches = 20

    # batch_size is tunable but hard-capped at the get_incidents per-request
    # ceiling of 100, and floored at 1. Junk/blank falls back to BATCH_SIZE.
    try:
        batch_size = int(args.get('batch_size', BATCH_SIZE))
    except (ValueError, TypeError):
        batch_size = BATCH_SIZE
    batch_size = max(1, min(batch_size, BATCH_SIZE))

    # dry_run = Shadow Mode for triage: select eligible cases and report what
    # WOULD close, but emit nothing to the close path so the JOB closes nothing.
    dry_run = str(args.get('dry_run', 'false')).strip().lower() in ('true', '1', 'yes')

    # domains scopes which case domain(s) this run cleans up. Default 'security'.
    # 'all' disables the gate (every case, undomained included); a specific set
    # only closes cases whose incident_domain is in it. Enforced client-side
    # because get_incidents cannot filter incident_domain server-side.
    try:
        match_all_domains, allowed_domains = parse_domains(args.get('domains', 'security'))
    except ValueError as e:
        return_error(str(e))
    domain_scope_label = 'all' if match_all_domains else ','.join(sorted(allowed_domains))

    # Read once per run. A live run that cannot read the verdicts closes
    # nothing: closing is the one thing here that a person may have to undo.
    ai_flagged, ai_check_error = ai_flagged_cases()
    if ai_flagged is None:
        if not dry_run:
            return_error(f'Auto triage closed nothing: the NIST IR case verdicts could not be '
                         f'read, so a case the AI flagged could be closed. {ai_check_error}')
            return
        ai_flagged = {}

    # creation_time from the API is epoch milliseconds (13-digit).
    cutoff_ms = int((time.time() - (window_hours * 3600)) * 1000)

    passed = []
    skipped = []
    total_scanned = 0
    batches_run = 0
    search_from = 0  # offset into the age-eligible result set; grows each batch
    run_start = time.time()
    budget_hit = False

    rows = []
    closed_ok = []
    closed_fail = []
    close_minutes, close_category = close_value()

    def close_batch(selected: list) -> bool:
        """Close one page's passing cases, in-process, before the next fetch.

        Fetch and close share one wall-clock budget, and deep offset pagination
        gets progressively slower. Closing only after the whole backlog is
        fetched means a large tenant spends the entire budget fetching and
        enters the close loop already over it — closing nothing, every run,
        with no progress for the next run to resume from.

        Closing per batch makes partial progress real: whatever was fetched has
        also been closed, those cases drop out of status=new, and the next run
        starts from a shallow offset.

        Returns True when the budget is exhausted and the run should stop.
        """
        for inc in selected:
            incident_id = str(inc.get('incident_id', ''))
            if not incident_id:
                continue

            if dry_run:
                # Select only — close nothing. Row tagged shadow so the shadow
                # value-metrics path can show what WOULD have closed.
                success, err = True, ''
            else:
                if time.time() - run_start > MAX_RUNTIME_SECONDS:
                    demisto.debug(f'Runtime budget hit during close after '
                                  f'{len(closed_ok)} closes; stopping with partial progress.')
                    return True
                success, err = close_case(incident_id)

            if success:
                closed_ok.append(incident_id)
            else:
                closed_fail.append({'incident_id': incident_id, 'error': err})

            rows.append({
                'timestamp': str(int(time.time())),
                'event_type': 'auto_triage',
                'universal_command': 'auto_close_incident',
                'action_taken': 'auto_triage_would_close' if dry_run else 'auto_triage_closed',
                'action_status': 'dry_run' if dry_run else ('success' if success else 'error'),
                'execution_mode': 'shadow' if dry_run else 'production',
                'shadow_mode_state': 'shadow' if dry_run else 'not_applicable',
                'lifecycle': 'AUTO_TRIAGE',
                'phase': 'triage',
                'run_id': RUN_ID,
                'vendor': CLOSE_VENDOR,
                'vendor_command': CLOSE_COMMAND,
                'action_time_minutes': close_minutes if success else 0,
                'action_time_category': close_category,
                'incident_id': incident_id,
                'incident_domain': inc.get('incident_domain', ''),
                'aggregated_score': str(inc.get('aggregated_score', '')),
                'tags': ['auto_triage_would_close' if dry_run else 'auto_triage_closed'],
                'has_error': (not dry_run and not success),
                'error_type': '' if (dry_run or success) else 'update_incident_failed',
                'error_message': '' if (dry_run or success) else err
            })
        return False

    for batch_num in range(max_batches):
        # Wall-clock guard: stop before the Docker automation timeout. Returning
        # partial progress is safe — the JOB closes what we found, those cases
        # leave status=new, and the next run resumes from a shallow offset.
        if time.time() - run_start > MAX_RUNTIME_SECONDS:
            budget_hit = True
            demisto.debug(f'Runtime budget {MAX_RUNTIME_SECONDS}s hit after '
                          f'{batches_run} batches; stopping with partial progress.')
            break
        try:
            result = fetch_batch(cutoff_ms, search_from, batch_size)
        except Exception as e:
            # If the very first fetch fails we have scanned nothing — that is an
            # auth/API failure (e.g. 401 unauthorized), NOT an empty backlog.
            # Surface it loudly; a silent zero here is indistinguishable from
            # "nothing to close" and hid a gateway 401 for an entire session.
            if batches_run == 0:
                return_error(f'get_incidents failed on the first batch; nothing was '
                             f'scanned. This is an API/auth failure, not an empty '
                             f'backlog. Underlying error: {e}')
            # Mid-run failure: stop and report what we have, but make the partial
            # state explicit rather than swallowing it.
            demisto.debug(f'Batch {batch_num} API call failed after {batches_run} '
                          f'batches: {e}')
            break

        incidents = demisto.get(result, 'response.reply.incidents')
        if not incidents:
            incidents = demisto.get(result, 'reply.incidents')
        if not incidents:
            demisto.debug(f'Batch {batch_num}: no incidents returned, stopping.')
            break

        batches_run += 1
        total_scanned += len(incidents)
        pending = []

        for inc in incidents:
            # One malformed incident must never abort the run and leave the rest
            # of the backlog unprocessed.
            try:
                incident_id = inc.get('incident_id', 'unknown')
                aggregated_score = _to_float(inc.get('aggregated_score'))
                manual_score = inc.get('manual_score')
                creation_time = inc.get('creation_time', 0)
                try:
                    creation_time = int(creation_time)
                except (ValueError, TypeError):
                    creation_time = 0

                # HARD SAFETY BACKSTOP — never auto-close a starred case.
                # This does not trust the server-side starred filter; it
                # independently confirms the case is unstarred and fails closed
                # if it cannot. Checked first so a starred case can never reach
                # any close path regardless of score/age.
                if not _is_unstarred(inc.get('starred')):
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f"starred guard: starred={inc.get('starred')!r} not confirmed unstarred"
                    })
                    continue

                # HARD SAFETY BACKSTOP — never close a case that isn't still 'new'.
                # Mirrors the starred backstop: does not trust the server-side
                # status filter, re-confirms from the returned record, and fails
                # closed. An in-progress / under-investigation / resolved case can
                # never reach the close call even if the server filter ever returns
                # one. Confirmed: get_incidents returns status as lowercase 'new'.
                status_val = str(inc.get('status', '')).strip().lower()
                if status_val != 'new':
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f"status guard: status={inc.get('status')!r} not confirmed 'new'"
                    })
                    continue

                # Domain scope gate. Unless the run is 'all', only close cases
                # whose incident_domain is in the selected set; undomained cases
                # fail here and are cleaned only by an 'all' run.
                incident_domain = inc.get('incident_domain')
                if not domain_allowed(incident_domain, match_all_domains, allowed_domains):
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f"domain {incident_domain!r} not in scope [{domain_scope_label}]"
                    })
                    continue

                # Skip if an analyst manually scored it (null unless set).
                if manual_score is not None:
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f'manual_score is set ({manual_score})'
                    })
                    continue

                # Never close a case the NIST IR case analysis said a person has
                # to see. Checked before the score, which cannot tell these apart.
                ai_reason = ai_flagged.get(str(incident_id))
                if ai_reason:
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': ai_reason
                    })
                    continue

                # Skip if the score is missing. RECORDED (was a silent continue):
                # a silent drop here made 201 scanned / 0 passed / 0 skipped
                # indistinguishable from "missing score field" vs "above
                # threshold" and hid the real cause for a whole session.
                # With the score off (threshold None) neither score check applies.
                if threshold is not None and aggregated_score is None:
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': None,
                        'reason': 'aggregated_score missing/None on returned case'
                    })
                    continue

                # Skip if the score is above threshold. RECORDED for the same reason.
                if threshold is not None and aggregated_score > threshold:
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f'aggregated_score {aggregated_score} > threshold {threshold}'
                    })
                    continue

                # Defensive client-side age guard (the server-side filter already
                # constrains this, but never auto-close something inside the window).
                if creation_time > cutoff_ms:
                    skipped.append({
                        'incident_id': incident_id,
                        'aggregated_score': aggregated_score,
                        'reason': f'creation_time {creation_time} is within {window_hours}h window'
                    })
                    continue

                passed.append(inc)
                pending.append(inc)
            except Exception as e:
                demisto.debug(f"Skipping incident {inc.get('incident_id', 'unknown')}: {e}")
                continue

        if close_batch(pending):
            budget_hit = True
            break

        # A short page means the age-eligible set is exhausted.
        if len(incidents) < batch_size:
            break
        # Advance the offset to the next page. Cases closed by this batch leave
        # status=new, so the age-eligible set shrinks underneath the offset —
        # advancing by batch_size can skip rows. They are not lost: the next
        # scheduled run re-scans from a shallow offset.
        search_from += batch_size

    # One dataset write per run with the actual per-case outcomes. Cases are
    # already closed by this point and this job sits on the Foundation chain, so
    # a write failure is reported through the results rather than raised.
    dataset_write_error = ''
    if rows:
        try:
            execute_command(
                DATASET_WRITER_COMMAND,
                {
                    'using': DATASET_WRITER_INSTANCE,
                    'JSON': json.dumps(rows)
                }
            )
        except Exception as e:
            if is_writer_unavailable(e):
                dataset_write_error = (
                    f"execution metrics not recorded — '{DATASET_WRITER_COMMAND}' is "
                    f"unavailable. Install the SOC Framework pack and configure an "
                    f"instance of SOC Framework Dataset Writer named "
                    f"'{DATASET_WRITER_INSTANCE}'."
                )
            else:
                dataset_write_error = f'execution metrics not recorded — {e}'
            demisto.debug(dataset_write_error)

    outputs = {
        'dry_run': dry_run,
        'score_threshold': 'off' if threshold is None else threshold,
        'window_hours': window_hours,
        'settings_from': sources,
        'skipped_incidents': skipped,
        'passed_count': len(passed),
        'closed_count': len(closed_ok),
        'failed_count': len(closed_fail),
        'closed_ids': closed_ok[:500],      # capped sample for visibility
        'failed': closed_fail[:200],        # capped sample for visibility
        'skipped_count': len(skipped),
        'total_scanned': total_scanned,
        'batches_run': batches_run,
        'budget_hit': budget_hit,
        'dataset_write_error': dataset_write_error,
        'kept_open_for_ai_verdict': len([s for s in skipped
                                         if str(s.get('reason', '')).startswith('AI verdict')]),
        'ai_verdict_check_error': ai_check_error
    }
    if dry_run:
        outputs['would_close_count'] = len(passed)
        outputs['would_close_ids'] = closed_ok[:500]

    budget_note = (' [runtime budget hit — partial run, next run resumes]'
                   if budget_hit else '')
    metrics_note = f'. WARNING: {dataset_write_error}' if dataset_write_error else ''
    metrics_note += (f'. {outputs["kept_open_for_ai_verdict"]} kept open on an AI case verdict'
                     if outputs['kept_open_for_ai_verdict'] else '')
    if ai_check_error:
        metrics_note += f'. WARNING: AI verdicts not checked - {ai_check_error}'

    if dry_run:
        readable = (
            f'DRY RUN — would close {len(passed)} case(s); closed 0. '
            f'{len(skipped)} skipped (domains: {domain_scope_label}, threshold: {threshold_label}, '
            f'window: {window_label}, scanned: {total_scanned} across {batches_run} '
            f'batches){budget_note}{metrics_note}. Set dry_run=false to close for real.'
        )
    else:
        readable = (
            f'Auto triage: closed {len(closed_ok)}, failed {len(closed_fail)}, '
            f'{len(skipped)} skipped (domains: {domain_scope_label}, threshold: {threshold_label}, '
            f'window: {window_label}, scanned: {total_scanned} across {batches_run} '
            f'batches){budget_note}{metrics_note}'
        )

    return_results(CommandResults(
        outputs_prefix='AutoTriage',
        outputs=outputs,
        readable_output=readable
    ))


if __name__ in ('__main__', '__builtin__', 'builtins'):
    main()
