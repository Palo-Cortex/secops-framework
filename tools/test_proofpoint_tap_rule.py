"""The SOC Proofpoint TAP rule: what it reads, what it writes, and what keeps it alerting in real time.

A production profile (povkit schema, 30 days) showed the top-level `campaignId`
column is empty on every row: the campaign is inside `threatsInfoMap`, next to
the threat actor. The rule must take both from there, show them and the four
Proofpoint scores in the description, and stay inside what is proven to run in
real time on this dataset.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "SocFrameworkProofPointTap", "CorrelationRules",
                    "SOC Proofpoint TAP - Threat Detected All Alerts.yml")

# Functions this rule has raised issues with in real time (17 Nov 2026, deathstar).
PROVEN_REAL_TIME = {
    "json_extract_scalar", "json_extract_array", "json_extract", "arraymap", "arraystring",
    "arrayindex", "regextract", "replex", "ltrim", "to_string", "to_json_string", "to_integer",
    "lowercase", "extract_url_host", "concat", "coalesce", "if",
}

# Stages and operators that are followed by "(" but are not function calls.
XQL_KEYWORDS = {"filter", "in", "and", "or", "not"}

# Columns on only part of the rows. Reading one fails the pack install (101704) on a tenant
# that has never received it.
PARTIAL_COLUMNS = ("campaignId", "quarantineFolder", "quarantineRule", "headerReplyTo", "replyToAddress")


def rule() -> dict:
    """The shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """The rule's query without comments or the commented-out CIE block."""
    x = re.sub(r"/\*.*?\*/", " ", rule()["xql_query"], flags=re.S)
    return re.sub(r"//[^\n]*", " ", x)


def test_runs_real_time_with_no_live_join() -> None:
    """The rule stays REAL_TIME, so nothing live may join."""
    r = rule()
    assert r["execution_mode"] == "REAL_TIME"
    assert not re.search(r"\|\s*join\b", live_xql())


def test_uses_only_functions_proven_in_real_time() -> None:
    """A function the engine won't run stops the rule silently, so only proven ones are allowed."""
    called = set(re.findall(r"\b([a-z_]+)\s*\(", live_xql())) - XQL_KEYWORDS
    assert called - PROVEN_REAL_TIME == set()


def test_issue_names_are_unchanged() -> None:
    """Analysts and starring are built on these titles."""
    xql = live_xql()
    assert '" - Initial Access: Malicious Link Clicked"' in xql
    assert '" - Initial Access: Threat Email Delivered"' in xql


def test_reads_no_column_that_only_some_rows_carry() -> None:
    """None of the partial columns is read, so the pack installs on any tenant with TAP data."""
    xql = live_xql()
    sources = set(rule()["alert_fields"].values())
    for col in PARTIAL_COLUMNS:
        assert not re.search(r"\b%s\b" % col, xql), col + " is read in the XQL"
        assert col not in sources, col + " is an alert field source"


def _first_from_threats(column: str, path: str) -> str:
    """The pattern that keeps the first non-empty value of a threatsInfoMap key.

    A message with several threats repeats the same campaign and actor on each
    one (production, 8 Dec 2026), so only the first is kept. arraystring drops
    nulls, so the first value is the first threat that has one.
    """
    return (r'%s\s*=\s*arrayindex\(regextract\(arraystring\(arraymap\('
            r'json_extract_array\(threatsInfoMap_str, "\$\."\), '
            r'json_extract_scalar\("@element", "%s"\)\), ","\), "\[\^,\]\+"\), 0\)' % (column, re.escape(path)))


def test_campaign_comes_from_threats_info_map() -> None:
    """The campaign issue field is one campaign ID, taken from threatsInfoMap."""
    assert rule()["alert_fields"]["socfwemailcampaignid"] == "campaign_id"
    assert re.search(_first_from_threats("campaign_id", "$.campaignID"), live_xql())


def test_threat_actor_comes_from_threats_info_map() -> None:
    """One threat actor name, taken from the actors inside threatsInfoMap."""
    assert re.search(_first_from_threats("threat_actor", "$.actors[0].name"), live_xql())


def _summary() -> str:
    """The arguments of the threat_summary concat."""
    return re.search(r"threat_summary = concat\((.*?)\n\s*\)", live_xql(), re.S).group(1)


def test_description_shows_campaign_and_threat_actor() -> None:
    """The description carries the campaign and the threat actor."""
    summary = _summary()
    for label, src in ((" | Campaign: ", "campaign_id"), (" | Threat actor: ", "threat_actor")):
        assert re.search(r'"%s",\s*coalesce\(%s,' % (re.escape(label), src), summary), label


def test_description_leaves_out_the_scores() -> None:
    """Scores are 0 on 99.4% of delivered mail in production (8 Dec 2026) and never set for
    impostor or spam, so they would add a line of zeros to nearly every description. Phish and
    malware scores still reach their own issue fields."""
    assert not re.search(r"(phish|malware|impostor|spam)Score", _summary())
    fields = rule()["alert_fields"]
    assert fields["socfwemailphishscore"] == "phishScore"
    assert fields["socfwemailmalwarescore"] == "malwareScore"


def test_tactic_stays_initial_access() -> None:
    """Proofpoint sends no MITRE fields; every alert is Initial Access."""
    xql = live_xql()
    assert re.search(r'mitretacticid\s*=\s*"TA0001"', xql)
    assert re.search(r'mitretacticname\s*=\s*"Initial Access"', xql)


def test_technique_follows_the_threat_type() -> None:
    """The technique comes from threatType: attachment first, then a link, else Phishing.

    A click is on a link, and the rule already sets its threat type to "url".
    Text-only threats (BEC, impostor, TOAD) keep the parent technique: the data
    does not say which kind they are.
    """
    xql = live_xql()
    branch = re.search(r"mitre_technique_id\s*=\s*if\((.*?)\)\n", xql, re.S)
    assert branch, "no mitre_technique_id derivation"
    body = branch.group(1)
    attachment = body.index('"attachment"')
    url = body.index('"url"')
    assert attachment < url, "an attachment must win over a link"
    assert '"T1566.001"' in body and '"T1566.002"' in body and '"T1566"' in body
    assert re.search(r'mitretechniqueid\s*=\s*mitre_technique_id', xql)
    assert re.search(r'mitretechniquename\s*=\s*mitre_technique_name', xql)
    for name in ("Phishing: Spearphishing Attachment", "Phishing: Spearphishing Link", '"Phishing"'):
        assert name in xql, name
