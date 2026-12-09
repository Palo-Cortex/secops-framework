"""check_rule_xql_practices: a changed correlation rule may not gain XQL-practice findings."""
import os
import sys
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_rule_xql_practices import (  # noqa: E402
    contracted_rules,
    gained,
    rule_findings,
    stages,
    xql_findings,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

CLEAN = """dataset = example_alerts_raw
| filter product = "epp" and status != "resolved"
| alter vendor_name = "Example", product_name = "EDR"
| alter raw = to_json_string(rawJSON)
| alter host = json_extract_scalar(raw, "$.device.hostname"), user = json_extract_scalar(raw, "$.user")
| filter lowercase(host) != "lab-host"
| fields _time, vendor_name, product_name, host, user
"""


def rule(xql: str, name: str = "SOC Example - All Alerts") -> str:
    """A correlation rule file holding the query."""
    return yaml.safe_dump({"name": name, "execution_mode": "SCHEDULED", "xql_query": xql})


# --- reading the query -------------------------------------------------------

def test_stages_split_on_pipes_outside_strings_and_brackets():
    xql = ('dataset = x\n| filter a ~= "one|two"\n| alter b = if(c in ("p|q"), 1, 0)\n'
           '| join (dataset = y | fields k) as j j.k = k')
    assert [s.split()[0] for s in stages(xql)] == ["dataset", "filter", "alter", "join"]


def test_comments_are_not_stages_and_a_commented_block_is_ignored():
    xql = ('dataset = x\n// | dedup a\n| filter a = "b" // why\n'
           '/* | join (dataset = m | dedup k) as m m.k = k\n| alter z = 1 */\n'
           '| alter c = "http://example.test/*not a comment*/"')
    found = stages(xql)
    assert [s.split()[0] for s in found] == ["dataset", "filter", "alter"]
    assert "http://example.test/*not a comment*/" in found[2]


def test_a_query_that_follows_the_checklist_has_no_findings():
    assert xql_findings(CLEAN) == Counter()


# --- one test per finding ----------------------------------------------------

def test_an_alter_before_the_first_filter_is_a_finding():
    xql = 'dataset = x\n| alter vendor_name = "Example"\n| filter product = "epp"'
    assert xql_findings(xql) == Counter({"alter-before-filter": 1})


def test_alters_with_no_filter_at_all_are_the_same_finding():
    assert xql_findings('dataset = x\n| alter a = lowercase(b)\n| fields a') == Counter({"alter-before-filter": 1})


def test_a_function_around_a_raw_column_in_a_filter_is_a_finding():
    xql = ('dataset = x\n| filter product = "idp"\n'
           '| filter severity_name = null or lowercase(severity_name) != "informational"')
    assert xql_findings(xql) == Counter({"function-on-raw-column-in-filter": 1})


def test_a_function_around_a_computed_column_in_a_filter_is_not():
    xql = ('dataset = x\n| filter type = "a"\n| alter reason = lowercase(reasonCode)\n'
           '| filter arrayindex(regextract(reason, "(hold)"), 0) != null')
    assert xql_findings(xql) == Counter()


def test_in_lists_and_grouping_brackets_in_a_filter_are_not_functions():
    xql = 'dataset = x\n| filter (a in ("p", "q") or b not in ("r")) and not (c = "s")'
    assert xql_findings(xql) == Counter()


def test_the_same_extraction_three_times_is_a_finding_and_twice_is_not():
    three = ('dataset = x\n| filter a = "b"\n'
             '| alter p = json_extract_array(m, "$."), q = arraystring(json_extract_array(m,  "$."), ",")\n'
             '| alter r = json_extract_array(m, "$.")\n'
             '| alter s = to_json_string(n), t = to_json_string(n)')
    assert xql_findings(three) == Counter({"repeated-extraction": 1})


def test_each_repeated_expression_counts_once_including_a_nested_one():
    xql = ('dataset = x\n| filter a = "b"\n| alter p = json_extract_scalar(to_json_string(rawJSON), "$.p"),'
           ' q = json_extract_scalar(to_json_string(rawJSON), "$.q"),'
           ' r = json_extract_scalar(to_json_string(rawJSON), "$.r")')
    assert xql_findings(xql) == Counter({"repeated-extraction": 1})


def test_dedup_before_any_fields_stage_is_a_finding():
    xql = 'dataset = x\n| filter k != null\n| dedup k by asc rank\n| fields k, rank'
    assert xql_findings(xql) == Counter({"dedup-before-fields": 1})


def test_dedup_after_fields_is_not():
    assert xql_findings('dataset = x\n| filter k != null\n| fields k, rank\n| dedup k by asc rank') == Counter()


def test_config_case_sensitive_is_a_finding():
    xql = 'config case_sensitive = false\n| dataset = x\n| filter cat = "a"'
    assert xql_findings(xql) == Counter({"config-case-sensitive": 1})


def test_a_rule_with_no_contract_is_a_finding():
    assert rule_findings(rule(CLEAN), has_contract=False) == Counter({"no-contract": 1})
    assert rule_findings(rule(CLEAN), has_contract=True) == Counter()


# --- contracts ---------------------------------------------------------------

def test_contracted_rules_reads_list_and_single_rule_contracts():
    as_list = "pack: soc-example\ncorrelation_rules:\n  - name: SOC Example - One\n  - name: SOC Example - Two\n"
    single = "pack: soc-other\ncorrelation_rules:\n  name: SOC Other - All Alerts\n"
    no_rules = "pack: soc-model-only\nmodeling_rule: {}\n"
    assert contracted_rules([as_list, single, no_rules]) == {
        ("soc-example", "SOC Example - One"), ("soc-example", "SOC Example - Two"),
        ("soc-other", "SOC Other - All Alerts")}


# --- the ratchet ---------------------------------------------------------------

def test_an_untouched_count_passes_and_a_lower_one_passes():
    base = Counter({"alter-before-filter": 1, "repeated-extraction": 3})
    assert gained(base, base) == {}
    assert gained(base, Counter({"repeated-extraction": 1})) == {}


def test_a_new_finding_fails_even_when_another_goes_down():
    base = Counter({"repeated-extraction": 3})
    assert gained(base, Counter({"repeated-extraction": 1, "dedup-before-fields": 1})) == {"dedup-before-fields": 1}


def test_a_new_rule_must_have_no_findings():
    assert gained(Counter(), Counter({"alter-before-filter": 1})) == {"alter-before-filter": 1}


# --- the repo's own rules ------------------------------------------------------

def test_every_rule_in_the_repo_can_be_read():
    rules = sorted(REPO_ROOT.glob("Packs/*/CorrelationRules/*.yml"))
    assert rules
    for path in rules:
        found = stages(yaml.safe_load(path.read_text())["xql_query"])
        assert found[0].split()[0] in ("dataset", "config"), path
        assert all(s.split()[0].isalpha() for s in found), path
