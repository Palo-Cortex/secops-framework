#!/usr/bin/env python3
"""Fail if a changed correlation rule has more XQL-practice findings than on main.

The rules on main do not all follow docs/contributing/xql-practices-for-rules.md
yet, so failing on every finding would block every rule change. Instead each
rule a change adds or edits is compared with its version on the base branch:
for every finding, the count may stay the same or go down, never up. A new
rule must have none. Old findings go as rules are worked on.

Findings:

  alter-before-filter               an alter runs before the first filter, or there is no filter
  function-on-raw-column-in-filter  a filter wraps a function around a dataset column
  repeated-extraction               the same json_extract*/to_json_string call three or more times
  dedup-before-fields               dedup runs before any fields stage
  config-case-sensitive             the query sets config case_sensitive
  no-contract                       no contract in schemas/vendors names the rule

Commented-out XQL (the CIE block) is not read.

Usage::

    python tools/check_rule_xql_practices.py Packs/<pack>             # changed rules against origin/main
    python tools/check_rule_xql_practices.py Packs/<pack> --base origin/main
    python tools/check_rule_xql_practices.py --all                    # list every rule's findings, never fails
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_ruff_no_new import added_findings as gained  # noqa: E402  (the same ratchet rule)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = "schemas/vendors"

EXTRACTION = re.compile(r"\b(?:json_extract\w*|to_json_string)\s*\(")
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
NAME = re.compile(r"[A-Za-z_]\w*")
# An extraction written this many times or more should be computed once and reused.
REPEAT_LIMIT = 3
NOT_FUNCTIONS = {"in", "not", "and", "or"}
NOT_COLUMNS = NOT_FUNCTIONS | {"null", "true", "false", "contains"}


def _string_end(xql: str, start: int) -> int:
    """Index just past the double-quoted string that opens at start."""
    i = start + 1
    while i < len(xql) and xql[i] != '"':
        i += 2 if xql[i] == "\\" else 1
    return i + 1


def _without_comments(xql: str) -> str:
    """The query with // and /* */ comments removed; comment markers inside strings are kept."""
    out, i = [], 0
    while i < len(xql):
        if xql[i] == '"':
            end = _string_end(xql, i)
            out.append(xql[i:end])
            i = end
        elif xql.startswith("/*", i):
            close = xql.find("*/", i + 2)
            i = len(xql) if close < 0 else close + 2
            out.append(" ")
        elif xql.startswith("//", i):
            newline = xql.find("\n", i)
            i = len(xql) if newline < 0 else newline
        else:
            out.append(xql[i])
            i += 1
    return "".join(out)


def _split(text: str, separator: str) -> list[str]:
    """Split on a separator character that is outside strings and brackets."""
    parts, current, depth, i = [], [], 0, 0
    while i < len(text):
        char = text[i]
        if char == '"':
            end = _string_end(text, i)
            current.append(text[i:end])
            i = end
            continue
        depth += char in "(["
        depth -= char in ")]"
        if char == separator and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


def stages(xql: str) -> list[str]:
    """The query's stages in order, comments removed, each starting with its stage name."""
    return _split(_without_comments(xql), "|")


def _kind(stage: str) -> str:
    """A stage's name: dataset, filter, alter, fields, dedup, config and so on."""
    return stage.split()[0].lower()


def _blank_strings(text: str) -> str:
    """The text with the content of every string removed, so names inside strings are not read as columns."""
    out, i = [], 0
    while i < len(text):
        if text[i] == '"':
            out.append('""')
            i = _string_end(text, i)
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _call_end(text: str, open_bracket: int) -> int:
    """Index just past the bracket that closes the one at open_bracket."""
    depth, i = 0, open_bracket
    while i < len(text):
        if text[i] == '"':
            i = _string_end(text, i)
            continue
        depth += text[i] == "("
        depth -= text[i] == ")"
        i += 1
        if depth == 0:
            break
    return i


def _assigned(alter: str) -> set[str]:
    """The column names an alter stage sets."""
    body = alter.split(None, 1)[1] if len(alter.split(None, 1)) > 1 else ""
    return {part.split("=", 1)[0].strip().strip("`") for part in _split(body, ",") if "=" in part}


def _wraps_raw_column(filter_stage: str, computed: set[str]) -> bool:
    """True when the filter calls a function on a column no earlier alter produced."""
    text = _blank_strings(filter_stage[len("filter"):])
    for call in CALL.finditer(text):
        if call.group(1).lower() in NOT_FUNCTIONS:
            continue
        arguments = text[call.end():_call_end(text, call.end() - 1) - 1]
        functions = {c.group(1) for c in CALL.finditer(arguments)}
        columns = set(NAME.findall(arguments)) - functions - computed
        if any(c.lower() not in NOT_COLUMNS for c in columns):
            return True
    return False


def _repeated_extractions(query: str) -> int:
    """How many distinct json_extract*/to_json_string calls appear three or more times."""
    calls: Counter = Counter()
    i = 0
    while True:
        match = EXTRACTION.search(query, i)
        if not match:
            break
        end = _call_end(query, match.end() - 1)
        calls[re.sub(r"\s+", "", query[match.start():end])] += 1
        i = match.end()
    return sum(1 for count in calls.values() if count >= REPEAT_LIMIT)


def xql_findings(xql: str) -> Counter:
    """Findings in one query, counted by name."""
    found: Counter = Counter()
    computed: set[str] = set()
    seen_filter = seen_fields = False
    alter_first = False
    ordered = stages(xql)
    for stage in ordered:
        kind = _kind(stage)
        if kind == "config" and "case_sensitive" in stage:
            found["config-case-sensitive"] += 1
        elif kind == "alter":
            alter_first = alter_first or not seen_filter
            computed |= _assigned(stage)
        elif kind == "filter":
            seen_filter = True
            found["function-on-raw-column-in-filter"] += _wraps_raw_column(stage, computed)
        elif kind == "fields":
            seen_fields = True
        elif kind == "dedup":
            found["dedup-before-fields"] += not seen_fields
    found["alter-before-filter"] += alter_first
    found["repeated-extraction"] += _repeated_extractions(" | ".join(ordered))
    return +found


def rule_findings(rule_text: str, has_contract: bool) -> Counter:
    """Findings for one correlation rule file."""
    found = xql_findings(yaml.safe_load(rule_text).get("xql_query") or "")
    if not has_contract:
        found["no-contract"] += 1
    return found


def _names(node: object) -> set[str]:
    """Every rule name under a contract's correlation_rules, whether it is a list or one rule."""
    if isinstance(node, list):
        return set().union(*[_names(item) for item in node]) if node else set()
    if isinstance(node, dict):
        own = {node["name"]} if isinstance(node.get("name"), str) else set()
        return own | _names([v for v in node.values() if isinstance(v, (list, dict))])
    return set()


def contracted_rules(contracts: Iterable[str]) -> set[tuple[str, str]]:
    """(pack, rule name) for every correlation rule a contract declares."""
    pairs = set()
    for text in contracts:
        contract = yaml.safe_load(text) or {}
        pairs |= {(contract.get("pack"), name) for name in _names(contract.get("correlation_rules"))}
    return pairs


def _git(*args: str) -> subprocess.CompletedProcess:
    """Run git in the repo root without raising on a non-zero exit."""
    return subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=False)


def _contracts_here() -> set[tuple[str, str]]:
    """Contracted rules in the working tree."""
    return contracted_rules(p.read_text() for p in sorted((REPO_ROOT / CONTRACTS).glob("*/*.yaml")))


def _contracts_at(base: str) -> set[tuple[str, str]]:
    """Contracted rules on the base branch."""
    paths = _git("ls-tree", "-r", "--name-only", base, "--", CONTRACTS).stdout.splitlines()
    return contracted_rules(_git("show", f"{base}:{p}").stdout for p in paths if p.endswith(".yaml"))


def _findings(path: str, text: str, contracts: set[tuple[str, str]]) -> Counter:
    """Findings for the rule at a repo-relative path, given its text and the contracts to check against."""
    name = yaml.safe_load(text).get("name")
    return rule_findings(text, (Path(path).parts[1], name) in contracts)


def changed_rules(pack: str, base: str) -> list[str]:
    """Rule files under the pack that differ from base or are not tracked yet."""
    folder = f"{pack.rstrip('/')}/CorrelationRules"
    changed = _git("diff", "--name-only", "--diff-filter=ACMR", base, "--", folder).stdout.splitlines()
    new = _git("ls-files", "--others", "--exclude-standard", "--", folder).stdout.splitlines()
    return sorted({p for p in changed + new if p.endswith((".yml", ".yaml"))})


def _summary(counts: dict[str, int]) -> str:
    """Counts as "name n, name n"."""
    return ", ".join(f"{name} {n}" for name, n in sorted(counts.items())) or "none"


def _list_all() -> int:
    """Print every rule's findings."""
    contracts = _contracts_here()
    for path in sorted(REPO_ROOT.glob("Packs/*/CorrelationRules/*.yml")):
        relative = path.relative_to(REPO_ROOT).as_posix()
        print(f"{relative}: {_summary(_findings(relative, path.read_text(), contracts))}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Check each changed rule in the packs given; print the failures and return the exit code."""
    parser = argparse.ArgumentParser(description="Fail if a changed correlation rule gained XQL-practice findings.")
    parser.add_argument("packs", nargs="*", help="pack folders, e.g. Packs/soc-crowdstrike-falcon")
    parser.add_argument("--base", default="origin/main", help="branch or commit to compare against")
    parser.add_argument("--all", action="store_true", help="list the findings of every rule and exit 0")
    args = parser.parse_args(argv)
    if args.all:
        return _list_all()

    rules = [path for pack in args.packs for path in changed_rules(pack, args.base)]
    if not rules:
        print("OK    no correlation rule changed")
        return 0
    here, there = _contracts_here(), _contracts_at(args.base)
    failures = []
    for path in rules:
        shown = _git("show", f"{args.base}:{path}")
        base = _findings(path, shown.stdout, there) if shown.returncode == 0 else Counter()
        head = _findings(path, (REPO_ROOT / path).read_text(), here)
        added = gained(base, head)
        if added:
            where = f"more than on {args.base}" if shown.returncode == 0 else "in a new rule"
            failures.append(f"{path}: {_summary(added)} {where}")
        else:
            print(f"OK    {path}: {_summary(head)}")
    if failures:
        print("RULES WITH MORE XQL-PRACTICE FINDINGS THAN ON THE BASE BRANCH:")
        for failure in failures:
            print(f"  {failure}")
        print("\nFix the contract in schemas/vendors and emit the rule again; never edit the emitted rule. "
              "See docs/contributing/xql-practices-for-rules.md.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
