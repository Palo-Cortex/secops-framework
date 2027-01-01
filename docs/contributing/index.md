# Contributing

How a change gets from your editor to a tenant: author it, run the gate, open a pull request, merge, release. Every step is a command in `tools/`, and the gate tells you which one to run when it fails.

## The flow

1. **Branch** from `main`, one concern per branch. A change that spans two packs is still one branch and one PR; per-pack commits are good hygiene, not a rule.
2. **Author** the change. Generated content is never edited by hand: a list emitted from a schema under `schemas/` is changed by editing the schema and re-emitting; a page with a generated banner is changed by editing what it is generated from.
3. **Gate** from the repo root with `povkit exec <tenant> -- python3 tools/check_contribution.py --input Packs/<pack>`. povkit reads the lab tenant's key from your OS credential store and gives it to that one run; it is never in a file. Add the tenant once with `povkit pov add <tenant>`. It runs, per changed pack: contribution normalization, correlation-rule preflight, playbook condition lint, `pack_prep` (rule ids, JSON validity, dependency versions, manifest preflight, `demisto-sdk validate`), `check_contracts`, the pack's unit tests, and the docs coverage check; then framework-wide: `validate_shadow_mode --all` and `prep_docs --check`; then it uploads the pack to that tenant and verifies the content landed. A failure prints what to fix and the command to re-run.
4. **Test on the tenant**, happy and unhappy paths, before opening the PR. The gate proves the content is well-formed; only a run proves it works.
5. **Pull request** against `main`, with exactly one of `version:patch`, `version:minor`, `version:major` when the change should cut a release, and `[skip release]` in the merge commit subject when it should not (the usual case while a release is being collected). No label means patch.
6. **Merge** by squash or rebase; merge commits are rejected. Merging to `main` with a version label cuts an immutable GitHub Release per changed pack and rebuilds `pack_catalog.json`; tenants install releases through the SOC Framework Pack Manager.

## What is gated, and why

| Gate | Fails when | Why it exists |
|---|---|---|
| `normalize_contribution.py` | A tenant export carries `_copy` suffixes, UUID ids, a non-standard version | Exports are not pack files until normalized |
| `correlation_rule_preflight.py` | A rule would be rejected by the platform with an uninformative error | The platform's `101704` says nothing; this says which field |
| `check_issue_field_targets.py` | A correlation rule writes into an issue field the platform owns (the blocked list and the reason for each field: `policies/restricted_issue_fields.json`) | Such a rule saves, installs and alerts without error, but the issue's playbook can be left pending |
| `playbook_condition_lint.py` | Playbook YAML that parses but fails at runtime: a broken `${X / Y}` interpolation, an AND-impossible condition | The playbook editor prevents these by construction; hand-written YAML bypasses it |
| `pack_prep.py` → `demisto-sdk validate --marketplace marketplacev2` | Content breaks the SDK schema | The default marketplace silently skips XSIAM content |
| `check_contracts.py` | A Workflow playbook calls `setIssue`/`setIncident`, or writes another layer's namespace | Layer contracts are what keep lifecycles vendor-generic |
| `run_pack_tests.py` | A test file in the pack or in `tools/` fails, or runs no tests | A test nobody runs protects nothing; each file runs in its own process because the scripts' test stubs collide in a shared one |
| `check_readme_coverage.py` | A pack adds a script, list or list key that no page or README mentions | Capabilities nobody can find do not exist |
| `check_private_content.py` | A prompt body, an input binding or another private pattern (`policies/private_content.json`) lands in the public tree | Reasoning stays in the private repo |
| `check_action_args.py` | A response in `SOCFrameworkActions_V3` names a command or argument the vendor does not have, leaves out a required one, or uses a value the command does not accept | Checked against `policies/vendor_command_specs.json`, built from demisto/content by `build_command_specs.py`. Otherwise a wrong argument only shows up the first time the action runs live |
| `check_rule_xql_practices.py` | A correlation rule the change adds or edits has more XQL-practice findings (an `alter` before the first `filter`, a function wrapped around a dataset column in a `filter`, the same JSON extraction three or more times, `dedup` before `fields`, `config case_sensitive`, no contract naming the rule) than its version on `main`; a new rule must have none | The rules already on `main` do not all meet the practices yet, so the bar is "never worse": findings go as rules are worked on. `--all` lists every rule's findings without failing |
| `validate_shadow_mode.py --all` | A changing action ships live outside the documented policy | Shadow Mode is the safety contract |
| `prep_docs.py --check` | A generated page is stale | The site is built from the repo; drift is a lie on the site |

The CI PR gate runs `check_contribution.py --no-upload` itself, so anything added to the local gate runs on every pull request (the tenant-only steps skip themselves there). It also adds the checks that need the base branch: `check_test_data.py` (test data uses only allowed values), `check_ruff_no_new.py` (a changed file gains no ruff findings, Bandit's rules included, and a touched function has a docstring and type hints), `check_fix_test_fails_on_main.py` (a `fix` pull request's tests fail on `main`) and the `tools/` tests; see [Engineering practices](engineering-practices.md). It does not deploy anywhere: content reaches a tenant from your gate run, and production from a release.

## Describing contract entries

The lifecycle contracts under `schemas/soc-framework/` (`SOCFrameworkPhaseContract_V3`, the per-lifecycle normalize maps) render into the site's contract pages. Any entry may carry a `description:`; when present it appears as a column in the rendered table. Adding descriptions to the entries that lack them is the most useful small docs change there is, and needs no generator change: edit the YAML, re-emit, run `prep_docs.py`.

## Pages in this section

- [Engineering practices](engineering-practices.md): the rules every change follows, the test data to use, and the paths a person reads line by line.
- [Refactoring and keeping the framework lean](refactoring.md): changing structure without changing behaviour, and deciding whether something should exist at all.
- [Writing documentation](writing-docs.md): how pages and READMEs are written, and how to ship a docs change.
- [Tools reference](tools.md): every script under `tools/`, generated from its docstring.
- [Editing vendor contracts](editing-vendor-contracts.md): the per-data-source YAML a vendor pack is generated from.
- [CONTRIBUTING.md](https://github.com/Palo-Cortex/secops-framework/blob/main/CONTRIBUTING.md) on GitHub: contributing content exported from a tenant through the GitHub web UI, with no terminal.
