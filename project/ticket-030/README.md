# Ticket 030: enforce-schema-local-urg-markdown-statuses

- **ID**: ticket-030
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Fix Atlas `r6.67` P0 cross-schema URG Markdown status validation in `src/urg_markdown_receipt.py` by replacing the flat `URG_MARKDOWN_ALLOWED_STATUSES` set with exact schema-local `URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA` and `_FAIL_STATUS_SCHEMAS` (supporting `RESOLVED_ADVISORY`, `VERIFIED`, `QUALIFIED`, `READY_FOR_PROPOSAL`, `PASS`, `UNKNOWN`, lifecycle states, and assessment states without a broad cross-schema whitelist).

## Acceptance criteria

- [x] AC-01: Local verification passed (`82` tests `OK`, `ruff check` clean, `ATTEST-PASS`, `GOV-PASS`).

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_*.py'`: `Ran 82 tests in 0.861s — OK`
- `ruff check src/urg_markdown_receipt.py tests/test_urg_markdown_receipt.py`: `All checks passed!`
- `PYTHONDONTWRITEBYTECODE=1 python3 -B src/attestation_check.py self-test`: `ATTEST-PASS`
- `./project/governance-check.sh`: `GOV-PASS: passed (0 errors, 0 warnings)`
- Note: local tests and governance checks are not independent Validator approval, deployment, or formal Atlas acceptance (`0/564`, `HOLD`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | M |
| Estimated effort | 59 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
