# Ticket 031: validate-urg-criterion-reports

- **ID**: ticket-031
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Add read-only structural validation for `wellmanifest.urg/criterion-evidence-gaps/v1alpha1` and `wellmanifest.urg/criterion-evidence-file-audit/v1alpha1` in `src/urg_criterion_report.py` matching `wellmanifest/report/operations/criterion_report.py`, and wire it backwards-compatibly into `src/return_package_validator.py` (13/13 URG schema parity: 2 gap/assessment + 9 Markdown + 2 criterion reports).

## Acceptance criteria

- [x] AC-01: Unit tests, `ruff check`, `attestation_check.py self-test`, and `GOV-PASS` pass.

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_*.py'`: run pre-commit.
- `ruff check src/urg_criterion_report.py src/return_package_validator.py tests/test_urg_criterion_report.py`: run pre-commit.
- `PYTHONDONTWRITEBYTECODE=1 python3 -B src/attestation_check.py self-test`: run pre-commit.
- `./project/governance-check.sh`: run pre-commit.
- Note: local tests and governance checks are not independent approval, deployment, or formal Atlas acceptance (`0/564`, `HOLD`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
