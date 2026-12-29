# Ticket 018: Verify pre-publication gate and read-back receipts

- **ID**: ticket-018
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement section 6 pre-publication gate verification and post-publication
read-back verification in `src/publication_readback.py` (Atlas r6.47 P01:
`wellmanifest/validation-attestation/va-readback-01`, `r61-check-coverage`,
`r64-contract-receipt`), reusing `src/attestation_check.py` and
`src/check_runs.py` without modifying `src/check_runs.py` or the v1 attestation
schema.

Non-goals:
- No GitHub API calls or live check-run collection.
- No pull-request approval or merge execution.
- No changes to the `wellmanifest.validation/attestation/v1` schema or existing
  check-run semantics.

## Acceptance criteria

- [x] AC-01: `verify_pre_publication_gate` and `verify_publication_readback`
  enforce exact live-state subject binding, anti-replay nonce/audience checks,
  optional profile principal alignment, required check-run coverage,
  `autonomous-validator-proof` vs `manual-owner-override` distinction, and
  separation between merge proof and independent effect read-back.
- [x] AC-02: Zero-skip unit tests in `tests/test_publication_readback.py` cover
  happy paths, negative cases, post-merge `skipped`-over-`failure` audits, and
  CLI (`pre-publish`, `readback`).
- [x] AC-03: `spec/VALIDATION_ATTESTATION_STANDARD.md` section 6.1 documents
  the contract; `ruff`, `unittest`, `self-test`, `compileall`, and
  `./project/governance-check.sh` pass.

## Verification commands

- `ruff check src/publication_readback.py tests/test_publication_readback.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`
- `PYTHONDONTWRITEBYTECODE=1 python3 src/attestation_check.py self-test`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m compileall -q src tests`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`
