# Ticket 024: Disambiguate validate_return_package logical name in DockURI catalog

- **ID**: ticket-024
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Resolve the bare logical-name collision on `validate_return_package` between
`wellmanifest/report` and `wellmanifest/validation-attestation` (Atlas r6.54
Priority C) at the source contract by renaming the catalog entry `id`/`name` in
`profiles/dockuri.json` to `validate_attestation_return_package` while
preserving the distinct URI
`proc://wellmanifest-validation-attestation/validate-return-package/v1`,
`runtimeRef` `src/return_package_validator.py:validate_return_package`, schemas,
effects, tags, and all HOLD invariants.

Authorization: `SESSION_EXECUTION_AUTHORIZATION` (user continuation request
for Atlas r6.54 using `cotutorial` for operational tasks).

## Acceptance criteria

- [ ] AC-01: `profiles/dockuri.json` uses `id`/`name` = `validate_attestation_return_package` while preserving URI `proc://wellmanifest-validation-attestation/validate-return-package/v1`, `runtimeRef`, schemas, effects, tags, and HOLD constants; `tests/test_dockuri_manifest.py` verifies `"validate_return_package" not in by_id` and smoke-invokes via the new key.
- [ ] AC-02: `ruff check tests/test_dockuri_manifest.py` (when available), `python3 -m unittest discover -s tests -q`, `python3 src/attestation_check.py self-test`, and `python3 -m compileall -q src tests` all pass.
- [ ] AC-03: `./project/governance-check.sh` reports `GOV-PASS` with 0 errors and 0 warnings.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
