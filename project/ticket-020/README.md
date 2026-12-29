# Ticket 020: Add read-only DockURI catalog manifest for return validation and readback

- **ID**: ticket-020
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `profiles/dockuri.json` (`wellmanifest.dockuri/manifest/v1`,
`catalog_only_no_execution_grant`, `grants_execution_authority: false`)
declaring the 4 read-only/pure operations for Atlas r6.49 /
`GAP-REG-VALIDATE-RETURN-008` and publication readback, plus conformance tests
in `tests/test_dockuri_manifest.py`. Uses `integration`-owned `profiles/**`
without modifying `.governance/*`, `schemas/*`, `src/check_runs.py`, or foreign
worktrees (`ticket-014`, `ticket-017`).

## Acceptance criteria

- [x] AC-01: `profiles/dockuri.json` declares 4 unique closed read-only/pure operations with `HOLD` non-authority invariants on return-package verdicts.
- [x] AC-02: `tests/test_dockuri_manifest.py` verifies strict JSON, secret-freedom, callable `runtimeRef` resolution, and smoke invocation of `validate_return_package`.
- [x] AC-03: `ruff`, `unittest discover`, `attestation_check.py self-test`, `compileall`, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
