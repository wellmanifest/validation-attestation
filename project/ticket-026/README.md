# Ticket 026: Publish versioned criterion evidence PR-18.json for VA-READBACK-01

- **ID**: ticket-026
- **Owner**: tom-sapletta-com
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Publish versioned read-only criterion evidence `docs/evidence/PR-18.json` (`wellmanifest.urg/criterion-evidence-record/v1alpha1`) binding all three `wellmanifest/validation-attestation/va-readback-01` `P01` criteria (`#primary:a7e59ee471caabac`, `#r61-check-coverage:d39a1fd50d2137e5`, `#r64-contract-receipt:1235570b27af9994`) to merged PR #18 (`f74458913d04ed2e8dca695feb3862110f9ccf62`, `app/ifuri-validator-agent` review `PRR_kwDOT4c6r88AAAABhgE5Fw`), pinning `src/publication_readback.py`, `src/check_runs.py`, and `src/attestation_check.py` SHA-256 without granting execution authority or formal acceptance (`production_gate: HOLD`).

## Acceptance criteria

- [x] AC-01: `docs/evidence/PR-18.json` passes strict duplicate-key JSON, SHA-256 pin, distinct verifier, and `HOLD` flag checks in `tests/test_publication_readback.py`.
- [x] AC-02: Full `tests/` unittest suite passes with 0 failures.
- [x] AC-03: `./project/governance-check.sh` and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
