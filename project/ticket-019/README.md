# Ticket 019: Add generic read-only return-package validator across manifest, Scope, Report v2, and URG v1alpha2

- **ID**: ticket-019
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Close Atlas r6.48 `GAP-REG-VALIDATE-RETURN-008` by adding a pure-stdlib,
read-only return-package validator (`src/return_package_validator.py`) combining:
1. Archive & manifest SHA-256 verification (`wellmanifest.report/return-bundle/v1` and `planfile.proposal-reconcile/return-package/v1`).
2. Scope export visibility, provenance, and secret-hygiene audit.
3. Report manifest v2 (and explicit v1) validation with Docs `delivery.plan` binding.
4. URG `gap/v1alpha2` and `assessment/v1alpha1` closed-schema validation.

Does not touch foreign worktrees (`ticket-014`, `ticket-017`), `src/check_runs.py`, or `schemas/*`.

## Acceptance criteria

- [x] AC-01: `validate_return_package` and `validate_return_zip` verify all four layers deterministically without mutating inputs or granting authority.
- [x] AC-02: CLI `verify-zip` emits deterministic JSON with exit codes `0` (`PASS`), `2` (`UNKNOWN`), and `1` (`FAIL`).
- [x] AC-03: Zero-skip unit tests, `attestation_check.py self-test`, `ruff`, `compileall`, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
