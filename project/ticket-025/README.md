# Ticket 025: Add read-only Wellman acceptance gate verifier for Atlas r6.55

- **ID**: ticket-025
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement a stdlib-only read-only acceptance gate verifier for Atlas r6.55
`WELLMAN-GATE.md` (`src/wellman_gate_verifier.py`) plus isolated synthetic
fixture tests (`tests/test_wellman_gate_acceptance.py`).

Enforces distinct `COMPLIANT` / `NONCOMPLIANT` / `NOT_RUN` outcomes,
independent producer vs verifier separation, strict permission/scope and
read-only checks, idempotent replay vs conflicting duplicate event detection,
dynamic secret/host-path leakage checks, and versioned criterion evidence
binding strictly separated from gate observability while keeping all HOLD
invariants (`authority: false`, `auto_import: false`, `execution_allowed: false`,
`acceptance_granted: false`, `production_gate: "HOLD"`).

Authorization: `SESSION_EXECUTION_AUTHORIZATION` (user continuation request
for Atlas r6.55 using `cotutorial` for operational tasks).

## Acceptance criteria

- [ ] AC-01: `src/wellman_gate_verifier.py` provides `verify_wellman_gate_audit` and `evaluate_synthetic_fixture_dir` (stdlib-only, read-only, no symlink traversal, no command execution, canonical SHA-256 `verdict_digest`, strict HOLD invariants).
- [ ] AC-02: `tests/test_wellman_gate_acceptance.py` covers compliant/noncompliant real-bytes fixtures, `NOT_RUN` never passing as `COMPLIANT`, self-attestation rejection, scope/permission denial, read-only violation, idempotent vs conflicting replay, secret/host-path rejection, and criterion binding separation; full test suite, `attestation_check.py self-test`, `compileall`, and `ruff check` pass.
- [ ] AC-03: `./project/governance-check.sh` reports `GOV-PASS` with 0 errors and 0 warnings.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
