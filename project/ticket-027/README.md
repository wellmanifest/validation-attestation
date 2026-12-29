# Ticket 027: Add read-only independent criterion acceptance verifier for Atlas r6.61

- **ID**: ticket-027
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Add stdlib-only `src/criterion_acceptance_verifier.py` and zero-skip
`tests/test_criterion_acceptance_verifier.py` implementing the Atlas r6.61 P0
Step A1 read-only independent criterion acceptance verifier:
- `verify_criterion_acceptance_attestation(...)` (pure)
- `verify_criterion_evidence_files(...)` (read, symlink-safe)

Out of scope:
- Modifying `profiles/dockuri.json` or existing modules in `src/`.
- Executing external commands, mutating Planfile/live repositories, or recording real acceptance without explicit owner authorization.
- Granting execution, import, approval, acceptance, or production authority.
- Touching foreign worktrees (`ticket-014`, `ticket-017`, `ticket-024`, `ticket-025`, `ticket-026`).

## Acceptance criteria

- [x] AC-01: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_criterion_acceptance_verifier.py -v` passes with 0 skipped tests.
- [x] AC-02: `ruff check`, full `unittest discover`, `src/attestation_check.py self-test`, and `compileall` all pass.
- [x] AC-03: `./project/governance-check.sh`, `wellman check --json`, and native CoTutorial `fleet-check` all pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
