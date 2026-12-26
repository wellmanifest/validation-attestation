# Ticket 016: Reject inverted check run chronology and equal merge cutoff

- **ID**: ticket-016
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Scope task `wellmanifest/validation-attestation/va-readback-01` (r6.4 readback finding on #16):
enforce strict check-run chronology in `src/check_runs.py` and document the ordering rule in
section 4.1 of `spec/VALIDATION_ATTESTATION_STANDARD.md`.

## Acceptance criteria

- [x] AC-01: Any run with `completedAt < startedAt` is rejected fail-closed (`cannot precede startedAt`), while zero-duration runs (`completedAt == startedAt`) remain valid.
- [x] AC-02: Any run finishing at the exact merge cutoff (`completedAt == cutoff`) is treated as `pending`, while finishing strictly before (`completedAt < cutoff`) can satisfy.
- [x] AC-03: Specification section 4.1 explicitly states strict cutoff ordering and inverted chronology rejection.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 58 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
