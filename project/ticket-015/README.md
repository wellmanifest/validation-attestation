# Ticket 015: Evaluate required check runs before merge

- **ID**: ticket-015
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Scope task `wellmanifest/validation-attestation/va-readback-01`: bind required checks to a trusted inventory, exact
head and base, workflow identity and phase.

## Acceptance criteria

- [x] AC-01: A later `skipped` run does not hide a failure before the merge.
- [x] AC-02: Another workflow, head or base, or a run after the merge, satisfies nothing.
- [x] AC-03: The specification keeps benchmark evidence advisory.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 72 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
