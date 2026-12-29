# Ticket 032: harden-urg-markdown-receipt-secret-host-path-and-pan-hygiene

- **ID**: ticket-032
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close the Atlas `r6.67` P0 4-way hygiene parity gap in `src/urg_markdown_receipt.py:validate_urg_markdown_receipt` (matching `wellmanifest/report`):
- Recursively scan payloads for secret patterns (`secret_pattern_detected`), host path leaks (`host_path_leak`), and Luhn-valid payment card PANs (`payment_card_pan_forbidden`), even when `markdown_digest` matches the leaked text.

## Acceptance criteria

- [x] AC-01: Unit and ZIP return-package tests confirm secret, host-path, and Luhn-PAN leaks fail closed; full `tests/` suite, `wellman check`, and `./project/governance-check.sh` pass.
