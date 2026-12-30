# Ticket 038: close-encrypted-pem-and-bare-bearer-secret-scan-gaps-in-urg-and-criterion-verifiers

- **ID**: ticket-038
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-30

## Goal and scope

Align PEM private key header and Bearer token detection in `src/urg_markdown_receipt.py` and `src/criterion_acceptance_verifier.py` with `src/attestation_io.py` so `ENCRYPTED PRIVATE KEY` headers and standalone `Bearer <token>` values fail closed with `secret_pattern_detected`. `src/wellman_gate_verifier.py` is intentionally untouched due to historical worktree `ticket-025`.

## Acceptance criteria

- [x] AC-01: Both `src/urg_markdown_receipt.py` and `src/criterion_acceptance_verifier.py` reject `ENCRYPTED PRIVATE KEY` headers and standalone `Bearer <token>` values with `secret_pattern_detected`.
- [x] AC-02: Full unit test suite, `src/attestation_check.py self-test`, `ruff check`, `./project/governance-check.sh`, `wellman check`, and `cotutorial repo-registry` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose and raw command logs are not required delivery output.
