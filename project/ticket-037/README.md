# Ticket 037: close-bare-pkcs8-private-key-detection-gap-in-return-package-validator

- **ID**: ticket-037
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Close the bare PKCS#8 private key header detection gap in `src/return_package_validator.py` by changing `[A-Z0-9 ]+` to `[A-Z0-9 ]*` to match `src/attestation_io.py`, without altering any other secret or token counter rules.

## Acceptance criteria

- [x] AC-01: `src/return_package_validator.py` detects bare PKCS#8 (`BEGIN PRIVATE KEY`), `RSA`, `EC`, `OPENSSH`, and `ENCRYPTED` private key headers fail-closed (`secret_detected`) while keeping benign numeric `fencing_token` / `token_count` counters accepted.
- [x] AC-02: Full unit test suite, `src/attestation_check.py self-test`, `ruff check`, `./project/governance-check.sh`, `wellman check`, and `cotutorial repo-registry` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose and raw command logs are not required delivery output.
