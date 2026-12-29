# Ticket 034: support-11th-urg-evidence-record-markdown-schema

- **ID**: ticket-034
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Add read-only validation support for the 11th URG Markdown schema
`wellmanifest.urg/evidence-record-markdown/v1alpha1` (introduced in
`wellmanifest/urg#46`, commit `b8f3037`) in `src/urg_markdown_receipt.py` and
`tests/test_urg_markdown_receipt.py`, bringing parity to 11/11 URG Markdown
(15/15 total URG) schemas without touching `src/return_package_validator.py`.

## Acceptance criteria

- [x] AC-01: `wellmanifest.urg/evidence-record-markdown/v1alpha1` enforces strict `outcome` (`observed` / `access_denied`), RFC-style URI `evidence_id`, prefixed `evidence_digest`, boolean non-authority / `HOLD`, inline Markdown SHA-256 verification, and secret/host-path/Luhn-PAN hygiene scanning; unit tests, `ruff`, `attestation_check.py self-test`, and `./project/governance-check.sh` pass.

## Authority boundary

- `authority`: `false` / `advisory_only`
- `execution_allowed`: `false`
- `auto_import`: `false`
- `acceptance_granted`: `false`
- `production_gate`: `HOLD`
