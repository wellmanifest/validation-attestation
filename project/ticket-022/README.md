# Ticket 022: Allow idempotent accepted/repeated observer replays in soak_window_verifier without relaxing conflict checks

- **ID**: ticket-022
- **Workstream**: integration
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

In live Reactor `observer.log` verification (`Atlas r6.53` Lane A), sequence
`240` appears twice with identical receipt payload and timestamp — once with
`"accept": "accepted"` and once with `"accept": "repeated"`. Because
`_recompute_from_receipts()` hashed the entire record including `"accept"`,
this benign idempotent replay falsely triggered `receipt_seq_conflict` and
`REJECTED`.

1. Digest receipt payloads excluding `"accept"` via `_receipt_payload_digest()`.
2. Allow duplicate `seq` entries as `repeated_entries += 1` only when payload
   digests match AND either `prev_accept == cur_accept` or
   `{prev_accept, cur_accept} == {"accepted", "repeated"}` (canonicalizing to
   `"accepted"` if `"repeated"` arrived first).
3. Keep fail-closed `receipt_seq_conflict` rejection on any payload mutation or
   any non-replay `accept` discrepancy (e.g. `"accepted"` vs `"rejected"`).
4. Add focused regression tests covering all four cases in
   `tests/test_soak_window_verifier.py`.

## Non-goals

- Do not relax any other verifier finding, duration check, authority check, or
  criteria-separation boundary.
- Do not modify `profiles/dockuri.json` or touch foreign worktrees
  (`ticket-014`, `ticket-017`).

## Acceptance criteria

- [ ] AC-01: Unit tests (`unittest`) and `ruff check` pass with 0 errors and 0 skipped.
- [ ] AC-02: Live read-only `verify_soak_window_files()` against Reactor raw `observer.log` returns `VERIFIED_RECEIPTS`, `findings: []`, `repeated_entries: 1`, `criteria_status: "UNKNOWN"`, `acceptance_granted: false`, `production_gate: "HOLD"`.
- [ ] AC-03: `./project/governance-check.sh` reports `GOV-PASS` and `wellman check` has 0 errors.
