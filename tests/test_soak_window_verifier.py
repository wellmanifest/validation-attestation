# SPDX-License-Identifier: Apache-2.0
"""Tests for src/soak_window_verifier.py (Atlas r6.52 P0 Reactor verifier)."""

from __future__ import annotations

import copy
import datetime
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soak_window_verifier import (  # noqa: E402
    EXPECTED_AUDIT_SCHEMA,
    HOURS_US,
    OBSERVATION_ONLY_AUTHORITY,
    SOAK_VERDICT_SCHEMA,
    verify_soak_window_files,
    verify_soak_window_receipts,
)


def _make_receipts(
    *,
    count: int = 98,
    first_seq: int = 240,
    seq_step: int = 3,
    step_seconds: int = 900,
    start: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    base = start or datetime.datetime(2026, 12, 28, 11, 0, 14, 901894, tzinfo=datetime.UTC)
    out: list[dict[str, Any]] = []
    for i in range(count):
        seq = first_seq + i * seq_step
        ts = base + datetime.timedelta(seconds=i * step_seconds)
        out.append(
            {
                "receipt": f"urn:urireactor:monitor:demo:{seq}",
                "observed_at": ts.isoformat(),
                "expired": False,
                "summary": {"activity_states": {"OK": 1}},
            }
        )
    return out


def _make_audit(
    receipts: list[dict[str, Any]] | None = None,
    *,
    elapsed_us: int | None = None,
) -> dict[str, Any]:
    recs = receipts if receipts is not None else _make_receipts()
    first_ts = datetime.datetime.fromisoformat(recs[0]["observed_at"])
    last_ts = datetime.datetime.fromisoformat(recs[-1]["observed_at"])
    calc_elapsed = int(round((last_ts - first_ts).total_seconds() * 1_000_000))
    return {
        "schema": EXPECTED_AUDIT_SCHEMA,
        "authority": OBSERVATION_ONLY_AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "window": {
            "first_seq": int(recs[0]["receipt"].rsplit(":", 1)[1]),
            "last_seq": int(recs[-1]["receipt"].rsplit(":", 1)[1]),
            "unique_slots": len(recs),
            "expected_slots": len(recs),
            "absent_slots": 0,
            "elapsed_us": calc_elapsed if elapsed_us is None else elapsed_us,
            "expired_count": 0,
            "budget_exhausted_count": 0,
            "read_errors_count": 0,
            "incomplete_slots": 0,
            "latency_s": {"samples": len(recs), "p95_s": 22.9},
        },
        "metrics": {
            "reactions_total": 177,
            "reactions_done": 177,
            "breakers_count": 0,
            "reactions_attempts_min": 1,
            "reactions_attempts_max": 1,
        },
        "uribench_signals": {
            "contract_drift": False,
            "environment_unevaluable": False,
            "failing_tests": 0,
            "schema_errors": 0,
            "halt_reasons": [],
        },
    }


class SoakWindowVerifierTests(unittest.TestCase):
    def test_verified_raw_immutable_receipts_with_564_unknown_criteria_keeps_hold(self) -> None:
        receipts = _make_receipts()
        audit = _make_audit(receipts)
        criteria = {
            "total": 564,
            "verified": 0,
            "failed": 0,
            "unknown": 564,
            "verifier_actor": "agent:independent-criteria",
        }
        verdict = verify_soak_window_receipts(
            audit,
            receipts=receipts,
            criteria_snapshot=criteria,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(verdict["schema"], SOAK_VERDICT_SCHEMA)
        self.assertEqual(verdict["soak_status"], "VERIFIED_RECEIPTS")
        self.assertEqual(verdict["criteria_status"], "UNKNOWN")
        self.assertTrue(verdict["receipts_independently_recomputed"])
        self.assertEqual(verdict["receipt_verification_scope"], "raw_immutable_receipts_recomputed")
        self.assertTrue(verdict["meets_target_duration"])
        self.assertTrue(verdict["clean_window"])
        self.assertEqual(verdict["findings"], [])
        self.assertFalse(verdict["authority"])
        self.assertFalse(verdict["auto_import"])
        self.assertFalse(verdict["execution_allowed"])
        self.assertFalse(verdict["acceptance_granted"])
        self.assertEqual(verdict["production_gate"], "HOLD")
        self.assertEqual(len(verdict["verdict_digest"]), 64)

    def test_summary_only_without_raw_receipts_never_claims_verified_receipts(self) -> None:
        audit = _make_audit()
        verdict = verify_soak_window_receipts(
            audit,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(verdict["soak_status"], "VERIFIED_SUMMARY_ONLY")
        self.assertFalse(verdict["receipts_independently_recomputed"])
        self.assertEqual(
            verdict["receipt_verification_scope"],
            "summary_only_raw_receipts_not_supplied",
        )
        self.assertIn("raw_receipts_not_supplied", verdict["findings"])
        self.assertEqual(verdict["criteria_status"], "UNKNOWN")
        self.assertEqual(verdict["production_gate"], "HOLD")

    def test_self_attestation_and_missing_actors_rejected(self) -> None:
        audit = _make_audit()
        same = verify_soak_window_receipts(
            audit,
            producer_actor="agent:same",
            verifier_actor="agent:same",
        )
        self.assertEqual(same["soak_status"], "REJECTED")
        self.assertIn("self_attestation_forbidden", same["findings"])

        missing = verify_soak_window_receipts(
            audit,
            producer_actor="",
            verifier_actor="   ",
        )
        self.assertEqual(missing["soak_status"], "REJECTED")
        self.assertIn("missing_producer_actor", missing["findings"])
        self.assertIn("missing_independent_verifier", missing["findings"])

    def test_exact_microsecond_duration_forbids_rounding(self) -> None:
        audit = _make_audit(elapsed_us=(24 * HOURS_US) - 1)
        verdict = verify_soak_window_receipts(
            audit,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
            target_hours=24,
        )
        self.assertEqual(verdict["soak_status"], "INCOMPLETE_DURATION")
        self.assertFalse(verdict["meets_target_duration"])
        self.assertIn("duration_below_target", verdict["findings"])

    def test_tampered_audit_vs_raw_receipts_conflict_and_non_monotonic_rejected(self) -> None:
        receipts = _make_receipts(count=4, step_seconds=3600 * 8)
        for rec in receipts:
            rec["accept"] = "accepted"
        audit = _make_audit(receipts)
        audit["window"]["elapsed_us"] += 1_000
        tampered = verify_soak_window_receipts(
            audit,
            receipts=receipts,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(tampered["soak_status"], "REJECTED")
        self.assertIn("audit_receipt_mismatch:elapsed_us", tampered["findings"])

        conflict_recs = copy.deepcopy(receipts)
        conflict_copy = copy.deepcopy(conflict_recs[1])
        conflict_copy["expired"] = True
        conflict_recs.append(conflict_copy)
        conflict = verify_soak_window_receipts(
            _make_audit(receipts),
            receipts=conflict_recs,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(conflict["soak_status"], "REJECTED")
        self.assertIn("receipt_seq_conflict", conflict["findings"])

        non_mono = copy.deepcopy(receipts)
        non_mono[2]["observed_at"] = non_mono[0]["observed_at"]
        nm = verify_soak_window_receipts(
            _make_audit(receipts),
            receipts=non_mono,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(nm["soak_status"], "REJECTED")
        self.assertIn("receipt_non_monotonic_timestamp", nm["findings"])

    def test_degraded_window_absent_slot_reaction_gap_latency_and_uribench_drift(self) -> None:
        audit = _make_audit()
        audit["window"]["absent_slots"] = 1
        audit["window"]["latency_s"]["p95_s"] = 99.5
        audit["metrics"]["reactions_done"] = 176
        audit["uribench_signals"]["contract_drift"] = True
        verdict = verify_soak_window_receipts(
            audit,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(verdict["soak_status"], "DEGRADED")
        self.assertFalse(verdict["clean_window"])
        for code in (
            "nonzero_absent_slots",
            "p95_latency_exceeded",
            "observer_reaction_gap",
            "uribench_contract_drift",
        ):
            self.assertIn(code, verdict["findings"])

    def test_authority_violation_rejected_and_criteria_pass_still_keeps_hold(self) -> None:
        bad_audit = _make_audit()
        bad_audit["execution_allowed"] = True
        bad_audit["production_gate"] = "OPEN"
        rejected = verify_soak_window_receipts(
            bad_audit,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(rejected["soak_status"], "REJECTED")
        self.assertIn("authority_violation", rejected["findings"])

        receipts = _make_receipts()
        passed = verify_soak_window_receipts(
            _make_audit(receipts),
            receipts=receipts,
            criteria_snapshot={
                "total": 10,
                "verified": 10,
                "failed": 0,
                "unknown": 0,
                "verifier_actor": "agent:independent-criteria",
            },
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(passed["soak_status"], "VERIFIED_RECEIPTS")
        self.assertEqual(passed["criteria_status"], "PASS")
        self.assertFalse(passed["acceptance_granted"])
        self.assertEqual(passed["production_gate"], "HOLD")

    def test_idempotent_accepted_repeated_replay_allowed_while_payload_or_status_conflicts_rejected(
        self,
    ) -> None:
        receipts = _make_receipts(count=4, step_seconds=3600 * 8)
        for rec in receipts:
            rec["accept"] = "accepted"
        audit = _make_audit(receipts)

        # Case 1: accepted followed by repeated with identical payload -> allowed replay.
        replay_after = copy.deepcopy(receipts)
        dup_rep = copy.deepcopy(receipts[0])
        dup_rep["accept"] = "repeated"
        replay_after.append(dup_rep)
        ok_after = verify_soak_window_receipts(
            audit,
            receipts=replay_after,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(ok_after["soak_status"], "VERIFIED_RECEIPTS")
        self.assertEqual(ok_after["findings"], [])
        self.assertEqual(ok_after["recomputed_window"]["repeated_entries"], 1)
        self.assertEqual(ok_after["recomputed_window"]["unique_slots"], len(receipts))

        # Case 1b: repeated followed by accepted with identical payload -> also allowed.
        replay_before = [copy.deepcopy(dup_rep), *copy.deepcopy(receipts)]
        ok_before = verify_soak_window_receipts(
            audit,
            receipts=replay_before,
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(ok_before["soak_status"], "VERIFIED_RECEIPTS")
        self.assertEqual(ok_before["findings"], [])
        self.assertEqual(ok_before["recomputed_window"]["repeated_entries"], 1)
        self.assertEqual(ok_before["recomputed_window"]["unique_slots"], len(receipts))

        # Case 2: repeated with mutated payload -> still rejected as receipt_seq_conflict.
        mutated_rep = copy.deepcopy(dup_rep)
        mutated_rep["expired"] = True
        bad_payload = verify_soak_window_receipts(
            audit,
            receipts=[*copy.deepcopy(receipts), mutated_rep],
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(bad_payload["soak_status"], "REJECTED")
        self.assertIn("receipt_seq_conflict", bad_payload["findings"])

        # Case 3: non-replay accept discrepancy (accepted vs rejected) -> still rejected.
        bad_accept = copy.deepcopy(receipts[0])
        bad_accept["accept"] = "rejected"
        bad_status = verify_soak_window_receipts(
            audit,
            receipts=[*copy.deepcopy(receipts), bad_accept],
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(bad_status["soak_status"], "REJECTED")
        self.assertIn("receipt_seq_conflict", bad_status["findings"])

    def test_file_loader_symlink_duplicate_json_and_cli_parity(self) -> None:
        receipts = _make_receipts()
        audit = _make_audit(receipts)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            audit_path = base / "audit.json"
            log_path = base / "observer.jsonl"
            audit_path.write_text(json.dumps({"soak_audit_result": audit}), encoding="utf-8")
            log_path.write_text("\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf-8")

            verdict = verify_soak_window_files(
                audit_path,
                observer_log_path=log_path,
                producer_actor="agent:urireactor",
                verifier_actor="agent:va-verifier",
            )
            self.assertEqual(verdict["soak_status"], "VERIFIED_RECEIPTS")

            cli = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "src/soak_window_verifier.py"),
                    str(audit_path),
                    "--observer-log",
                    str(log_path),
                    "--producer",
                    "agent:urireactor",
                    "--verifier",
                    "agent:va-verifier",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(json.loads(cli.stdout), verdict)

            sym = base / "sym.json"
            sym.symlink_to(audit_path)
            sym_verdict = verify_soak_window_files(
                sym,
                producer_actor="agent:urireactor",
                verifier_actor="agent:va-verifier",
            )
            self.assertEqual(sym_verdict["soak_status"], "REJECTED")
            self.assertTrue(any(f.startswith("io_error:") for f in sym_verdict["findings"]))

            dup = base / "dup.json"
            dup.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
            dup_verdict = verify_soak_window_files(
                dup,
                producer_actor="agent:urireactor",
                verifier_actor="agent:va-verifier",
            )
            self.assertEqual(dup_verdict["soak_status"], "REJECTED")
            self.assertTrue(any(f.startswith("io_error:") for f in dup_verdict["findings"]))

    def test_urireactor_project_readback_criterion_states_supported_fail_closed(self) -> None:
        audit = _make_audit()
        nested = verify_soak_window_receipts(
            audit,
            criteria_snapshot={
                "schema": "uritime.urireactor/project-readback/v1",
                "summary": {"criterion_states": {"UNKNOWN": 564}},
            },
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(nested["criteria_status"], "UNKNOWN")
        self.assertEqual(
            nested["criteria"],
            {
                "status": "UNKNOWN",
                "total": 564,
                "verified": 0,
                "failed": 0,
                "unknown": 564,
                "findings": [],
            },
        )
        self.assertEqual(nested["production_gate"], "HOLD")

        mixed = verify_soak_window_receipts(
            audit,
            criteria_snapshot={
                "criterion_states": {"VERIFIED": 2, "FAILED": 1, "UNKNOWN": 3},
                "verifier_actor": "agent:independent-criteria",
            },
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(mixed["criteria_status"], "FAIL")
        self.assertEqual(mixed["criteria"]["total"], 6)
        self.assertEqual(mixed["criteria"]["verified"], 2)
        self.assertEqual(mixed["criteria"]["failed"], 1)
        self.assertEqual(mixed["criteria"]["unknown"], 3)
        self.assertEqual(mixed["criteria"]["findings"], [])

        self_attest = verify_soak_window_receipts(
            audit,
            criteria_snapshot={
                "criterion_states": {"VERIFIED": 10},
                "verifier_actor": "agent:urireactor",
            },
            producer_actor="agent:urireactor",
            verifier_actor="agent:va-verifier",
        )
        self.assertEqual(self_attest["criteria_status"], "FAIL")
        self.assertIn("criteria_self_attestation_forbidden", self_attest["criteria"]["findings"])

        for bad_states in (
            {"MAYBE": 1},
            {"UNKNOWN": True},
            {"UNKNOWN": -1},
            {},
            {"VERIFIED": 0, "FAILED": 0, "UNKNOWN": 0},
        ):
            bad = verify_soak_window_receipts(
                audit,
                criteria_snapshot={"summary": {"criterion_states": bad_states}},
                producer_actor="agent:urireactor",
                verifier_actor="agent:va-verifier",
            )
            self.assertEqual(bad["criteria_status"], "FAIL", f"expected FAIL for {bad_states!r}")
            self.assertIn("invalid_criteria_counts", bad["criteria"]["findings"])


if __name__ == "__main__":
    unittest.main()
