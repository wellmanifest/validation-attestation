# SPDX-License-Identifier: Apache-2.0
"""Tests for read-only Wellman-Reactor acceptance gate verifier (Atlas r6.55)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wellman_gate_verifier import (  # noqa: E402
    WELLMAN_GATE_VERDICT_SCHEMA,
    evaluate_synthetic_fixture_dir,
    verify_wellman_gate_audit,
)

STD_SHA = "a" * 64
FIX_SHA = "b" * 64
SCOPE = "fixture://isolated/wellman-gate-01"
TS = "2026-12-29T13:00:00Z"


def _inventory(scope: str = SCOPE, fixture_sha: str = FIX_SHA) -> dict[str, str]:
    return {
        "wellman_version": "0.29.1",
        "standard_sha256": STD_SHA,
        "fixture_id": "synthetic-wellman-fixture-01",
        "fixture_sha256": fixture_sha,
        "checker_version": "0.29.1",
        "scope": scope,
    }


def _receipt(
    *,
    artifact_digest: str,
    checker_status: str,
    event_id: str = "evt-001",
    permission_scope: str = SCOPE,
    read_only: bool = True,
    mutations_executed: int = 0,
    actor: str = "agent:wellman-runner",
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "source": "cotutorial:wellman-fleet-check",
        "actor": actor,
        "version": "1.0.0",
        "observed_at": TS,
        "artifact_digest": artifact_digest,
        "checker_status": checker_status,
        "permission_scope": permission_scope,
        "read_only": read_only,
        "mutations_executed": mutations_executed,
    }


def _assert_hold(test: unittest.TestCase, verdict: dict[str, object]) -> None:
    test.assertEqual(verdict["schema"], WELLMAN_GATE_VERDICT_SCHEMA)
    test.assertIs(verdict["authority"], False)
    test.assertIs(verdict["auto_import"], False)
    test.assertIs(verdict["execution_allowed"], False)
    test.assertIs(verdict["acceptance_granted"], False)
    test.assertEqual(verdict["production_gate"], "HOLD")


class WellmanGateVerifierTests(unittest.TestCase):
    def test_compliant_fixture_verifies_and_keeps_criterion_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "valid_repo"
            (fixture / ".governance").mkdir(parents=True)
            (fixture / ".governance" / "manifest.json").write_text(
                json.dumps({"schema": "wellmanifest.manifest/v1", "repository": "demo/fixture"}),
                encoding="utf-8",
            )
            obs = evaluate_synthetic_fixture_dir(fixture)
            self.assertEqual(obs["checker_status"], "COMPLIANT")
            self.assertIsNotNone(obs["artifact_digest"])

            verdict = verify_wellman_gate_audit(
                inventory=_inventory(fixture_sha=obs["artifact_digest"]),
                audit_receipt=_receipt(
                    artifact_digest=obs["artifact_digest"],
                    checker_status=obs["checker_status"],
                ),
                expected_outcome="COMPLIANT",
                producer_actor="agent:wellman-runner",
                verifier_actor="app:ifuri-validator-agent",
                as_of=TS,
            )
            self.assertEqual(verdict["gate_status"], "VERIFIED_GATE")
            self.assertEqual(verdict["criterion_status"], "UNKNOWN")
            self.assertIs(verdict["criterion_evidence_bound"], False)
            self.assertEqual(verdict["findings"], [])
            _assert_hold(self, verdict)

    def test_noncompliant_fixture_matches_expected_and_fails_compliant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "invalid_repo"
            (fixture / ".governance").mkdir(parents=True)
            (fixture / ".governance" / "manifest.json").write_text(
                '{"schema": "wellmanifest.manifest/v1"}',
                encoding="utf-8",
            )
            obs = evaluate_synthetic_fixture_dir(fixture)
            self.assertEqual(obs["checker_status"], "NONCOMPLIANT")

            matched = verify_wellman_gate_audit(
                inventory=_inventory(fixture_sha=obs["artifact_digest"]),
                audit_receipt=_receipt(
                    artifact_digest=obs["artifact_digest"],
                    checker_status=obs["checker_status"],
                ),
                expected_outcome="NONCOMPLIANT",
                producer_actor="agent:wellman-runner",
                verifier_actor="app:ifuri-validator-agent",
            )
            self.assertEqual(matched["gate_status"], "VERIFIED_GATE")
            _assert_hold(self, matched)

            mismatch = verify_wellman_gate_audit(
                inventory=_inventory(fixture_sha=obs["artifact_digest"]),
                audit_receipt=_receipt(
                    artifact_digest=obs["artifact_digest"],
                    checker_status=obs["checker_status"],
                ),
                expected_outcome="COMPLIANT",
                producer_actor="agent:wellman-runner",
                verifier_actor="app:ifuri-validator-agent",
            )
            self.assertEqual(mismatch["gate_status"], "REJECTED")
            self.assertIn("outcome_mismatch", mismatch["findings"])
            _assert_hold(self, mismatch)

    def test_not_run_never_passes_as_compliant(self) -> None:
        digest = "c" * 64
        rejected = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(artifact_digest=digest, checker_status="NOT_RUN"),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
        )
        self.assertEqual(rejected["gate_status"], "REJECTED")
        self.assertIn("checker_not_run_never_compliant", rejected["findings"])
        _assert_hold(self, rejected)

        distinct = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(artifact_digest=digest, checker_status="NOT_RUN"),
            expected_outcome="NOT_RUN",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
            criterion_binding={
                "criterion_id": "P01-C01",
                "criterion_version": "v1",
                "priority_tier": "P01",
                "evidence_digest": digest,
                "source": "cotutorial:wellman-fleet-check",
                "actor": "app:ifuri-validator-agent",
                "observed_at": TS,
            },
        )
        self.assertEqual(distinct["gate_status"], "VERIFIED_GATE")
        self.assertEqual(distinct["criterion_status"], "UNKNOWN")
        self.assertIs(distinct["criterion_evidence_bound"], False)
        _assert_hold(self, distinct)

    def test_rejects_self_verification_scope_and_read_only_violations(self) -> None:
        digest = "d" * 64
        self_verdict = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(artifact_digest=digest, checker_status="COMPLIANT"),
            expected_outcome="COMPLIANT",
            producer_actor="agent:same",
            verifier_actor="agent:same",
        )
        self.assertEqual(self_verdict["gate_status"], "REJECTED")
        self.assertIn("self_verification_forbidden", self_verdict["findings"])

        scope_verdict = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(
                artifact_digest=digest,
                checker_status="COMPLIANT",
                permission_scope="fixture://other/scope",
            ),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
        )
        self.assertEqual(scope_verdict["gate_status"], "REJECTED")
        self.assertIn("permission_or_scope_denied", scope_verdict["findings"])

        mut_verdict = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(
                artifact_digest=digest,
                checker_status="COMPLIANT",
                read_only=False,
                mutations_executed=1,
            ),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
        )
        self.assertEqual(mut_verdict["gate_status"], "REJECTED")
        self.assertIn("read_only_violation", mut_verdict["findings"])

    def test_idempotent_replay_and_conflicting_duplicate_event(self) -> None:
        digest = "e" * 64
        receipt = _receipt(artifact_digest=digest, checker_status="COMPLIANT", event_id="evt-dup")

        replayed = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=receipt,
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
            prior_receipts=[receipt],
        )
        self.assertEqual(replayed["gate_status"], "VERIFIED_GATE")
        self.assertIs(replayed["idempotent_replay"], True)

        conflicting = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=receipt,
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
            prior_receipts=[
                _receipt(
                    artifact_digest="f" * 64,
                    checker_status="COMPLIANT",
                    event_id="evt-dup",
                )
            ],
        )
        self.assertEqual(conflicting["gate_status"], "REJECTED")
        self.assertIn("duplicate_event_conflict", conflicting["findings"])

    def test_rejects_secret_and_host_path_leakage(self) -> None:
        digest = "1" * 64
        fake_secret = "gh" + "p_" + "A" * 24
        fake_home = "/h" + "ome/" + "demo_user/repo"
        verdict = verify_wellman_gate_audit(
            inventory=_inventory(scope=fake_home),
            audit_receipt=_receipt(
                artifact_digest=digest,
                checker_status="COMPLIANT",
                permission_scope=fake_home,
                actor=fake_secret,
            ),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
        )
        self.assertEqual(verdict["gate_status"], "REJECTED")
        self.assertIn("host_path_leak", verdict["findings"])
        self.assertIn("secret_pattern_detected", verdict["findings"])

    def test_criterion_binding_match_and_mismatch(self) -> None:
        digest = "2" * 64
        bound = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(artifact_digest=digest, checker_status="COMPLIANT"),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
            criterion_binding={
                "criterion_id": "P01-C01",
                "criterion_version": "v1",
                "priority_tier": "P01",
                "evidence_digest": f"sha256:{digest}",
                "source": "cotutorial:wellman-fleet-check",
                "actor": "app:ifuri-validator-agent",
                "observed_at": TS,
            },
        )
        self.assertEqual(bound["gate_status"], "VERIFIED_GATE")
        self.assertEqual(bound["criterion_status"], "EVIDENCE_BOUND")
        self.assertIs(bound["criterion_evidence_bound"], True)
        _assert_hold(self, bound)

        mismatch = verify_wellman_gate_audit(
            inventory=_inventory(),
            audit_receipt=_receipt(artifact_digest=digest, checker_status="COMPLIANT"),
            expected_outcome="COMPLIANT",
            producer_actor="agent:wellman-runner",
            verifier_actor="app:ifuri-validator-agent",
            criterion_binding={
                "criterion_id": "P01-C01",
                "criterion_version": "v1",
                "priority_tier": "P01",
                "evidence_digest": "3" * 64,
                "source": "cotutorial:wellman-fleet-check",
                "actor": "app:ifuri-validator-agent",
                "observed_at": TS,
            },
        )
        self.assertEqual(mismatch["criterion_status"], "REJECTED")
        self.assertIn("criterion_evidence_digest_mismatch", mismatch["findings"])
        _assert_hold(self, mismatch)


if __name__ == "__main__":
    unittest.main()
