# SPDX-License-Identifier: Apache-2.0
"""Zero-skip tests for src/criterion_acceptance_verifier.py (Atlas r6.61 P0)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from criterion_acceptance_verifier import (  # noqa: E402
    CRITERION_ACCEPTANCE_VERDICT_SCHEMA,
    verify_criterion_acceptance_attestation,
    verify_criterion_evidence_files,
)

UR01_CID = "wellmanifest/uriprocess/ur-01#primary:bf37a4b65351e835"
UR01_SHA = "bf37a4b65351e835031f294f51e210f3105dcb0980df87432e617b154cf66dca"
EV_SHA = "b4d96b2692902c5fb80c632c7b081ef804be762f773fdf84b5251ebb2753b5ca"
FX1_SHA = "03d6812ddd06e14174cdf1ca85bafbca212fe69d7e8581d166d2242d0cbcf99b"
FX2_SHA = "7b3b38cd032ab753c1d106e59e2c53b45336d78f06fe7899fe64808c28126390"


def _base_candidate(**overrides: Any) -> dict[str, Any]:
    candidate: dict[str, Any] = {
        "criterion_id": UR01_CID,
        "criterion_version": 1,
        "criterion_sha256": UR01_SHA,
        "task_ref": "wellmanifest/uriprocess/ur-01",
        "repository": "wellmanifest/uriprocess",
        "source": (
            "github.com/wellmanifest/uriprocess/pull/12"
            "@ff0d40d11c9e3e413cc63034419b3c6f68d3d744"
        ),
        "scope": "wellmanifest/uriprocess",
        "evidence_file_ref": "docs/evidence/PR-12.json",
        "evidence_file_sha256": EV_SHA,
        "observed_evidence_sha256": EV_SHA,
        "author_actor": "tom-sapletta-com",
        "merged_at": "2026-12-24T08:54:56Z",
        "fixtures": {
            "tests/fixtures/pinned-adapter/provenance.json": {
                "expected": FX1_SHA,
                "observed": FX1_SHA,
                "match": True,
            },
            "tests/fixtures/pinned-adapter/uriprocess.json": {
                "expected": FX2_SHA,
                "observed": FX2_SHA,
                "match": True,
            },
        },
        "fixtures_confirmed": True,
        "historical_pr_review": {
            "review_id": "PRR_kwDOUT8tUc8AAAABgw5vkA",
            "decision_id": "D-010-5124",
            "state": "APPROVED",
            "code_review_only": True,
        },
    }
    candidate.update(overrides)
    return candidate


def _base_decision(**overrides: Any) -> dict[str, Any]:
    decision: dict[str, Any] = {
        "decision_id": "DEC-UR01-0001",
        "reviewer_actor": "reviewer-independent-1",
        "outcome": "PASS",
        "rationale": (
            "Verified exact criterion text, PR-12 bytes, and pinned fixture hashes."
        ),
        "criterion_id": UR01_CID,
        "criterion_version": 1,
        "criterion_sha256": UR01_SHA,
        "evidence_file_sha256": EV_SHA,
        "scope": "wellmanifest/uriprocess",
        "reviewed_at": "2026-12-24T09:04:56Z",
        "decided_at": "2026-12-24T09:09:56Z",
    }
    decision.update(overrides)
    return decision


def _assert_hold_invariants(test_case: unittest.TestCase, verdict: dict[str, Any]) -> None:
    test_case.assertEqual(verdict["schema"], CRITERION_ACCEPTANCE_VERDICT_SCHEMA)
    test_case.assertIs(verdict["authority"], False)
    test_case.assertIs(verdict["auto_import"], False)
    test_case.assertIs(verdict["execution_allowed"], False)
    test_case.assertIs(verdict["acceptance_granted"], False)
    test_case.assertIs(verdict["writes_live_store"], False)
    test_case.assertIs(verdict["code_review_grants_acceptance"], False)
    test_case.assertEqual(verdict["production_gate"], "HOLD")
    test_case.assertEqual(len(verdict["verdict_digest"]), 64)


class CriterionAcceptanceVerifierTests(unittest.TestCase):
    def test_historical_pr_code_review_is_not_criterion_acceptance(self) -> None:
        verdict = verify_criterion_acceptance_attestation(_base_candidate())
        _assert_hold_invariants(self, verdict)
        self.assertEqual(verdict["status"], "CODE_REVIEW_ONLY")
        self.assertIs(verdict["valid"], False)
        self.assertIn("pr_code_review_not_criterion_acceptance", verdict["findings"])

    def test_independent_pass_fail_unknown_and_determinism(self) -> None:
        for outcome, expected_status in (
            ("PASS", "VERIFIED_PASS"),
            ("FAIL", "VERIFIED_FAIL"),
            ("UNKNOWN", "VERIFIED_UNKNOWN"),
        ):
            with self.subTest(outcome=outcome):
                v1 = verify_criterion_acceptance_attestation(
                    _base_candidate(),
                    reviewer_decision=_base_decision(outcome=outcome),
                )
                v2 = verify_criterion_acceptance_attestation(
                    _base_candidate(),
                    reviewer_decision=_base_decision(outcome=outcome),
                )
                _assert_hold_invariants(self, v1)
                self.assertEqual(v1["status"], expected_status)
                self.assertIs(v1["valid"], True)
                self.assertEqual(v1["findings"], [])
                self.assertEqual(v1["elapsed_merge_to_review_seconds"], 600.0)
                self.assertEqual(v1["elapsed_merge_to_decision_seconds"], 900.0)
                self.assertEqual(v1["verdict_digest"], v2["verdict_digest"])

    def test_missing_decision_without_historical_review_is_hold(self) -> None:
        verdict = verify_criterion_acceptance_attestation(
            _base_candidate(historical_pr_review=None)
        )
        _assert_hold_invariants(self, verdict)
        self.assertEqual(verdict["status"], "HOLD")
        self.assertIn("missing_independent_reviewer_decision", verdict["findings"])

    def test_self_approval_and_replay_are_rejected(self) -> None:
        self_verdict = verify_criterion_acceptance_attestation(
            _base_candidate(),
            reviewer_decision=_base_decision(reviewer_actor="tom-sapletta-com"),
        )
        _assert_hold_invariants(self, self_verdict)
        self.assertEqual(self_verdict["status"], "REJECTED")
        self.assertIn("self_approval_forbidden", self_verdict["findings"])

        replay_verdict = verify_criterion_acceptance_attestation(
            _base_candidate(),
            reviewer_decision=_base_decision(),
            consumed_decision_ids=["DEC-UR01-0001"],
        )
        _assert_hold_invariants(self, replay_verdict)
        self.assertEqual(replay_verdict["status"], "REJECTED")
        self.assertIn("replay_duplicate_decision_id", replay_verdict["findings"])

    def test_version_digest_scope_and_chronology_mismatches_reject(self) -> None:
        cases = (
            (_base_decision(criterion_version=2), "decision_version_mismatch"),
            (_base_decision(criterion_sha256="a" * 64), "decision_text_digest_mismatch"),
            (
                _base_decision(evidence_file_sha256="b" * 64),
                "decision_evidence_digest_mismatch",
            ),
            (_base_decision(scope="other/repo"), "decision_scope_mismatch"),
            (
                _base_decision(
                    reviewed_at="2026-12-24T08:00:00Z",
                    decided_at="2026-12-24T09:00:00Z",
                ),
                "review_precedes_merge",
            ),
            (
                _base_decision(
                    reviewed_at="2026-12-24T09:10:00Z",
                    decided_at="2026-12-24T09:05:00Z",
                ),
                "inverted_review_chronology",
            ),
        )
        for decision, expected_finding in cases:
            with self.subTest(expected_finding=expected_finding):
                verdict = verify_criterion_acceptance_attestation(
                    _base_candidate(),
                    reviewer_decision=decision,
                )
                _assert_hold_invariants(self, verdict)
                self.assertEqual(verdict["status"], "REJECTED")
                self.assertIn(expected_finding, verdict["findings"])

    def test_fixture_tamper_and_unconfirmed_flags_reject(self) -> None:
        tampered = _base_candidate(
            fixtures={
                "tests/fixtures/pinned-adapter/provenance.json": {
                    "expected": FX1_SHA,
                    "observed": "c" * 64,
                    "match": False,
                }
            }
        )
        v1 = verify_criterion_acceptance_attestation(
            tampered, reviewer_decision=_base_decision()
        )
        self.assertEqual(v1["status"], "REJECTED")
        self.assertIn("fixture_digest_mismatch", v1["findings"])

        v2 = verify_criterion_acceptance_attestation(
            _base_candidate(fixtures_confirmed=False),
            reviewer_decision=_base_decision(),
        )
        self.assertEqual(v2["status"], "REJECTED")
        self.assertIn("fixtures_unconfirmed", v2["findings"])

    def test_secret_host_path_and_luhn_pan_scans_reject_but_non_luhn_passes(self) -> None:
        fake_secret = "g" + "hp_" + "A" * 24
        fake_encrypted_pem = "-----BEGIN ENCRYPTED " + "PRI" + "VATE KEY-----"
        fake_bare_bearer = "Bea" + "rer " + "synthetic_tok_123456"
        fake_host_path = "/" + "home" + "/alice/secret.json"
        luhn_pan = "4111" + "1111" + "1111" + "1111"
        non_luhn_id = "4111111111111112"

        for field_val, expected_code in (
            (fake_secret, "secret_pattern_detected"),
            (fake_encrypted_pem, "secret_pattern_detected"),
            (fake_bare_bearer, "secret_pattern_detected"),
            (fake_host_path, "host_path_leak"),
            (luhn_pan, "payment_card_pan_forbidden"),
        ):
            with self.subTest(expected_code=expected_code):
                verdict = verify_criterion_acceptance_attestation(
                    _base_candidate(),
                    reviewer_decision=_base_decision(rationale=f"note {field_val}"),
                )
                self.assertEqual(verdict["status"], "REJECTED")
                self.assertIn(expected_code, verdict["findings"])

        ok_verdict = verify_criterion_acceptance_attestation(
            _base_candidate(),
            reviewer_decision=_base_decision(rationale=f"ref {non_luhn_id}"),
        )
        self.assertEqual(ok_verdict["status"], "VERIFIED_PASS")

    def test_disk_evidence_verification_positive_tamper_symlink_and_duplicate_keys(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir)
            fx_dir = repo / "tests" / "fixtures" / "pinned-adapter"
            fx_dir.mkdir(parents=True)
            ev_dir = repo / "docs" / "evidence"
            ev_dir.mkdir(parents=True)

            fx1_bytes = b'{"provenance":true}\n'
            fx2_bytes = b'{"uriprocess":true}\n'
            (fx_dir / "provenance.json").write_bytes(fx1_bytes)
            (fx_dir / "uriprocess.json").write_bytes(fx2_bytes)
            fx1_sha = hashlib.sha256(fx1_bytes).hexdigest()
            fx2_sha = hashlib.sha256(fx2_bytes).hexdigest()

            ev_doc = {
                "schema": "wellmanifest.urg/criterion-evidence-record/v1alpha1",
                "task_ref": "wellmanifest/uriprocess/ur-01",
                "repository": "wellmanifest/uriprocess",
                "pr_number": 12,
                "review_id": "PRR_kwDOUT8tUc8AAAABgw5vkA",
                "decision_id": "D-010-5124",
                "fixture_files": {
                    "tests/fixtures/pinned-adapter/provenance.json": fx1_sha,
                    "tests/fixtures/pinned-adapter/uriprocess.json": fx2_sha,
                },
                "evidence_records": [
                    {
                        "criterion_id": UR01_CID,
                        "criterion_version": 1,
                        "criterion_sha256": UR01_SHA,
                        "source": "github.com/wellmanifest/uriprocess/pull/12@ff0d40d",
                        "observed_at": "2026-12-24T08:54:56Z",
                        "actor": "tom-sapletta-com",
                    }
                ],
            }
            ev_path = ev_dir / "PR-12.json"
            ev_bytes = json.dumps(ev_doc, indent=2).encode("utf-8")
            ev_path.write_bytes(ev_bytes)
            ev_sha = hashlib.sha256(ev_bytes).hexdigest()

            code_only = verify_criterion_evidence_files(
                repo,
                "docs/evidence/PR-12.json",
                criterion_id=UR01_CID,
                expected_criterion_version=1,
                expected_criterion_sha256=UR01_SHA,
                scope="wellmanifest/uriprocess",
            )
            _assert_hold_invariants(self, code_only)
            self.assertEqual(code_only["status"], "CODE_REVIEW_ONLY")

            verified = verify_criterion_evidence_files(
                repo,
                "docs/evidence/PR-12.json",
                criterion_id=UR01_CID,
                expected_criterion_version=1,
                expected_criterion_sha256=UR01_SHA,
                scope="wellmanifest/uriprocess",
                reviewer_decision=_base_decision(evidence_file_sha256=ev_sha),
            )
            _assert_hold_invariants(self, verified)
            self.assertEqual(verified["status"], "VERIFIED_PASS")
            self.assertIs(verified["valid"], True)

            # Tampered fixture bytes fail closed.
            (fx_dir / "provenance.json").write_bytes(b'{"tampered":true}\n')
            tampered = verify_criterion_evidence_files(
                repo,
                "docs/evidence/PR-12.json",
                criterion_id=UR01_CID,
                expected_criterion_version=1,
                expected_criterion_sha256=UR01_SHA,
                scope="wellmanifest/uriprocess",
            )
            self.assertEqual(tampered["status"], "REJECTED")
            self.assertIn("fixture_digest_mismatch", tampered["findings"])

            # Restore fixture, test duplicate JSON keys.
            (fx_dir / "provenance.json").write_bytes(fx1_bytes)
            ev_path.write_bytes(b'{"a":1,"a":2}')
            dup = verify_criterion_evidence_files(
                repo,
                "docs/evidence/PR-12.json",
                criterion_id=UR01_CID,
                expected_criterion_version=1,
                expected_criterion_sha256=UR01_SHA,
                scope="wellmanifest/uriprocess",
            )
            self.assertEqual(dup["status"], "REJECTED")
            self.assertIn("evidence_json_invalid", dup["findings"])

            # Symlink escape fails closed.
            outside = Path(tmp_dir) / "outside.json"
            outside.write_bytes(ev_bytes)
            sym_path = ev_dir / "sym.json"
            sym_path.symlink_to(outside)
            sym_res = verify_criterion_evidence_files(
                repo,
                "docs/evidence/sym.json",
                criterion_id=UR01_CID,
                expected_criterion_version=1,
                expected_criterion_sha256=UR01_SHA,
                scope="wellmanifest/uriprocess",
            )
            self.assertEqual(sym_res["status"], "REJECTED")
            self.assertIn("evidence_file_unreadable_or_unsafe", sym_res["findings"])
