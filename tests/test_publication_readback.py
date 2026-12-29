from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import check_runs  # noqa: E402
import publication_readback  # noqa: E402
from attestation_primitives import (  # noqa: E402
    CHECKS,
    DECISION,
    INDEPENDENCE,
    PROFILE,
    REPLAY,
    SUBJECT,
    SYNTAX,
    TIME,
)

ATTESTATION_EXAMPLE = ROOT / "examples" / "valid" / "subactor-pr-attestation.json"
PROFILE_EXAMPLE = ROOT / "profiles" / "subactor-semcod.profile.json"
WORKFLOW = ".github/workflows/new-project-governance.yml"
CHECK_MAP = {
    "governance / enforce": "governance",
    "tests / unit": "unit",
    "tests / security": "security",
}


def load_example(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


class PublicationReadbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.attestation = load_example(ATTESTATION_EXAMPLE)
        self.profile = load_example(PROFILE_EXAMPLE)
        sub = self.attestation["subject"]
        self.subject = {
            "repository": sub["repository"],
            "pullRequest": sub["pullRequest"],
            "headSha": sub["headSha"],
            "baseSha": sub["baseSha"],
        }
        self.live_state = {
            "schema": publication_readback.LIVE_STATE_SCHEMA,
            "repository": sub["repository"],
            "pullRequest": sub["pullRequest"],
            "headSha": sub["headSha"],
            "baseSha": sub["baseSha"],
            "ticket": sub["ticket"],
            "correlationId": sub["correlationId"],
            "grantDigest": sub["grantDigest"],
            "policyDigest": sub["policyDigest"],
            "profileDigest": sub["profileDigest"],
            "changeDigest": sub["changeDigest"],
            "expectedAudience": self.attestation["antiReplay"]["audience"],
            "observedAt": "2026-08-14T12:05:00Z",
        }
        self.inventory = {
            "schema": check_runs.INVENTORY_SCHEMA,
            "repository": sub["repository"],
            "sourceSha": sub["baseSha"],
            "required": [
                {"name": "governance / enforce", "app": "github-actions", "workflow": WORKFLOW},
                {"name": "tests / unit", "app": "github-actions", "workflow": WORKFLOW},
                {"name": "tests / security", "app": "github-actions", "workflow": WORKFLOW},
            ],
        }
        self.runs = [
            self._run(101, "governance / enforce", "success", "11:58:00", "12:00:00"),
            self._run(102, "tests / unit", "success", "11:58:00", "12:01:00"),
            self._run(103, "tests / security", "success", "11:58:00", "12:02:00"),
        ]
        self.receipt = {
            "schema": publication_readback.RECEIPT_SCHEMA,
            "repository": sub["repository"],
            "pullRequest": sub["pullRequest"],
            "headSha": sub["headSha"],
            "baseSha": sub["baseSha"],
            "mergeCommitSha": "cccccccccccccccccccccccccccccccccccccccc",
            "mergedAt": "2026-08-14T12:06:00Z",
            "ticket": sub["ticket"],
            "attestationId": self.attestation["attestationId"],
            "consumedNonce": self.attestation["antiReplay"]["nonce"],
            "publisher": copy.deepcopy(sub["publisher"]),
            "mergeActor": {
                "uri": "validation://principal/subactor-validator-app",
                "kind": "validator-app",
            },
            "recordKind": "autonomous-validator-proof",
        }
        self.effect = {
            "status": "verified",
            "evidenceDigest": "sha256:" + "d" * 64,
            "observedAt": "2026-08-14T12:07:00Z",
            "observer": {
                "uri": "validation://principal/subactor-readback",
                "kind": "service",
            },
        }

    def _run(
        self,
        run_id: int,
        name: str,
        conclusion: str | None,
        start: str,
        end: str | None,
        **overrides: Any,
    ) -> dict[str, Any]:
        return {
            "id": run_id,
            "name": name,
            "app": "github-actions",
            "workflow": WORKFLOW,
            "headSha": self.subject["headSha"],
            "baseSha": self.subject["baseSha"],
            "conclusion": conclusion,
            "startedAt": f"2026-08-14T{start}Z",
            "completedAt": None if end is None else f"2026-08-14T{end}Z",
            **overrides,
        }

    def _snapshot(self, *runs: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": check_runs.SNAPSHOT_SCHEMA,
            "subject": copy.deepcopy(self.subject),
            "complete": True,
            "runs": copy.deepcopy(list(runs)),
        }

    def _codes(self, findings: list[Any]) -> set[str]:
        return {item.code for item in findings}

    def test_pre_publish_happy_path_with_and_without_profile(self) -> None:
        report, findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertEqual(findings, [])
        self.assertTrue(report["eligibleForBoundedPublication"])
        self.assertFalse(report["mergeProvesEffect"])
        self.assertTrue(report["requiresReadback"])
        self.assertEqual(report["nonceToConsume"], self.attestation["antiReplay"]["nonce"])
        self.assertEqual(len(report["checks"]), 3)

        report_with_profile, profile_findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            profile=self.profile,
            check_name_map=CHECK_MAP,
        )
        self.assertEqual(profile_findings, [])
        self.assertTrue(report_with_profile["eligibleForBoundedPublication"])

    def test_pre_publish_rejects_drifted_subject_fields(self) -> None:
        drifts = {
            "headSha": "9" * 40,
            "baseSha": "8" * 40,
            "grantDigest": "sha256:" + "9" * 64,
            "policyDigest": "sha256:" + "8" * 64,
            "profileDigest": "sha256:" + "7" * 64,
            "changeDigest": "sha256:" + "6" * 64,
            "ticket": "ticket-999",
            "correlationId": "subactor-pr-99-other",
        }
        for field, value in drifts.items():
            with self.subTest(field=field):
                state = copy.deepcopy(self.live_state)
                state[field] = value
                report, findings = publication_readback.verify_pre_publication_gate(
                    self.attestation,
                    state,
                    self.inventory,
                    self._snapshot(*self.runs),
                    check_name_map=CHECK_MAP,
                )
                self.assertFalse(report["eligibleForBoundedPublication"])
                self.assertIsNone(report["nonceToConsume"])
                self.assertIn(SUBJECT, self._codes(findings))

    def test_pre_publish_rejects_audience_mismatch_and_consumed_nonce(self) -> None:
        state = copy.deepcopy(self.live_state)
        state["expectedAudience"] = "validation://audience/other-publisher"
        report, findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertFalse(report["eligibleForBoundedPublication"])
        self.assertIn(REPLAY, self._codes(findings))

        consumed = {self.attestation["antiReplay"]["nonce"]}
        report2, findings2 = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            consumed_nonces=consumed,
            check_name_map=CHECK_MAP,
        )
        self.assertFalse(report2["eligibleForBoundedPublication"])
        self.assertIn(REPLAY, self._codes(findings2))

    def test_pre_publish_rejects_rejected_decision_and_invalid_time(self) -> None:
        att = copy.deepcopy(self.attestation)
        att["decision"] = {
            "outcome": "rejected",
            "allowedEffect": "pull-request.merge",
            "reasonCodes": ["CHECK-FAILED"],
        }
        report, findings = publication_readback.verify_pre_publication_gate(
            att,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertFalse(report["eligibleForBoundedPublication"])
        self.assertIn(DECISION, self._codes(findings))

        for bad_time in ("2026-08-14T12:02:59Z", "2026-08-14T13:03:00Z"):
            with self.subTest(observedAt=bad_time):
                state = copy.deepcopy(self.live_state)
                state["observedAt"] = bad_time
                _, t_findings = publication_readback.verify_pre_publication_gate(
                    self.attestation,
                    state,
                    self.inventory,
                    self._snapshot(*self.runs),
                    check_name_map=CHECK_MAP,
                )
                self.assertIn(TIME, self._codes(t_findings))

    def test_pre_publish_rejects_profile_principal_mismatch(self) -> None:
        for stage, bad_uri in (
            ("attest", "validation://principal/other-validator"),
            ("verify", "validation://principal/other-verifier"),
            ("publish", "validation://principal/other-publisher"),
        ):
            with self.subTest(stage=stage):
                prof = copy.deepcopy(self.profile)
                for binding in prof["bindings"]:
                    if binding["stage"] == stage:
                        binding["principal"]["uri"] = bad_uri
                _, findings = publication_readback.verify_pre_publication_gate(
                    self.attestation,
                    self.live_state,
                    self.inventory,
                    self._snapshot(*self.runs),
                    profile=prof,
                    check_name_map=CHECK_MAP,
                )
                self.assertIn(INDEPENDENCE, self._codes(findings))

        bad_prof = copy.deepcopy(self.profile)
        bad_prof["schema"] = "wellmanifest.validation/profile/v0"
        _, schema_findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            profile=bad_prof,
            check_name_map=CHECK_MAP,
        )
        self.assertIn(PROFILE, self._codes(schema_findings))

    def test_pre_publish_rejects_check_coverage_and_run_failures(self) -> None:
        # Missing required check from attestation["checks"].
        att_missing = copy.deepcopy(self.attestation)
        att_missing["checks"] = [c for c in att_missing["checks"] if c["name"] != "security"]
        _, findings = publication_readback.verify_pre_publication_gate(
            att_missing,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(CHECKS, self._codes(findings))

        # Check-run failure.
        bad_runs = [
            self.runs[0],
            self._run(202, "tests / unit", "failure", "11:58:00", "12:01:00"),
            self.runs[2],
        ]
        _, fail_findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*bad_runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(CHECKS, self._codes(fail_findings))

        # Skipped run cannot satisfy required check.
        skipped_runs = [
            self.runs[0],
            self._run(203, "tests / unit", "skipped", "12:01:00", "12:01:00"),
            self.runs[2],
        ]
        _, skip_findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            self.inventory,
            self._snapshot(*skipped_runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(CHECKS, self._codes(skip_findings))

        # Untrusted inventory sourceSha.
        bad_inv = copy.deepcopy(self.inventory)
        bad_inv["sourceSha"] = self.subject["headSha"]
        _, inv_findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            self.live_state,
            bad_inv,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(SUBJECT, self._codes(inv_findings))

    def test_pre_publish_rejects_secret_in_live_state_and_non_attestation(self) -> None:
        state = copy.deepcopy(self.live_state)
        state["apiToken"] = "ghp_" + "a" * 36
        _, findings = publication_readback.verify_pre_publication_gate(
            self.attestation,
            state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn("ATTEST-SECRET-001", self._codes(findings))
        self.assertIn(SYNTAX, self._codes(findings))

        _, non_att_findings = publication_readback.verify_pre_publication_gate(
            self.profile,
            self.live_state,
            self.inventory,
            self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(SYNTAX, self._codes(non_att_findings))

    def test_readback_happy_paths_separate_merge_and_effect(self) -> None:
        # Autonomous proof without effectReadback awaits effect read-back.
        report, findings = publication_readback.verify_publication_readback(
            self.attestation, self.receipt
        )
        self.assertEqual(findings, [])
        self.assertTrue(report["mergeVerified"])
        self.assertFalse(report["effectVerified"])
        self.assertFalse(report["closureReady"])
        self.assertEqual(report["closureStatus"], "AWAITING_EFFECT_READBACK")
        self.assertTrue(report["autonomousValidatorProof"])
        self.assertFalse(report["manualOwnerOverride"])
        self.assertFalse(report["mergeProvesEffect"])

        # With independent verified effectReadback -> CLOSED_WITH_READBACK.
        rec_with_effect = copy.deepcopy(self.receipt)
        rec_with_effect["effectReadback"] = copy.deepcopy(self.effect)
        closed, closed_findings = publication_readback.verify_publication_readback(
            self.attestation,
            rec_with_effect,
            inventory=self.inventory,
            snapshot=self._snapshot(*self.runs),
            check_name_map=CHECK_MAP,
        )
        self.assertEqual(closed_findings, [])
        self.assertTrue(closed["mergeVerified"])
        self.assertTrue(closed["effectVerified"])
        self.assertTrue(closed["closureReady"])
        self.assertEqual(closed["closureStatus"], "CLOSED_WITH_READBACK")

        # Manual owner override is never autonomous validator proof.
        manual = copy.deepcopy(self.receipt)
        manual["recordKind"] = "manual-owner-override"
        manual["mergeActor"] = {
            "uri": "validation://principal/human-owner",
            "kind": "service",
        }
        m_report, m_findings = publication_readback.verify_publication_readback(
            self.attestation, manual
        )
        self.assertEqual(m_findings, [])
        self.assertTrue(m_report["mergeVerified"])
        self.assertFalse(m_report["autonomousValidatorProof"])
        self.assertTrue(m_report["manualOwnerOverride"])
        self.assertFalse(m_report["closureReady"])
        self.assertEqual(m_report["closureStatus"], "AWAITING_EFFECT_READBACK")

    def test_readback_rejects_mismatches_and_chronology_violations(self) -> None:
        mismatches = (
            ("headSha", "9" * 40, SUBJECT),
            ("baseSha", "8" * 40, SUBJECT),
            ("ticket", "ticket-999", SUBJECT),
            ("attestationId", "validation://attestation/subactor/other", SUBJECT),
            ("consumedNonce", "ZZZZZZZZZZZZZZZZZZZZZZZZ", REPLAY),
        )
        for field, value, code in mismatches:
            with self.subTest(field=field):
                rec = copy.deepcopy(self.receipt)
                rec[field] = value
                report, findings = publication_readback.verify_publication_readback(
                    self.attestation, rec
                )
                self.assertFalse(report["mergeVerified"])
                self.assertEqual(report["closureStatus"], "REJECTED")
                self.assertIn(code, self._codes(findings))

        for bad_merged in ("2026-08-14T12:03:59Z", "2026-08-14T13:03:00Z"):
            with self.subTest(mergedAt=bad_merged):
                rec = copy.deepcopy(self.receipt)
                rec["mergedAt"] = bad_merged
                _, findings = publication_readback.verify_publication_readback(
                    self.attestation, rec
                )
                self.assertIn(TIME, self._codes(findings))

    def test_readback_rejects_actor_boundary_and_self_certified_effect(self) -> None:
        # Implementer as autonomous merge actor.
        rec_self = copy.deepcopy(self.receipt)
        rec_self["mergeActor"] = copy.deepcopy(self.attestation["subject"]["implementer"])
        _, findings = publication_readback.verify_publication_readback(self.attestation, rec_self)
        self.assertIn(INDEPENDENCE, self._codes(findings))

        # Publisher mismatch.
        rec_pub = copy.deepcopy(self.receipt)
        rec_pub["publisher"] = {
            "uri": "validation://principal/wrong-publisher",
            "kind": "publisher",
        }
        _, pub_findings = publication_readback.verify_publication_readback(
            self.attestation, rec_pub
        )
        self.assertIn(INDEPENDENCE, self._codes(pub_findings))

        # Effect observed before merge.
        rec_early = copy.deepcopy(self.receipt)
        rec_early["effectReadback"] = {
            **copy.deepcopy(self.effect),
            "observedAt": "2026-08-14T12:05:59Z",
        }
        _, early_findings = publication_readback.verify_publication_readback(
            self.attestation, rec_early
        )
        self.assertIn(TIME, self._codes(early_findings))

        # Effect self-certified by implementer.
        rec_impl = copy.deepcopy(self.receipt)
        rec_impl["effectReadback"] = {
            **copy.deepcopy(self.effect),
            "observer": copy.deepcopy(self.attestation["subject"]["implementer"]),
        }
        _, impl_findings = publication_readback.verify_publication_readback(
            self.attestation, rec_impl
        )
        self.assertIn(INDEPENDENCE, self._codes(impl_findings))

    def test_readback_post_merge_audit_catches_skipped_over_failure_and_late_run(self) -> None:
        # wellmanifest/gui#15 pattern: failure before merge, skipped after merge.
        audit_runs = [
            self._run(
                159452910514,
                "governance / enforce",
                "failure",
                "12:04:00",
                "12:05:00",
                baseSha=None,
            ),
            self._run(
                159453410336,
                "governance / enforce",
                "skipped",
                "12:06:10",
                "12:06:10",
                baseSha=None,
            ),
            self.runs[1],
            self.runs[2],
        ]
        report, findings = publication_readback.verify_publication_readback(
            self.attestation,
            self.receipt,
            inventory=self.inventory,
            snapshot=self._snapshot(*audit_runs),
            check_name_map=CHECK_MAP,
        )
        self.assertFalse(report["mergeVerified"])
        self.assertIn(CHECKS, self._codes(findings))

        # Run completing at exact mergedAt cutoff stays pending.
        late_runs = [
            self._run(301, "governance / enforce", "success", "12:05:00", "12:06:00"),
            self.runs[1],
            self.runs[2],
        ]
        _, late_findings = publication_readback.verify_publication_readback(
            self.attestation,
            self.receipt,
            inventory=self.inventory,
            snapshot=self._snapshot(*late_runs),
            check_name_map=CHECK_MAP,
        )
        self.assertIn(CHECKS, self._codes(late_findings))

        # Partial audit input refused.
        _, partial_findings = publication_readback.verify_publication_readback(
            self.attestation, self.receipt, inventory=self.inventory
        )
        self.assertIn(SYNTAX, self._codes(partial_findings))

    def test_cli_pre_publish_readback_and_safe_json_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()

            def write_json(name: str, data: Any) -> Path:
                path = base / name
                path.write_text(json.dumps(data), encoding="utf-8")
                return path

            att_path = write_json("attestation.json", self.attestation)
            live_path = write_json("live.json", self.live_state)
            inv_path = write_json("inventory.json", self.inventory)
            snap_path = write_json("snapshot.json", self._snapshot(*self.runs))
            map_path = write_json("map.json", CHECK_MAP)
            prof_path = write_json("profile.json", self.profile)
            rec_path = write_json("receipt.json", {**self.receipt, "effectReadback": self.effect})
            consumed_path = write_json("consumed.json", [self.attestation["antiReplay"]["nonce"]])

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = publication_readback.main(
                    [
                        "pre-publish",
                        "--attestation",
                        str(att_path),
                        "--live-state",
                        str(live_path),
                        "--inventory",
                        str(inv_path),
                        "--snapshot",
                        str(snap_path),
                        "--profile",
                        str(prof_path),
                        "--check-name-map",
                        str(map_path),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out.getvalue())["eligibleForBoundedPublication"])

            out_fail = io.StringIO()
            with contextlib.redirect_stdout(out_fail):
                code_fail = publication_readback.main(
                    [
                        "pre-publish",
                        "--attestation",
                        str(att_path),
                        "--live-state",
                        str(live_path),
                        "--inventory",
                        str(inv_path),
                        "--snapshot",
                        str(snap_path),
                        "--consumed-nonces",
                        str(consumed_path),
                        "--check-name-map",
                        str(map_path),
                    ]
                )
            self.assertEqual(code_fail, 1)
            self.assertFalse(json.loads(out_fail.getvalue())["eligibleForBoundedPublication"])

            out_rb = io.StringIO()
            with contextlib.redirect_stdout(out_rb):
                code_rb = publication_readback.main(
                    [
                        "readback",
                        "--attestation",
                        str(att_path),
                        "--receipt",
                        str(rec_path),
                        "--inventory",
                        str(inv_path),
                        "--snapshot",
                        str(snap_path),
                        "--check-name-map",
                        str(map_path),
                    ]
                )
            self.assertEqual(code_rb, 0)
            self.assertEqual(json.loads(out_rb.getvalue())["closureStatus"], "CLOSED_WITH_READBACK")

            # Duplicate JSON key rejected by _safe_read_json.
            dup_path = base / "dup.json"
            dup_path.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
            out_dup = io.StringIO()
            with contextlib.redirect_stdout(out_dup):
                code_dup = publication_readback.main(
                    ["readback", "--attestation", str(att_path), "--receipt", str(dup_path)]
                )
            self.assertEqual(code_dup, 1)
            self.assertIn("duplicate JSON key", out_dup.getvalue())

            # Symlink input rejected by _safe_read_json.
            sym_path = base / "sym.json"
            sym_path.symlink_to(rec_path)
            out_sym = io.StringIO()
            with contextlib.redirect_stdout(out_sym):
                code_sym = publication_readback.main(
                    ["readback", "--attestation", str(att_path), "--receipt", str(sym_path)]
                )
            self.assertEqual(code_sym, 1)
            self.assertIn("symlink input is forbidden", out_sym.getvalue())

    def test_pr_18_criterion_evidence_is_strict_pinned_and_hold(self) -> None:
        evidence_path = ROOT / "docs" / "evidence" / "PR-18.json"
        raw = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn("/home/", raw)
        self.assertNotIn("/Users/", raw)

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError(f"duplicate JSON key: {key}")
                out[key] = value
            return out

        doc = json.loads(raw, object_pairs_hook=unique_object)
        self.assertEqual(doc["schema"], "wellmanifest.urg/criterion-evidence-record/v1alpha1")
        self.assertEqual(doc["task_ref"], "wellmanifest/validation-attestation/va-readback-01")
        self.assertEqual(doc["repository"], "wellmanifest/validation-attestation")
        self.assertEqual(doc["pr_number"], 18)
        self.assertEqual(doc["merge_commit"], "f74458913d04ed2e8dca695feb3862110f9ccf62")
        self.assertEqual(doc["review_id"], "PRR_kwDOT4c6r88AAAABhgE5Fw")

        for rel_path, expected_sha in doc["fixture_files"].items():
            actual_sha = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, rel_path)

        records = doc["evidence_records"]
        self.assertEqual(len(records), 3)
        expected_ids = {
            "wellmanifest/validation-attestation/va-readback-01#primary:a7e59ee471caabac",
            "wellmanifest/validation-attestation/va-readback-01#r61-check-coverage:d39a1fd50d2137e5",
            "wellmanifest/validation-attestation/va-readback-01#r64-contract-receipt:1235570b27af9994",
        }
        self.assertEqual({rec["criterion_id"] for rec in records}, expected_ids)
        for rec in records:
            self.assertEqual(rec["criterion_version"], 1)
            self.assertNotEqual(rec["actor"], rec["verifier_actor"])
            self.assertIs(rec["authority"], False)
            self.assertIs(rec["acceptance_granted"], False)
            self.assertEqual(rec["production_gate"], "HOLD")


if __name__ == "__main__":
    unittest.main()
