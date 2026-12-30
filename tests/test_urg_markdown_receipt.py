# SPDX-License-Identifier: Apache-2.0
"""Unit and ZIP integration tests for all 9 URG Markdown receipt schemas."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from return_package_validator import (  # noqa: E402
    RETURN_BUNDLE_SCHEMA,
    validate_return_package,
    validate_return_zip,
)
from urg_markdown_receipt import (  # noqa: E402
    URG_ASSESSMENT_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
    URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
    URG_EXT_INDEX_MARKDOWN_SCHEMA,
    URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
    URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA,
    URG_MARKDOWN_RECEIPT_SCHEMAS,
    URG_TEXT_GAP_MARKDOWN_SCHEMA,
    validate_urg_markdown_receipt,
)

SCOPE = "scope://wellmanifest/validation-attestation/urg-md-tests"


def _md_sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _all_ten_valid_receipts() -> list[dict]:
    rep = "sha256:" + ("a" * 64)
    md = "# Valid Read-Only URG Report\n"
    md_sha = _md_sha(md)
    return [
        {
            "schema": URG_TEXT_GAP_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "HOLD",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "auto_reopen_done_cards": False,
            "blanket_import_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
            "promotes_criteria": 0,
        },
        {
            "schema": URG_EXT_INDEX_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "HOLD",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "self_authenticating_accepted": False,
            "task_level_promotion_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "HOLD",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "task_level_promotion_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "HOLD",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "criteria_promoted": 0,
            "authority": "advisory_only",
            "grants_execution_authority": False,
            "blanket_import_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "PASS",
            "readback_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "UNKNOWN",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
            "valid": True,
            "status": "PASS",
            "report_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
            "valid": True,
            "current_state": "resolved",
            "summary_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_ASSESSMENT_MARKDOWN_SCHEMA,
            "valid": True,
            "state": "resolved",
            "assessment_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
            "valid": True,
            "gap_id": "urn:uritime:gap:sample-001",
            "gap_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
        {
            "schema": URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
            "valid": True,
            "evidence_id": "urn:example:observation:1",
            "outcome": "observed",
            "evidence_digest": rep,
            "markdown_digest": md_sha,
            "markdown": md,
            "authority": False,
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        },
    ]


def _make_manifest(files: dict[str, bytes]) -> dict:
    body = {
        "schema": RETURN_BUNDLE_SCHEMA,
        "bundle_id": "va-urg-md-test",
        "scope": SCOPE,
        "audience": "client",
        "created": "2026-12-29",
        "source_revision": "a" * 40,
        "publication_state": "review_only",
        "redaction_applied": True,
        "coverage": {
            "state": "complete",
            "unit": "files",
            "expected": len(files),
            "observed": len(files),
            "unknown": 0,
        },
        "artifacts": [
            {"path": p, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
            for p, b in sorted(files.items())
        ],
        "limitations": [],
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
    return {**body, "manifest_digest": _canonical_sha256(body)}


def _write_zip(path: Path, files: dict[str, bytes]) -> tuple[Path, dict]:
    manifest = _make_manifest(files)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))
        for name, raw in sorted(files.items()):
            zf.writestr(name, raw)
    return path, manifest


class UrgMarkdownReceiptTests(unittest.TestCase):
    def test_schema_registry_contains_ten_schemas(self) -> None:
        self.assertEqual(len(URG_MARKDOWN_RECEIPT_SCHEMAS), 11)
        receipts = _all_ten_valid_receipts()
        self.assertEqual({r["schema"] for r in receipts}, set(URG_MARKDOWN_RECEIPT_SCHEMAS))

    def test_all_ten_schemas_pass_unit_package_and_zip(self) -> None:
        receipts = _all_ten_valid_receipts()
        for rec in receipts:
            with self.subTest(schema=rec["schema"]):
                self.assertEqual(validate_urg_markdown_receipt(rec), [])

        files = {
            f"urg/r-{idx}.json": json.dumps(rec, indent=2).encode("utf-8")
            for idx, rec in enumerate(receipts)
        }
        with tempfile.TemporaryDirectory() as tmp:
            zpath, manifest = _write_zip(Path(tmp) / "all11.zip", files)
            pkg = validate_return_package(
                manifest,
                files_bytes=files,
                urg_markdown_receipts=receipts,
                expected_scope=SCOPE,
                expected_audience="client",
            )
            self.assertEqual(pkg["status"], "PASS")
            self.assertEqual(pkg["findings"], ())
            self.assertEqual(pkg["layers"]["urg"]["markdown_receipts"], 11)

            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(zres["status"], "PASS")
            self.assertEqual(zres["findings"], ())
            self.assertEqual(zres["layers"]["urg"]["status"], "PASS")
            self.assertEqual(zres["layers"]["urg"]["markdown_receipts"], 11)

    def test_fail_closed_digest_status_authority_and_secret_checks(self) -> None:
        gaps = _all_ten_valid_receipts()[6]
        lc = _all_ten_valid_receipts()[7]
        assess = _all_ten_valid_receipts()[8]
        gap_def = _all_ten_valid_receipts()[9]

        self.assertEqual(
            validate_urg_markdown_receipt({**gaps, "status": "FAIL"}),
            ["urg_markdown_receipt_failed"],
        )
        self.assertEqual(
            validate_urg_markdown_receipt({**gaps, "markdown": "# Tampered\n"}),
            ["urg_markdown_digest_mismatch"],
        )
        self.assertEqual(
            validate_urg_markdown_receipt({**lc, "markdown": "# Tampered\n"}),
            ["urg_markdown_digest_mismatch"],
        )
        self.assertEqual(
            validate_urg_markdown_receipt({**assess, "markdown": "# Tampered\n"}),
            ["urg_markdown_digest_mismatch"],
        )
        self.assertEqual(
            validate_urg_markdown_receipt("not-a-mapping"),  # type: ignore[arg-type]
            ["urg_markdown_receipt_invalid"],
        )

        for bad in (
            {**gaps, "authority": True},
            {**gaps, "execution_allowed": True},
            {**gaps, "auto_import": True},
            {**gaps, "acceptance_granted": True},
            {**gaps, "production_gate": "GO"},
            {**gaps, "report_digest": "bad"},
            {**lc, "current_state": "closed"},
            {**lc, "summary_digest": None},
            {**assess, "state": "closed"},
            {**assess, "assessment_digest": None},
            {**gap_def, "gap_id": "not-a-urn"},
            {**gap_def, "gap_id": None},
            {**gap_def, "gap_digest": None},
            {**gap_def, "authority": True},
            {**gap_def, "execution_allowed": True},
            {**gap_def, "production_gate": "GO"},
        ):
            self.assertEqual(validate_urg_markdown_receipt(bad), ["urg_markdown_receipt_invalid"])
        self.assertEqual(
            validate_urg_markdown_receipt({**gap_def, "markdown": "# Tampered\n"}),
            ["urg_markdown_digest_mismatch"],
        )

        secret_md = "# Leak " + ("s" + "k-" + ("Z" * 24)) + "\n"
        secret_rec = {**gaps, "markdown": secret_md, "markdown_digest": _md_sha(secret_md)}
        files = {"urg/secret.json": json.dumps(secret_rec, indent=2).encode("utf-8")}
        with tempfile.TemporaryDirectory() as tmp:
            zpath, _ = _write_zip(Path(tmp) / "secret.zip", files)
            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(zres["status"], "FAIL")
            self.assertIn("secret_detected", zres["findings"])

    def test_schema_local_statuses_and_cross_schema_rejection(self) -> None:
        self.assertEqual(
            set(URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA),
            set(URG_MARKDOWN_RECEIPT_SCHEMAS) - {URG_GAP_DEFINITION_MARKDOWN_SCHEMA},
        )
        base_by_schema = {r["schema"]: r for r in _all_ten_valid_receipts()}

        def _with_status(schema: str, status: str) -> dict:
            rec = dict(base_by_schema[schema])
            key = (
                "current_state"
                if schema == URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA
                else (
                    "state"
                    if schema == URG_ASSESSMENT_MARKDOWN_SCHEMA
                    else ("outcome" if schema == URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA else "status")
                )
            )
            md = f"# {schema}\n\n- {key}: `{status}`\n"
            rec[key] = status
            rec["markdown"] = md
            rec["markdown_digest"] = _md_sha(md)
            return rec

        positive_cases = (
            (URG_TEXT_GAP_MARKDOWN_SCHEMA, "RESOLVED_ADVISORY"),
            (URG_TEXT_GAP_MARKDOWN_SCHEMA, "HOLD"),
            (URG_EXT_INDEX_MARKDOWN_SCHEMA, "VERIFIED"),
            (URG_EXT_INDEX_MARKDOWN_SCHEMA, "HOLD"),
            (URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA, "QUALIFIED"),
            (URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA, "HOLD"),
            (URG_GAP_PRIORITY_MARKDOWN_SCHEMA, "READY_FOR_PROPOSAL"),
            (URG_GAP_PRIORITY_MARKDOWN_SCHEMA, "HOLD"),
            (URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA, "PASS"),
            (URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA, "UNKNOWN"),
            (URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA, "PASS"),
            (URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA, "UNKNOWN"),
            (URG_CRITERION_GAPS_MARKDOWN_SCHEMA, "PASS"),
            (URG_CRITERION_GAPS_MARKDOWN_SCHEMA, "UNKNOWN"),
            (URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA, "opened"),
            (URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA, "resolved"),
            (URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA, "reopened"),
            (URG_ASSESSMENT_MARKDOWN_SCHEMA, "unknown"),
            (URG_ASSESSMENT_MARKDOWN_SCHEMA, "access_denied"),
            (URG_ASSESSMENT_MARKDOWN_SCHEMA, "partial"),
            (URG_ASSESSMENT_MARKDOWN_SCHEMA, "resolved"),
            (URG_ASSESSMENT_MARKDOWN_SCHEMA, "contradicted"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for idx, (schema, status) in enumerate(positive_cases):
                with self.subTest(schema=schema, status=status):
                    rec = _with_status(schema, status)
                    self.assertEqual(validate_urg_markdown_receipt(rec), [])
                    files = {f"urg/ok-{idx}.json": json.dumps(rec).encode("utf-8")}
                    zpath, manifest = _write_zip(tp / f"ok-{idx}.zip", files)
                    pkg = validate_return_package(
                        manifest,
                        files_bytes=files,
                        urg_markdown_receipts=[rec],
                        expected_scope=SCOPE,
                        expected_audience="client",
                    )
                    self.assertEqual((pkg["status"], pkg["findings"]), ("PASS", ()))
                    zres = validate_return_zip(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual((zres["status"], zres["findings"]), ("PASS", ()))

            negative_cases = (
                (URG_TEXT_GAP_MARKDOWN_SCHEMA, "READY_FOR_PROPOSAL"),
                (URG_GAP_PRIORITY_MARKDOWN_SCHEMA, "RESOLVED_ADVISORY"),
                (URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA, "VERIFIED"),
                (URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA, "HOLD"),
                (URG_GAP_PRIORITY_MARKDOWN_SCHEMA, "PASS"),
                (URG_TEXT_GAP_MARKDOWN_SCHEMA, "FAIL"),
            )
            for idx, (schema, bad_status) in enumerate(negative_cases):
                with self.subTest(schema=schema, bad_status=bad_status):
                    rec = _with_status(schema, bad_status)
                    self.assertEqual(
                        validate_urg_markdown_receipt(rec),
                        ["urg_markdown_receipt_invalid"],
                    )
                    files = {f"urg/bad-{idx}.json": json.dumps(rec).encode("utf-8")}
                    zpath, _ = _write_zip(tp / f"bad-{idx}.zip", files)
                    zres = validate_return_zip(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual(zres["status"], "FAIL")
                    self.assertIn("urg_markdown_receipt_invalid", zres["findings"])

            for idx, schema in enumerate((
                URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
                URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
                URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
            )):
                with self.subTest(schema=schema, status="FAIL"):
                    rec = _with_status(schema, "FAIL")
                    self.assertEqual(
                        validate_urg_markdown_receipt(rec),
                        ["urg_markdown_receipt_failed"],
                    )
                    files = {f"urg/fail-{idx}.json": json.dumps(rec).encode("utf-8")}
                    zpath, _ = _write_zip(tp / f"fail-{idx}.zip", files)
                    zres = validate_return_zip(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual(zres["status"], "FAIL")
                    self.assertIn("urg_markdown_receipt_failed", zres["findings"])

    def test_backwards_compatibility_without_markdown_receipts(self) -> None:
        files = {"README.md": b"# Plain package\n"}
        with tempfile.TemporaryDirectory() as tmp:
            zpath, _ = _write_zip(Path(tmp) / "plain.zip", files)
            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(zres["status"], "PASS")
            self.assertEqual(
                zres["layers"]["urg"],
                {"status": "NOT_PRESENT", "gaps": 0, "assessments": 0},
            )

    def test_hygiene_scan_rejects_secret_host_path_and_luhn_pan_in_unit_and_zip(self) -> None:
        fake_secret = "s" + "k-" + ("A" * 24)
        fake_encrypted_pem = "-----BEGIN ENCRYPTED " + "PRI" + "VATE KEY-----"
        fake_bare_bearer = "Bea" + "rer " + "synthetic_tok_123456"
        fake_path = "/h" + "ome/alice/secret.txt"
        fake_pan = "4111" + (" 1111" * 3)
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for label, leaked, expected_code in (
                ("secret", fake_secret, "secret_pattern_detected"),
                ("encrypted_pem", fake_encrypted_pem, "secret_pattern_detected"),
                ("bare_bearer", fake_bare_bearer, "secret_pattern_detected"),
                ("host_path", fake_path, "host_path_leak"),
                ("pan", fake_pan, "payment_card_pan_forbidden"),
            ):
                with self.subTest(case=label):
                    rec = {
                        "schema": URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
                        "valid": True,
                        "status": "PASS",
                        "report_digest": "sha256:" + "1" * 64,
                        "markdown": leaked,
                        "markdown_digest": _md_sha(leaked),
                        "authority": False,
                        "auto_import": False,
                        "execution_allowed": False,
                        "acceptance_granted": False,
                        "production_gate": "HOLD",
                    }
                    self.assertIn(expected_code, validate_urg_markdown_receipt(rec))
                    files = {f"urg/leak-{label}.json": json.dumps(rec).encode("utf-8")}
                    zpath, _ = _write_zip(tp / f"leak-{label}.zip", files)
                    zres = validate_return_zip(
                        zpath, expected_scope=SCOPE, expected_audience="client"
                    )
                    self.assertEqual(zres["status"], "FAIL")
                    self.assertTrue(
                        expected_code in zres["findings"] or "secret_detected" in zres["findings"],
                        zres["findings"],
                    )


    def test_evidence_record_markdown_validation_and_guards(self) -> None:
        ev = _all_ten_valid_receipts()[10]
        self.assertEqual(validate_urg_markdown_receipt(ev), [])
        denied = {**ev, "outcome": "access_denied"}
        self.assertEqual(validate_urg_markdown_receipt(denied), [])
        self.assertEqual(
            validate_urg_markdown_receipt({**ev, "markdown": "# Tampered\n"}),
            ["urg_markdown_digest_mismatch"],
        )
        for bad in (
            {**ev, "outcome": "unknown"},
            {**ev, "outcome": None},
            {**ev, "evidence_id": "not-a-uri"},
            {**ev, "evidence_id": None},
            {**ev, "evidence_digest": None},
            {**ev, "authority": True},
            {**ev, "execution_allowed": True},
            {**ev, "auto_import": True},
            {**ev, "acceptance_granted": True},
            {**ev, "production_gate": "GO"},
        ):
            self.assertEqual(validate_urg_markdown_receipt(bad), ["urg_markdown_receipt_invalid"])
        self.assertIn(
            "host_path_leak",
            validate_urg_markdown_receipt({**ev, "evidence_id": "/h" + "ome/alice/secret"}),
        )


if __name__ == "__main__":
    unittest.main()
