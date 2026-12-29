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
    URG_EXT_INDEX_MARKDOWN_SCHEMA,
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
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


def _all_nine_valid_receipts() -> list[dict]:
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
            "status": "HOLD",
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
    def test_schema_registry_contains_nine_schemas(self) -> None:
        self.assertEqual(len(URG_MARKDOWN_RECEIPT_SCHEMAS), 9)
        receipts = _all_nine_valid_receipts()
        self.assertEqual({r["schema"] for r in receipts}, set(URG_MARKDOWN_RECEIPT_SCHEMAS))

    def test_all_nine_schemas_pass_unit_package_and_zip(self) -> None:
        receipts = _all_nine_valid_receipts()
        for rec in receipts:
            with self.subTest(schema=rec["schema"]):
                self.assertEqual(validate_urg_markdown_receipt(rec), [])

        files = {
            f"urg/r-{idx}.json": json.dumps(rec, indent=2).encode("utf-8")
            for idx, rec in enumerate(receipts)
        }
        with tempfile.TemporaryDirectory() as tmp:
            zpath, manifest = _write_zip(Path(tmp) / "all9.zip", files)
            pkg = validate_return_package(
                manifest,
                files_bytes=files,
                urg_markdown_receipts=receipts,
                expected_scope=SCOPE,
                expected_audience="client",
            )
            self.assertEqual(pkg["status"], "PASS")
            self.assertEqual(pkg["findings"], ())
            self.assertEqual(pkg["layers"]["urg"]["markdown_receipts"], 9)

            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(zres["status"], "PASS")
            self.assertEqual(zres["findings"], ())
            self.assertEqual(zres["layers"]["urg"]["status"], "PASS")
            self.assertEqual(zres["layers"]["urg"]["markdown_receipts"], 9)

    def test_fail_closed_digest_status_authority_and_secret_checks(self) -> None:
        gaps = _all_nine_valid_receipts()[6]
        lc = _all_nine_valid_receipts()[7]
        assess = _all_nine_valid_receipts()[8]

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
        ):
            self.assertEqual(validate_urg_markdown_receipt(bad), ["urg_markdown_receipt_invalid"])

        secret_md = "# Leak " + ("s" + "k-" + ("Z" * 24)) + "\n"
        secret_rec = {**gaps, "markdown": secret_md, "markdown_digest": _md_sha(secret_md)}
        files = {"urg/secret.json": json.dumps(secret_rec, indent=2).encode("utf-8")}
        with tempfile.TemporaryDirectory() as tmp:
            zpath, _ = _write_zip(Path(tmp) / "secret.zip", files)
            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(zres["status"], "FAIL")
            self.assertIn("secret_detected", zres["findings"])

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


if __name__ == "__main__":
    unittest.main()
