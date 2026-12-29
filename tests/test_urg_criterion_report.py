# SPDX-License-Identifier: Apache-2.0
"""Regression tests for URG criterion-evidence reports in return packages."""

from __future__ import annotations

import copy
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
from urg_criterion_report import (  # noqa: E402
    URG_CRITERION_FILE_AUDIT_SCHEMA,
    URG_CRITERION_GAPS_SCHEMA,
    validate_urg_criterion_report,
)

SCOPE = "scope://wellmanifest/validation-attestation/urg-criterion-tests"


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _seal(doc: dict) -> dict:
    keys = (
        "priority_scope",
        "as_of",
        "status",
        "counts",
        "priority_cards_summary",
        "evaluations",
        "missing_evidence_refs",
        "conflicts",
        "task_counts",
        "task_audits",
    )
    body = {k: doc[k] for k in keys if k in doc}
    doc["report_digest"] = "sha256:" + _canonical_sha256(body)
    return doc


def _example(schema: str, *, bound: bool = False) -> dict:
    gaps = [] if bound else ["GAP-CRIT-MISSING-EVIDENCE-REF"]
    row = {
        "criterion_id": "demo/ą",
        "review_label": "P01",
        "task_ref": "task-1",
        "version": 1,
        "gap_codes": gaps,
        "status": "EVIDENCE_BOUND" if bound else "UNKNOWN",
    }
    counts = {
        "total": 1,
        "unknown": int(not bound),
        "evidence_bound": int(bound),
        "conflict": 0,
    }
    doc: dict = {
        "schema": schema,
        "valid": bound,
        "authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "as_of": "2026-12-29T12:00:00Z",
        "priority_scope": "demo",
        "status": "PASS" if bound else "UNKNOWN",
        "counts": counts,
        "evaluations": [row],
        "priority_cards_summary": {"P01": dict(counts)},
        "conflicts": [],
        "missing_evidence_refs": [] if bound else [copy.deepcopy(row)],
    }
    if schema == URG_CRITERION_FILE_AUDIT_SCHEMA:
        state = "VALID_JSON_BOUND" if bound else "MISSING_REF"
        doc["task_counts"] = {"total_tasks": 1, "by_file_status": {state: 1}}
        doc["task_audits"] = [
            {
                "task_ref": "task-1",
                "file_status": state,
                "evidence_ref": "evidence/ok.json" if bound else None,
                "file_sha256": "b" * 64 if bound else None,
                "size_bytes": 123 if bound else None,
                "criteria_count": 1,
                "gap_codes": list(gaps),
            }
        ]
    return _seal(doc)


def _write_zip(
    path: Path,
    files: dict[str, bytes],
    *,
    coverage: str = "complete",
) -> tuple[Path, dict]:
    body = {
        "schema": RETURN_BUNDLE_SCHEMA,
        "bundle_id": "va-urg-criterion-test",
        "scope": SCOPE,
        "audience": "client",
        "created": "2026-12-29",
        "source_revision": "a" * 40,
        "publication_state": "review_only",
        "redaction_applied": True,
        "coverage": {
            "state": coverage,
            "unit": "files",
            "expected": len(files),
            "observed": len(files),
            "unknown": int(coverage != "complete"),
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
    manifest = {**body, "manifest_digest": _canonical_sha256(body)}
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))
        for name, raw in sorted(files.items()):
            zf.writestr(name, raw)
    return path, manifest


class UrgCriterionReportTests(unittest.TestCase):
    def test_valid_reports_pass_unit_package_and_zip(self) -> None:
        docs = [
            _example(URG_CRITERION_GAPS_SCHEMA, bound=False),
            _example(URG_CRITERION_GAPS_SCHEMA, bound=True),
            _example(URG_CRITERION_FILE_AUDIT_SCHEMA, bound=False),
            _example(URG_CRITERION_FILE_AUDIT_SCHEMA, bound=True),
        ]
        for doc in docs:
            self.assertEqual(validate_urg_criterion_report(doc), [])

        files = {
            f"urg/c-{idx}.json": json.dumps(doc, indent=2).encode("utf-8")
            for idx, doc in enumerate(docs)
        }
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            zpath, manifest = _write_zip(tp / "all.zip", files)
            pkg = validate_return_package(
                manifest,
                files_bytes=files,
                urg_criterion_reports=docs,
                expected_scope=SCOPE,
                expected_audience="client",
            )
            self.assertEqual((pkg["status"], pkg["findings"]), ("PASS", ()))
            self.assertEqual(pkg["layers"]["urg"]["criterion_reports"], 4)
            self.assertIs(pkg["acceptance_granted"], False)
            self.assertIs(pkg["execution_allowed"], False)
            self.assertEqual(pkg["production_gate"], "HOLD")

            zres = validate_return_zip(zpath, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual((zres["status"], zres["findings"]), ("PASS", ()))
            self.assertEqual(zres["layers"]["urg"]["criterion_reports"], 4)

            p_path, _ = _write_zip(tp / "partial.zip", files, coverage="partial")
            p_res = validate_return_zip(p_path, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(p_res["status"], "UNKNOWN")
            self.assertEqual(p_res["findings"], ("incomplete_coverage",))

    def test_digest_mismatch_and_source_fail_block_zip(self) -> None:
        doc = _example(URG_CRITERION_FILE_AUDIT_SCHEMA)
        doc["as_of"] = "2026-12-29T12:00:01Z"
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            z_bad, _ = _write_zip(tp / "bad.zip", {"urg/c.json": json.dumps(doc).encode("utf-8")})
            r_bad = validate_return_zip(z_bad, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_bad["status"], "FAIL")
            self.assertIn("urg_criterion_digest_mismatch", r_bad["findings"])

            doc["status"] = "FAIL"
            z_fail, _ = _write_zip(
                tp / "fail.zip",
                {"urg/c.json": json.dumps(_seal(doc)).encode("utf-8")},
            )
            r_fail = validate_return_zip(z_fail, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_fail["status"], "FAIL")
            self.assertIn("urg_criterion_source_failed", r_fail["findings"])

    def test_closed_envelope_and_integrity_rejections(self) -> None:
        for key, value in (
            ("authority", 0),
            ("auto_import", True),
            ("execution_allowed", True),
            ("acceptance_granted", True),
            ("valid", True),
            ("production_gate", "GO"),
            ("unexpected", True),
            ("schema", URG_CRITERION_FILE_AUDIT_SCHEMA),
        ):
            with self.subTest(key=key):
                bad = dict(_example(URG_CRITERION_GAPS_SCHEMA), **{key: value})
                self.assertTrue(validate_urg_criterion_report(bad))

        self.assertEqual(
            validate_urg_criterion_report("not-a-mapping"),
            ["urg_criterion_invalid"],
        )

        mutations = (
            (("counts", "unknown"), True),
            (("priority_cards_summary", "P01", "total"), 2),
            (("missing_evidence_refs",), []),
            (("status",), "PASS"),
            (("conflicts",), [{}]),
            (("as_of",), "2026-02-31T12:00:00Z"),
            (("evaluations", 0, "version"), False),
            (("evaluations", 0, "criterion_id"), " "),
            (("task_counts", "total_tasks"), 1.0),
            (("task_audits", 0, "criteria_count"), 0),
            (("task_audits", 0, "file_sha256"), "a" * 64),
        )
        for path, value in mutations:
            with self.subTest(path=path):
                doc = _example(URG_CRITERION_FILE_AUDIT_SCHEMA)
                target = doc
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = value
                self.assertEqual(
                    validate_urg_criterion_report(_seal(doc)),
                    ["urg_criterion_invalid"],
                )

        dup = _example(URG_CRITERION_GAPS_SCHEMA)
        dup["evaluations"] *= 2
        dup["missing_evidence_refs"] *= 2
        dup["counts"].update(total=2, unknown=2)
        dup["priority_cards_summary"]["P01"].update(total=2, unknown=2)
        self.assertEqual(validate_urg_criterion_report(_seal(dup)), ["urg_criterion_invalid"])

    def test_file_audit_statuses_and_path_traversal(self) -> None:
        for state, ref, reason in (
            ("ABSENT_FILE", "missing.json", "ABSENT-EVIDENCE-FILE"),
            ("NON_JSON_EVIDENCE", "README.md", "NON-JSON-EVIDENCE"),
            ("UNVERSIONED_OR_INCOMPLETE_EVIDENCE", "notes.json", "MISSING-EVIDENCE-REF"),
        ):
            with self.subTest(state=state):
                doc = _example(URG_CRITERION_FILE_AUDIT_SCHEMA)
                file_row = doc["task_audits"][0]
                file_row.update(evidence_ref=ref, file_status=state)
                if state != "ABSENT_FILE":
                    file_row.update(file_sha256="b" * 64, size_bytes=82)
                doc["task_counts"]["by_file_status"] = {state: 1}
                for item in (file_row, doc["evaluations"][0], doc["missing_evidence_refs"][0]):
                    item["gap_codes"] = ["GAP-CRIT-" + reason]
                self.assertEqual(validate_urg_criterion_report(_seal(doc)), [])

        for bad_ref in ("../outside.json", "/abs/file.json", "C:\\win.json"):
            with self.subTest(bad_ref=bad_ref):
                doc = _example(URG_CRITERION_FILE_AUDIT_SCHEMA, bound=True)
                doc["task_audits"][0]["evidence_ref"] = bad_ref
                self.assertEqual(
                    validate_urg_criterion_report(_seal(doc)),
                    ["urg_criterion_invalid"],
                )

    def test_secret_scan_and_backwards_compatibility(self) -> None:
        doc = _example(URG_CRITERION_GAPS_SCHEMA)
        doc["priority_scope"] = "leak " + ("s" + "k-" + ("Z" * 24))
        _seal(doc)
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            z_sec, _ = _write_zip(
                tp / "secret.zip",
                {"urg/c.json": json.dumps(doc).encode("utf-8")},
            )
            r_sec = validate_return_zip(z_sec, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_sec["status"], "FAIL")
            self.assertIn("secret_detected", r_sec["findings"])

            z_plain, _ = _write_zip(tp / "plain.zip", {"README.md": b"# Plain\n"})
            r_plain = validate_return_zip(z_plain, expected_scope=SCOPE, expected_audience="client")
            self.assertEqual(r_plain["status"], "PASS")
            self.assertEqual(
                r_plain["layers"]["urg"],
                {"status": "NOT_PRESENT", "gaps": 0, "assessments": 0},
            )


if __name__ == "__main__":
    unittest.main()
