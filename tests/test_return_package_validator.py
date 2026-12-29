# SPDX-License-Identifier: Apache-2.0
"""Tests for the generic read-only return-package validator."""

from __future__ import annotations

import copy
import hashlib
import json
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from return_package_validator import (  # noqa: E402
    DOCS_DELIVERY_PLAN_SCHEMA,
    DOCS_DOCUMENT_V2_SCHEMA,
    PLANFILE_RETURN_SCHEMA,
    REPORT_V2_SCHEMA,
    RETURN_BUNDLE_SCHEMA,
    RETURN_VALIDATION_SCHEMA,
    SCOPE_EXPORT_SCHEMA,
    SCOPE_RECEIPT_SCHEMA,
    SCOPE_VISIBILITY_SCHEMA,
    URG_ASSESSMENT_SCHEMA,
    URG_GAP_SCHEMA,
    _scan_secrets,
    validate_return_package,
    validate_return_zip,
)

SCOPE = "scope://github.com/demo/project"


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _visibility() -> dict:
    return {
        "schema": SCOPE_VISIBILITY_SCHEMA,
        "scope": SCOPE,
        "fields": {
            "summary": ["client", "contractor", "owner"],
            "internal_notes": ["contractor", "owner"],
            "owner_audit": ["owner"],
        },
    }


def _scope_receipt(audience: str = "client", *, data: dict | None = None) -> dict:
    payload = {"summary": "Reconciled"} if data is None else data
    exported_sha = _canonical_sha256(payload)
    source_sha = "1" * 64 if audience == "client" else exported_sha
    return {
        "schema": SCOPE_RECEIPT_SCHEMA,
        "export": {
            "schema": SCOPE_EXPORT_SCHEMA,
            "scope": SCOPE,
            "audience": audience,
            "grant_id": "grant-001",
            "data": payload,
        },
        "provenance": {
            "source_sha256": source_sha,
            "exported_sha256": exported_sha,
            "redaction_applied": source_sha != exported_sha,
        },
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "production_gate": "HOLD",
    }


def _report_v2() -> dict:
    plan = {
        "schema": DOCS_DELIVERY_PLAN_SCHEMA,
        "repository": "demo/project",
        "owner": "demo/project",
        "scope": "repository",
        "kind": "analysis",
        "id": "rpt-001",
        "path": "docs/ANALYSIS/RETURN.md",
        "index": "docs/README.md",
        "standard_revision": "3" * 40,
        "policy_sha256": "4" * 64,
        "document_schema": DOCS_DOCUMENT_V2_SCHEMA,
    }
    return {
        "schema": REPORT_V2_SCHEMA,
        "id": "rpt-001",
        "owner": "demo/project",
        "scope": {"repository": "demo/project"},
        "status": "draft",
        "authority": "none",
        "coverage": {
            "state": "complete",
            "unit": "checks",
            "expected": 1,
            "observed": 1,
            "checks": {"PASS": 1, "FAIL": 0, "SKIP": 0, "NOT_RUN": 0},
        },
        "checks": [],
        "evidence": [],
        "delivery": {
            "plan": plan,
            "plan_sha256": hashlib.sha256(
                json.dumps(plan, sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        "acceptance": {"state": "pending", "reference": None},
    }


def _urg_gap() -> dict:
    return {
        "schema": URG_GAP_SCHEMA,
        "id": "urn:uritime:gap:return-gap-001",
        "revision": 1,
        "previous": None,
        "scope": SCOPE,
        "target": "urn:uritime:target:demo",
        "property": "parity",
        "unit": "ratio",
        "frame": "repo",
        "phenomenon": "readback",
        "region": None,
        "conditions": {},
        "recognized_at": "2026-12-29T09:00:00Z",
        "recorded_at": "2026-12-29T09:05:00Z",
        "hypothesis": "All layers match.",
        "expected_evidence": ["manifest", "scope", "report"],
    }


def _urg_assessment(state: str = "resolved") -> dict:
    return {
        "schema": URG_ASSESSMENT_SCHEMA,
        "gap": "urn:uritime:gap:return-gap-001",
        "gap_digest": "sha256:" + ("a" * 64),
        "as_of": "2026-12-29T09:10:00Z",
        "state": state,
        "value": None,
        "evidence": [],
        "denied": [],
        "ignored": [],
    }


def _bundle_manifest(
    files_map: dict[str, bytes],
    *,
    audience: str = "client",
    coverage_state: str = "complete",
) -> dict:
    artifacts = [
        {
            "path": path,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }
        for path, data in sorted(files_map.items())
    ]
    body = {
        "schema": RETURN_BUNDLE_SCHEMA,
        "bundle_id": "bundle-001",
        "scope": SCOPE,
        "audience": audience,
        "created": "2026-12-29",
        "source_revision": "b" * 40,
        "publication_state": "review_only",
        "redaction_applied": audience != "owner",
        "coverage": {
            "state": coverage_state,
            "unit": "layers",
            "expected": 3,
            "observed": 3 if coverage_state == "complete" else 2,
            "unknown": 0 if coverage_state == "complete" else 1,
        },
        "artifacts": artifacts,
        "limitations": ["Synthetic fixture only."],
        "authority": "advisory_only",
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
    return {**body, "manifest_digest": _canonical_sha256(body)}


def _write_zip(path: Path, manifest: dict, files_map: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", _json_bytes(manifest))
        for name, data in sorted(files_map.items()):
            archive.writestr(name, data)
    return path


class ReturnPackageValidatorTests(unittest.TestCase):
    def _assert_hold(self, verdict: dict) -> None:
        self.assertIs(verdict["authority"], False)
        self.assertIs(verdict["auto_import"], False)
        self.assertIs(verdict["execution_allowed"], False)
        self.assertIs(verdict["acceptance_granted"], False)
        self.assertEqual(verdict["production_gate"], "HOLD")

    def test_valid_multi_layer_return_bundle_zip_passes(self) -> None:
        files_map = {
            "scope-receipt.json": _json_bytes(_scope_receipt("client")),
            "report-v2.json": _json_bytes(_report_v2()),
            "urg-gap.json": _json_bytes(_urg_gap()),
            "urg-assessment.json": _json_bytes(_urg_assessment("resolved")),
        }
        manifest = _bundle_manifest(files_map, audience="client")
        with tempfile.TemporaryDirectory() as tmp:
            zpath = _write_zip(Path(tmp) / "return.zip", manifest, files_map)
            verdict = validate_return_zip(
                zpath,
                visibility=_visibility(),
                expected_scope=SCOPE,
                expected_audience="client",
            )
            again = validate_return_zip(
                zpath,
                visibility=_visibility(),
                expected_scope=SCOPE,
                expected_audience="client",
            )
        self.assertEqual(verdict["schema"], RETURN_VALIDATION_SCHEMA)
        self.assertEqual(verdict["status"], "PASS")
        self.assertTrue(verdict["valid"])
        self.assertEqual(verdict["findings"], ())
        self.assertEqual(verdict["verdict_digest"], again["verdict_digest"])
        for layer in ("manifest", "scope", "report", "urg"):
            self.assertEqual(verdict["layers"][layer]["status"], "PASS")
        self._assert_hold(verdict)

    def test_valid_planfile_return_package_zip_passes(self) -> None:
        files_map = {"report.json": _json_bytes({"ok": True})}
        manifest = {
            "schema": PLANFILE_RETURN_SCHEMA,
            "scope": SCOPE,
            "report_hash": "c" * 64,
            "authority": False,
            "auto_import": False,
            "production_gate": "HOLD",
            "files": {k: hashlib.sha256(v).hexdigest() for k, v in files_map.items()},
        }
        with tempfile.TemporaryDirectory() as tmp:
            zpath = _write_zip(Path(tmp) / "planfile.zip", manifest, files_map)
            verdict = validate_return_zip(zpath, expected_scope=SCOPE)
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["layers"]["manifest"]["schema"], PLANFILE_RETURN_SCHEMA)
        self._assert_hold(verdict)

    def test_manifest_tamper_extra_missing_traversal_symlink_and_authority(self) -> None:
        files_map = {"note.txt": b"hello"}
        manifest = _bundle_manifest(files_map)

        # Tampered content.
        res = validate_return_package(manifest, files_bytes={"note.txt": b"tampered"})
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("artifact_digest_mismatch", res["findings"])

        # Undeclared extra file.
        res = validate_return_package(
            manifest,
            files_bytes={"note.txt": b"hello", "extra.txt": b"x"},
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("undeclared_file", res["findings"])

        # Missing declared file.
        res = validate_return_package(manifest, files_bytes={})
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("missing_declared_file", res["findings"])

        # Authority violation.
        bad_auth = copy.deepcopy(manifest)
        bad_auth["execution_allowed"] = True
        res = validate_return_package(bad_auth, files_bytes=files_map)
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("authority_violation", res["findings"])

        # Path traversal & symlink inside ZIP.
        with tempfile.TemporaryDirectory() as tmp:
            traversal_zip = Path(tmp) / "traversal.zip"
            with zipfile.ZipFile(traversal_zip, "w") as zf:
                zf.writestr("../escape.txt", b"bad")
                zf.writestr("manifest.json", _json_bytes(manifest))
            res = validate_return_zip(traversal_zip)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("unsafe_path", res["findings"])

            symlink_zip = Path(tmp) / "symlink.zip"
            with zipfile.ZipFile(symlink_zip, "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, b"/etc/passwd")
                zf.writestr("manifest.json", _json_bytes(manifest))
            res = validate_return_zip(symlink_zip)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("zip_symlink_entry", res["findings"])

            oversize_zip = Path(tmp) / "oversize.zip"
            _write_zip(oversize_zip, manifest, files_map)
            res = validate_return_zip(oversize_zip, max_zip_bytes=16)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("zip_size_limit_exceeded", res["findings"])

    def test_scope_secret_visibility_redaction_and_mismatch(self) -> None:
        files_map = {"note.txt": b"ok"}
        manifest = _bundle_manifest(files_map)
        secret_value = "sk" + "-ant-synthetic-123456"

        # Secret value.
        bad_secret = _scope_receipt("client", data={"summary": secret_value})
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[bad_secret],
            visibility=_visibility(),
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("secret_detected", res["findings"])

        # Post-#35 hardening: numeric zero must not bypass secret keys via Python 0 == False,
        # and camelCase fencingToken strings/Bearer values must fail closed.
        camel_key = "fencing" + "Token"
        bearer_placeholder = "Bear" + "er example"
        for bad_payload in (
            {"token": 0},
            {"api_key": 0},
            {camel_key: "opaque"},
            {camel_key: bearer_placeholder},
        ):
            bad_doc = _scope_receipt("client", data={"summary": "ok", **bad_payload})
            vis_case = _visibility()
            for k in bad_payload:
                vis_case["fields"][k] = ["client", "contractor", "owner"]
            res_bad = validate_return_package(
                manifest,
                files_bytes=files_map,
                scope_docs=[bad_doc],
                visibility=vis_case,
            )
            self.assertEqual(res_bad["status"], "FAIL", f"expected FAIL for {bad_payload!r}")
            self.assertIn("secret_detected", res_bad["findings"], f"missing for {bad_payload!r}")

        # Bare PKCS#8 and labeled private key headers must all fail closed.
        key_suffix = "PRIV" + "ATE KEY-----"
        for label in ("", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "):
            pem_header = f"-----BEGIN {label}{key_suffix}"
            bad_pem = _scope_receipt("client", data={"summary": pem_header})
            res_pem = validate_return_package(
                manifest,
                files_bytes=files_map,
                scope_docs=[bad_pem],
                visibility=_visibility(),
            )
            self.assertEqual(res_pem["status"], "FAIL", f"expected FAIL for label={label!r}")
            self.assertIn("secret_detected", res_pem["findings"], f"missing for label={label!r}")

        # Benign numeric fencing_token and token_count metadata remain allowed.
        benign_vis = _visibility()
        benign_vis["fields"]["fencing_token"] = ["client", "contractor", "owner"]
        benign_vis["fields"]["token_count"] = ["client", "contractor", "owner"]
        ok_counters = _scope_receipt(
            "client", data={"summary": "ok", "fencing_token": 1, "token_count": 0}
        )
        res_ok = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[ok_counters],
            visibility=benign_vis,
        )
        self.assertNotIn("secret_detected", res_ok["findings"])

        # Disallowed audience field.
        leaked = _scope_receipt("client", data={"summary": "ok", "internal_notes": "leak"})
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[leaked],
            visibility=_visibility(),
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_visibility_violation", res["findings"])

        # Unclassified field.
        unclassified = _scope_receipt("client", data={"summary": "ok", "extra": "x"})
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[unclassified],
            visibility=_visibility(),
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_unclassified_field", res["findings"])

        # Unacknowledged redaction.
        unack = _scope_receipt("client")
        unack["provenance"]["redaction_applied"] = False
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[unack],
            visibility=_visibility(),
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("unacknowledged_redaction", res["findings"])

        # Scope / audience mismatch.
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[_scope_receipt("client")],
            expected_scope="scope://github.com/other/project",
            expected_audience="owner",
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("scope_mismatch", res["findings"])
        self.assertIn("audience_mismatch", res["findings"])

    def test_report_v2_and_urg_v1alpha2_validation(self) -> None:
        files_map = {"note.txt": b"ok"}
        manifest = _bundle_manifest(files_map)

        bad_report = _report_v2()
        bad_report["delivery"]["plan"]["schema"] = "wrong/v1"
        res = validate_return_package(manifest, files_bytes=files_map, report_doc=bad_report)
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("report_invalid_delivery_plan", res["findings"])

        bad_gap = _urg_gap()
        bad_gap["extra_field"] = True
        res = validate_return_package(manifest, files_bytes=files_map, urg_gaps=[bad_gap])
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("urg_invalid_gap", res["findings"])

        bad_id = _urg_gap()
        bad_id["id"] = "urn:wrong:1"
        res = validate_return_package(manifest, files_bytes=files_map, urg_gaps=[bad_id])
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("urg_invalid_gap_id", res["findings"])

        contradicted = _urg_assessment("contradicted")
        res = validate_return_package(
            manifest,
            files_bytes=files_map,
            urg_assessments=[contradicted],
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("urg_assessment_contradicted", res["findings"])

        for state in ("unknown", "partial", "access_denied"):
            with self.subTest(state=state):
                strict = validate_return_package(
                    manifest,
                    files_bytes=files_map,
                    urg_assessments=[_urg_assessment(state)],
                    require_complete=True,
                )
                self.assertEqual(strict["status"], "UNKNOWN")
                self.assertIn("urg_assessment_unresolved", strict["findings"])

                relaxed = validate_return_package(
                    manifest,
                    files_bytes=files_map,
                    urg_assessments=[_urg_assessment(state)],
                    require_complete=False,
                )
                self.assertEqual(relaxed["status"], "PASS")

    def test_partial_coverage_and_cli_exit_codes(self) -> None:
        files_map = {"report-v2.json": _json_bytes(_report_v2())}
        partial_manifest = _bundle_manifest(files_map, coverage_state="partial")
        complete_manifest = _bundle_manifest(files_map, coverage_state="complete")
        script = str(ROOT / "src" / "return_package_validator.py")

        with tempfile.TemporaryDirectory() as tmp:
            pass_zip = _write_zip(Path(tmp) / "pass.zip", complete_manifest, files_map)
            unk_zip = _write_zip(Path(tmp) / "unknown.zip", partial_manifest, files_map)
            fail_zip = Path(tmp) / "fail.zip"
            with zipfile.ZipFile(fail_zip, "w") as zf:
                zf.writestr("manifest.json", _json_bytes(complete_manifest))
                zf.writestr("report-v2.json", b"tampered")

            proc_pass = subprocess.run(
                [sys.executable, script, "verify-zip", str(pass_zip)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_pass.returncode, 0, proc_pass.stderr)
            self.assertEqual(json.loads(proc_pass.stdout)["status"], "PASS")

            proc_unk = subprocess.run(
                [sys.executable, script, "verify-zip", str(unk_zip)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_unk.returncode, 2, proc_unk.stderr)
            self.assertEqual(json.loads(proc_unk.stdout)["status"], "UNKNOWN")

            proc_allow = subprocess.run(
                [sys.executable, script, "verify-zip", str(unk_zip), "--allow-incomplete"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_allow.returncode, 0, proc_allow.stderr)
            self.assertEqual(json.loads(proc_allow.stdout)["status"], "PASS")

            proc_fail = subprocess.run(
                [sys.executable, script, "verify-zip", str(fail_zip)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 1, proc_fail.stderr)
            self.assertEqual(json.loads(proc_fail.stdout)["status"], "FAIL")

    def test_gap_va_29_benign_numeric_token_counters_vs_secrets(self) -> None:
        benign_data = {
            "summary": "ok",
            "fencing_token": 3,
            "fencingToken": 1,
            "previous_fencing_token": 2,
            "expected_fencing_token": 4,
            "token_count": 128,
            "prompt_token_count": 512,
            "token_budget": 4096,
            "token_rate": 12.5,
        }
        vis = _visibility()
        for key in benign_data:
            vis["fields"][key] = ["client", "contractor", "owner"]
        files_map = {"note.txt": b"ok"}
        manifest = _bundle_manifest(files_map)
        res_ok = validate_return_package(
            manifest,
            files_bytes=files_map,
            scope_docs=[_scope_receipt("client", data=benign_data)],
            visibility=vis,
        )
        self.assertEqual(res_ok["status"], "PASS", res_ok)
        self.assertEqual(res_ok["findings"], ())

        opaque_placeholder = "-".join(("opaque", "string"))
        synthetic_gh = "gh" + "p_1234567890abcdef1234"
        rejected_cases = [
            {"summary": "bad", "fencing_token": opaque_placeholder},
            {"summary": "bad", "fencing_token": synthetic_gh},
            {"summary": "bad", "token_count": "128"},
            {"summary": "bad", "fencing_token": True},
            {"summary": "bad", "token": 123},
            {"summary": "bad", "access_token": "abc"},
            {"summary": "bad", "auth_token": 1},
            {"summary": "bad", "api_key": "x"},
            {"summary": "bad", "client_secret": "y"},
            {"summary": "bad", "bearer": "z"},
        ]
        for bad_data in rejected_cases:
            vis_bad = _visibility()
            for key in bad_data:
                vis_bad["fields"][key] = ["client", "contractor", "owner"]
            res_bad = validate_return_package(
                manifest,
                files_bytes=files_map,
                scope_docs=[_scope_receipt("client", data=bad_data)],
                visibility=vis_bad,
            )
            self.assertEqual(res_bad["status"], "FAIL", bad_data)
            self.assertIn("secret_detected", res_bad["findings"], bad_data)

        nan_findings: list[str] = []
        _scan_secrets({"token_count": float("nan")}, nan_findings)
        self.assertIn("secret_detected", nan_findings)

        inf_findings: list[str] = []
        _scan_secrets({"fencing_token": float("inf")}, inf_findings)
        self.assertIn("secret_detected", inf_findings)


if __name__ == "__main__":
    unittest.main()
