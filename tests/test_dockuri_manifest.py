# SPDX-License-Identifier: Apache-2.0
"""Tests for profiles/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from return_package_validator import RETURN_BUNDLE_SCHEMA, _scan_secrets  # noqa: E402

MANIFEST_PATH = ROOT / "profiles" / "dockuri.json"


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"va_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class ValidationAttestationDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        findings: list[str] = []
        _scan_secrets(manifest, findings)
        self.assertEqual(findings, [])

        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-validation-attestation")
        self.assertEqual(
            manifest["repository"],
            "https://github.com/wellmanifest/validation-attestation",
        )
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 6)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-validation-attestation/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self.assertEqual(op["outputSchema"]["type"], "object")
            self.assertIs(op["outputSchema"]["additionalProperties"], False)

        by_id = {op["id"]: op for op in ops}
        for op_id in (
            "validate_attestation_return_package",
            "validate_return_zip",
            "verify_soak_window_receipts",
            "verify_soak_window_files",
        ):
            props = by_id[op_id]["outputSchema"]["properties"]
            self.assertIs(props["authority"]["const"], False)
            self.assertIs(props["auto_import"]["const"], False)
            self.assertIs(props["execution_allowed"]["const"], False)
            self.assertIs(props["acceptance_granted"]["const"], False)
            self.assertEqual(props["production_gate"]["const"], "HOLD")
            if op_id.startswith("validate_"):
                self.assertIn("gap-reg-validate-return-008", by_id[op_id]["tags"])
            else:
                self.assertIn("soak-verifier", by_id[op_id]["tags"])

        self.assertNotIn("validate_return_package", by_id)
        att_pkg = by_id["validate_attestation_return_package"]
        self.assertEqual(
            att_pkg["uri"],
            "proc://wellmanifest-validation-attestation/validate-return-package/v1",
        )
        self.assertEqual(
            att_pkg["runtimeRef"],
            "src/return_package_validator.py:validate_return_package",
        )

    def test_runtime_refs_resolve_and_smoke_invoke(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("src/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            resolved[op["id"]] = target

        payload = b"ok\n"
        body = {
            "schema": RETURN_BUNDLE_SCHEMA,
            "bundle_id": "smoke-001",
            "scope": "scope://github.com/demo/project",
            "audience": "client",
            "created": "2026-12-29",
            "source_revision": "a" * 40,
            "publication_state": "review_only",
            "redaction_applied": False,
            "coverage": {
                "state": "complete",
                "unit": "artifacts",
                "expected": 1,
                "observed": 1,
                "unknown": 0,
            },
            "artifacts": [
                {
                    "path": "note.txt",
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": len(payload),
                }
            ],
            "limitations": [],
            "authority": "advisory_only",
            "execution_allowed": False,
            "auto_import": False,
            "acceptance_granted": False,
            "production_gate": "HOLD",
        }
        bundle_manifest = {**body, "manifest_digest": _canonical_sha256(body)}
        fn = resolved["validate_attestation_return_package"]
        assert callable(fn)
        verdict = fn(bundle_manifest, files_bytes={"note.txt": payload})
        self.assertEqual(verdict["status"], "PASS")
        self.assertIs(verdict["authority"], False)
        self.assertEqual(verdict["production_gate"], "HOLD")


if __name__ == "__main__":
    unittest.main()
