#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generic read-only return-package validator across manifest, Scope, Report v2, and URG v1alpha2.

Combines four independent validation layers without mutating inputs, calling external
APIs, or granting execution, import, or approval authority:
1. Archive & manifest SHA-256 verification (Report return-bundle v1 or Planfile return-package v1).
2. Scope export visibility, provenance, and recursive secret-hygiene audit.
3. Report manifest v2 (and explicit v1) contract validation including Docs delivery-plan binding.
4. URG v1alpha2 gap and v1alpha1 assessment closed-schema validation.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import re
import stat
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


def _load_urg_markdown_receipt_module() -> Any:
    if __package__:
        from . import urg_markdown_receipt

        return urg_markdown_receipt
    try:
        import urg_markdown_receipt

        return urg_markdown_receipt
    except ImportError:
        mod_path = Path(__file__).with_name("urg_markdown_receipt.py")
        spec = importlib.util.spec_from_file_location("_va_urg_markdown_receipt", mod_path)
        if spec is None or spec.loader is None:  # pragma: no cover
            raise RuntimeError("Unable to load urg_markdown_receipt module")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def _load_urg_criterion_report_module() -> Any:
    if __package__:
        from . import urg_criterion_report

        return urg_criterion_report
    try:
        import urg_criterion_report

        return urg_criterion_report
    except ImportError:
        mod_path = Path(__file__).with_name("urg_criterion_report.py")
        spec = importlib.util.spec_from_file_location("_va_urg_criterion_report", mod_path)
        if spec is None or spec.loader is None:  # pragma: no cover
            raise RuntimeError("Unable to load urg_criterion_report module")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


_urg_md = _load_urg_markdown_receipt_module()
URG_MARKDOWN_RECEIPT_SCHEMAS = _urg_md.URG_MARKDOWN_RECEIPT_SCHEMAS
validate_urg_markdown_receipt = _urg_md.validate_urg_markdown_receipt

_urg_crit = _load_urg_criterion_report_module()
URG_CRITERION_REPORT_SCHEMAS = _urg_crit.URG_CRITERION_REPORT_SCHEMAS
validate_urg_criterion_report = _urg_crit.validate_urg_criterion_report

RETURN_VALIDATION_SCHEMA = "wellmanifest.validation-attestation/return-package-verdict/v1"
RETURN_BUNDLE_SCHEMA = "wellmanifest.report/return-bundle/v1"
PLANFILE_RETURN_SCHEMA = "planfile.proposal-reconcile/return-package/v1"
SCOPE_EXPORT_SCHEMA = "wellmanifest.scope/export/v1"
SCOPE_RECEIPT_SCHEMA = "wellmanifest.scope/return-receipt/v1"
SCOPE_SOURCE_DIFF_SCHEMA = "wellmanifest.scope/source-diff/v1"
SCOPE_VISIBILITY_SCHEMA = "wellmanifest.scope/visibility/v1"
REPORT_V1_SCHEMA = "wellmanifest.report/manifest/v1"
REPORT_V2_SCHEMA = "wellmanifest.report/manifest/v2"
DOCS_DELIVERY_PLAN_SCHEMA = "wellmanifest.docs/delivery-plan/v1"
DOCS_DOCUMENT_V2_SCHEMA = "wellmanifest.docs/document/v2"
URG_GAP_SCHEMA = "wellmanifest.urg/gap/v1alpha2"
URG_ASSESSMENT_SCHEMA = "wellmanifest.urg/assessment/v1alpha1"

MANIFEST_FILE = "manifest.json"
MAX_ZIP_BYTES = 32 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 20_000

VALID_AUDIENCES = frozenset({"client", "contractor", "owner"})
VALID_PUBLICATION_STATES = frozenset({"draft", "review_only", "hold"})
VALID_COVERAGE_STATES = frozenset({"complete", "partial", "unknown"})
VALID_REPORT_STATUSES = frozenset({"draft", "final", "superseded"})
VALID_URG_STATES = frozenset({"unknown", "access_denied", "partial", "resolved", "contradicted"})
UNRESOLVED_URG_STATES = frozenset({"unknown", "access_denied", "partial"})

_BUNDLE_REQUIRED_FIELDS = frozenset({
    "schema",
    "bundle_id",
    "scope",
    "audience",
    "created",
    "source_revision",
    "publication_state",
    "redaction_applied",
    "coverage",
    "artifacts",
    "limitations",
    "authority",
    "execution_allowed",
    "auto_import",
    "acceptance_granted",
    "production_gate",
    "manifest_digest",
})
_PLANFILE_REQUIRED_FIELDS = frozenset({
    "schema",
    "scope",
    "report_hash",
    "authority",
    "auto_import",
    "production_gate",
    "files",
})
_COVERAGE_FIELDS = frozenset({"state", "unit", "expected", "observed", "unknown"})
_ARTIFACT_FIELDS = frozenset({"path", "sha256", "bytes"})
_SCOPE_EXPORT_FIELDS = frozenset({"schema", "scope", "audience", "grant_id", "data"})
_SCOPE_PROVENANCE_FIELDS = frozenset({"source_sha256", "exported_sha256", "redaction_applied"})
_DELIVERY_FIELDS = frozenset({"plan", "plan_sha256"})
_DELIVERY_PLAN_REQUIRED_FIELDS = frozenset({
    "schema",
    "repository",
    "owner",
    "scope",
    "kind",
    "id",
    "path",
    "index",
    "standard_revision",
    "policy_sha256",
})
_URG_GAP_FIELDS = frozenset({
    "schema",
    "id",
    "revision",
    "previous",
    "scope",
    "target",
    "property",
    "unit",
    "frame",
    "phenomenon",
    "region",
    "conditions",
    "recognized_at",
    "recorded_at",
    "hypothesis",
    "expected_evidence",
})
_URG_ASSESSMENT_FIELDS = frozenset({
    "schema",
    "gap",
    "gap_digest",
    "as_of",
    "state",
    "value",
    "evidence",
    "denied",
    "ignored",
})
_URG_IGNORED_REASONS = frozenset({
    "source_not_accepted",
    "scope_mismatch",
    "target_mismatch",
    "property_mismatch",
    "unit_mismatch",
    "frame_mismatch",
    "conditions_mismatch",
    "axes_mismatch",
    "outside_time",
    "outside_region",
})

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_PREFIXED_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REV_RE = re.compile(r"^[0-9a-f]{40}$")
_SCOPE_URI_RE = re.compile(
    r"^scope://(?![a-z0-9.-]*\.\.)[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
    r"(?:/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,4}$"
)
_URG_GAP_URN_RE = re.compile(r"^urn:uritime:gap:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?header|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
_NON_SECRET_TOKEN_COUNTER_KEY_RE = re.compile(
    r"^(?:(?:expected|previous)[_-]?)?fencing[_-]?token$"
    r"|^(?:(?:input|output|prompt|completion|total|cached|redacted|max|min)[_-]?)?"
    r"token[_-]?(?:count|counts|budget|limit|limits|usage|total|rate)$",
    re.IGNORECASE,
)


def _is_benign_token_counter(key: str, child: Any) -> bool:
    """Allow strictly finite numeric fencing/token counter metadata only."""
    return (
        bool(_NON_SECRET_TOKEN_COUNTER_KEY_RE.fullmatch(key))
        and isinstance(child, (int, float))
        and not isinstance(child, bool)
        and math.isfinite(child)
    )

# Constructed dynamically so this validator module carries no literal token prefixes.
_SECRET_VALUE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]+PRIV" + r"ATE KEY-----",
        r"\bsk" + r"-[A-Za-z0-9_-]{8,}",
        r"\bgh" + r"[pousr]_[A-Za-z0-9]{12,}",
        r"\bpa_" + r"at_[A-Za-z0-9_-]{8,}",
        r"\blk_" + r"svc_[A-Za-z0-9_-]{8,}",
        r"\bAK" + r"IA[0-9A-Z]{16}\b",
        r"(?i)\bbear" + r"er\s+[a-z0-9._~+/=-]{8,}",
    )
)

_UNKNOWN_FINDINGS = frozenset({
    "incomplete_coverage",
    "incomplete_source_versions",
    "incomplete_snapshot",
    "urg_assessment_unresolved",
    "missing_source_digest",
})


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def _is_prefixed_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_PREFIXED_DIGEST_RE.fullmatch(value))


def _is_safe_rel_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    if "\\" in path or path.startswith("/") or _DRIVE_RE.match(path):
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _scan_secrets(value: Any, findings: list[str], *, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and (
                bool(_NON_SECRET_TOKEN_COUNTER_KEY_RE.fullmatch(key))
                or _SECRET_KEY_RE.search(key)
            ):
                if (
                    child is not None
                    and child != ""
                    and child is not False
                    and not _is_benign_token_counter(key, child)
                ):
                    _add_finding(findings, "secret_detected")
                    return
            _scan_secrets(child, findings, path=f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_secrets(item, findings, path=f"{path}[{idx}]")
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_detected")
                return


def _check_visibility(
    data: Any,
    fields: Mapping[str, Any],
    audience: str,
    findings: list[str],
) -> None:
    if isinstance(data, Mapping):
        for key, child in data.items():
            if key not in fields:
                _add_finding(findings, "scope_unclassified_field")
                continue
            allowed = fields[key]
            if not isinstance(allowed, list) or audience not in allowed:
                _add_finding(findings, "scope_visibility_violation")
                continue
            _check_visibility(child, fields, audience, findings)
    elif isinstance(data, (list, tuple)):
        for item in data:
            _check_visibility(item, fields, audience, findings)


def _verify_manifest(
    manifest: Any,
    files_bytes: Mapping[str, bytes] | None,
    *,
    expected_scope: str | None,
    expected_audience: str | None,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    if not isinstance(manifest, Mapping):
        _add_finding(findings, "manifest_invalid_structure")
        return {"status": "FAIL", "schema": None, "file_count": 0}

    schema = manifest.get("schema")
    if schema == RETURN_BUNDLE_SCHEMA:
        return _verify_return_bundle_manifest(
            manifest,
            files_bytes,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
            require_complete=require_complete,
            findings=findings,
        )
    if schema == PLANFILE_RETURN_SCHEMA:
        return _verify_planfile_manifest(
            manifest,
            files_bytes,
            expected_scope=expected_scope,
            findings=findings,
        )
    _add_finding(findings, "manifest_unsupported_schema")
    return {
        "status": "FAIL",
        "schema": schema if isinstance(schema, str) else None,
        "file_count": 0,
    }


def _verify_return_bundle_manifest(
    manifest: Mapping[str, Any],
    files_bytes: Mapping[str, bytes] | None,
    *,
    expected_scope: str | None,
    expected_audience: str | None,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    before = len(findings)
    if set(manifest) != _BUNDLE_REQUIRED_FIELDS:
        _add_finding(findings, "manifest_invalid_structure")
    if (
        manifest.get("authority") != "advisory_only"
        or manifest.get("execution_allowed") is not False
        or manifest.get("auto_import") is not False
        or manifest.get("acceptance_granted") is not False
        or manifest.get("production_gate") != "HOLD"
    ):
        _add_finding(findings, "authority_violation")
    if manifest.get("publication_state") not in VALID_PUBLICATION_STATES:
        _add_finding(findings, "manifest_invalid_publication_state")
    if type(manifest.get("redaction_applied")) is not bool:
        _add_finding(findings, "invalid_redaction_flag")

    scope = manifest.get("scope")
    audience = manifest.get("audience")
    if expected_scope is not None and scope != expected_scope:
        _add_finding(findings, "scope_mismatch")
    if expected_audience is not None and audience != expected_audience:
        _add_finding(findings, "audience_mismatch")

    body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    try:
        expected_digest = _canonical_sha256(body)
    except (TypeError, ValueError):
        expected_digest = None
    if (
        not _is_digest(manifest.get("manifest_digest"))
        or expected_digest is None
        or manifest.get("manifest_digest") != expected_digest
    ):
        _add_finding(findings, "manifest_digest_mismatch")

    coverage = manifest.get("coverage")
    if not isinstance(coverage, Mapping) or set(coverage) != _COVERAGE_FIELDS:
        _add_finding(findings, "manifest_invalid_coverage")
    else:
        state = coverage.get("state")
        if state not in VALID_COVERAGE_STATES:
            _add_finding(findings, "manifest_invalid_coverage")
        elif require_complete and (state in ("partial", "unknown") or (
            _is_nonneg_int(coverage.get("unknown")) and coverage["unknown"] > 0
        )):
            _add_finding(findings, "incomplete_coverage")

    artifacts = manifest.get("artifacts")
    declared: dict[str, tuple[str, int]] = {}
    if not isinstance(artifacts, list):
        _add_finding(findings, "manifest_invalid_artifacts")
    else:
        for entry in artifacts:
            if not isinstance(entry, Mapping) or set(entry) != _ARTIFACT_FIELDS:
                _add_finding(findings, "manifest_invalid_artifacts")
                continue
            path, sha, size = entry.get("path"), entry.get("sha256"), entry.get("bytes")
            if not _is_safe_rel_path(path) or path == MANIFEST_FILE:
                _add_finding(findings, "unsafe_path")
                continue
            if path in declared:
                _add_finding(findings, "manifest_duplicate_artifact")
                continue
            if not _is_digest(sha) or not _is_nonneg_int(size):
                _add_finding(findings, "manifest_invalid_artifacts")
                continue
            declared[path] = (sha, size)

    if files_bytes is not None:
        _check_archive_files(declared, files_bytes, findings)

    new_findings = findings[before:]
    hard = [f for f in new_findings if f not in _UNKNOWN_FINDINGS]
    status = "FAIL" if hard else ("UNKNOWN" if new_findings else "PASS")
    return {
        "status": status,
        "schema": RETURN_BUNDLE_SCHEMA,
        "scope": scope if isinstance(scope, str) else None,
        "audience": audience if isinstance(audience, str) else None,
        "file_count": len(declared),
    }


def _verify_planfile_manifest(
    manifest: Mapping[str, Any],
    files_bytes: Mapping[str, bytes] | None,
    *,
    expected_scope: str | None,
    findings: list[str],
) -> dict[str, Any]:
    before = len(findings)
    if not _PLANFILE_REQUIRED_FIELDS.issubset(set(manifest)):
        _add_finding(findings, "manifest_invalid_structure")
    if (
        manifest.get("authority") is not False
        or manifest.get("auto_import") is not False
        or manifest.get("production_gate") != "HOLD"
    ):
        _add_finding(findings, "authority_violation")
    if manifest.get("execution_allowed") is True or manifest.get("acceptance_granted") is True:
        _add_finding(findings, "authority_violation")
    if not _is_digest(manifest.get("report_hash")):
        _add_finding(findings, "manifest_invalid_report_hash")

    scope = manifest.get("scope")
    if expected_scope is not None and scope != expected_scope:
        _add_finding(findings, "scope_mismatch")

    files_map = manifest.get("files")
    declared: dict[str, tuple[str, int | None]] = {}
    if not isinstance(files_map, Mapping):
        _add_finding(findings, "manifest_invalid_artifacts")
    else:
        for path, sha in files_map.items():
            if not _is_safe_rel_path(path) or path == MANIFEST_FILE:
                _add_finding(findings, "unsafe_path")
                continue
            if not _is_digest(sha):
                _add_finding(findings, "manifest_invalid_artifacts")
                continue
            declared[path] = (sha, None)

    if files_bytes is not None:
        _check_archive_files(declared, files_bytes, findings)

    new_findings = findings[before:]
    hard = [f for f in new_findings if f not in _UNKNOWN_FINDINGS]
    status = "FAIL" if hard else ("UNKNOWN" if new_findings else "PASS")
    return {
        "status": status,
        "schema": PLANFILE_RETURN_SCHEMA,
        "scope": scope if isinstance(scope, str) else None,
        "audience": None,
        "file_count": len(declared),
    }


def _check_archive_files(
    declared: Mapping[str, tuple[str, int | None]],
    files_bytes: Mapping[str, bytes],
    findings: list[str],
) -> None:
    actual_paths = {p for p in files_bytes if p != MANIFEST_FILE}
    for path in actual_paths:
        if not _is_safe_rel_path(path):
            _add_finding(findings, "unsafe_path")
    if actual_paths - set(declared):
        _add_finding(findings, "undeclared_file")
    if set(declared) - actual_paths:
        _add_finding(findings, "missing_declared_file")
    for path, (expected_sha, expected_size) in declared.items():
        raw = files_bytes.get(path)
        if raw is None:
            continue
        if expected_size is not None and len(raw) != expected_size:
            _add_finding(findings, "artifact_size_mismatch")
        if hashlib.sha256(raw).hexdigest() != expected_sha:
            _add_finding(findings, "artifact_digest_mismatch")


def _audit_scope_export_doc(
    export_doc: Any,
    *,
    vis_fields: Mapping[str, Any] | None,
    expected_scope: str | None,
    expected_audience: str | None,
    findings: list[str],
) -> None:
    if not isinstance(export_doc, Mapping) or set(export_doc) != _SCOPE_EXPORT_FIELDS:
        _add_finding(findings, "scope_invalid_export")
        return
    if export_doc.get("schema") != SCOPE_EXPORT_SCHEMA:
        _add_finding(findings, "scope_invalid_export")
    scope = export_doc.get("scope")
    audience = export_doc.get("audience")
    if not isinstance(scope, str) or not _SCOPE_URI_RE.fullmatch(scope):
        _add_finding(findings, "scope_invalid_uri")
    if expected_scope is not None and scope != expected_scope:
        _add_finding(findings, "scope_mismatch")
    if audience not in VALID_AUDIENCES:
        _add_finding(findings, "scope_invalid_audience")
    if expected_audience is not None and audience != expected_audience:
        _add_finding(findings, "audience_mismatch")
    if not isinstance(export_doc.get("data"), Mapping):
        _add_finding(findings, "scope_invalid_export")
        return
    if vis_fields is not None and isinstance(audience, str):
        _check_visibility(export_doc["data"], vis_fields, audience, findings)


def _audit_provenance(
    provenance: Any,
    exported_data: Any,
    findings: list[str],
) -> None:
    if not isinstance(provenance, Mapping) or not _SCOPE_PROVENANCE_FIELDS.issubset(provenance):
        _add_finding(findings, "invalid_provenance")
        return
    src = provenance.get("source_sha256")
    exp = provenance.get("exported_sha256")
    redacted = provenance.get("redaction_applied")
    if src is None:
        _add_finding(findings, "missing_source_digest")
    elif not _is_digest(src):
        _add_finding(findings, "invalid_source_digest")
    if not _is_digest(exp):
        _add_finding(findings, "exported_digest_mismatch")
    elif isinstance(exported_data, Mapping):
        try:
            actual = _canonical_sha256(exported_data)
        except (TypeError, ValueError):
            actual = None
        if actual != exp:
            _add_finding(findings, "exported_digest_mismatch")
    if type(redacted) is not bool:
        _add_finding(findings, "invalid_redaction_flag")
    elif _is_digest(src) and _is_digest(exp) and src != exp and redacted is not True:
        _add_finding(findings, "unacknowledged_redaction")


def _verify_scope(
    scope_docs: Sequence[Mapping[str, Any]],
    *,
    all_json_docs: Sequence[Any],
    visibility: Mapping[str, Any] | None,
    expected_scope: str | None,
    expected_audience: str | None,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    before = len(findings)
    for doc in all_json_docs:
        _scan_secrets(doc, findings)

    vis_fields: Mapping[str, Any] | None = None
    if visibility is not None:
        if (
            not isinstance(visibility, Mapping)
            or visibility.get("schema") != SCOPE_VISIBILITY_SCHEMA
            or not isinstance(visibility.get("fields"), Mapping)
        ):
            _add_finding(findings, "scope_invalid_visibility")
        else:
            vis_fields = visibility["fields"]

    for doc in scope_docs:
        if not isinstance(doc, Mapping):
            _add_finding(findings, "scope_invalid_export")
            continue
        schema = doc.get("schema")
        if schema == SCOPE_EXPORT_SCHEMA:
            _audit_scope_export_doc(
                doc,
                vis_fields=vis_fields,
                expected_scope=expected_scope,
                expected_audience=expected_audience,
                findings=findings,
            )
        elif schema == SCOPE_RECEIPT_SCHEMA:
            if (
                doc.get("authority") is not False
                or doc.get("auto_import") is not False
                or doc.get("execution_allowed") is not False
                or doc.get("production_gate") != "HOLD"
            ):
                _add_finding(findings, "authority_violation")
            export_doc = doc.get("export")
            _audit_scope_export_doc(
                export_doc,
                vis_fields=vis_fields,
                expected_scope=expected_scope,
                expected_audience=expected_audience,
                findings=findings,
            )
            exported_data = export_doc.get("data") if isinstance(export_doc, Mapping) else None
            _audit_provenance(doc.get("provenance"), exported_data, findings)
        elif schema == SCOPE_SOURCE_DIFF_SCHEMA:
            if (
                doc.get("authority") is not False
                or doc.get("auto_import") is not False
                or doc.get("execution_allowed") is not False
                or doc.get("production_gate") != "HOLD"
            ):
                _add_finding(findings, "authority_violation")
            if expected_scope is not None and doc.get("scope") != expected_scope:
                _add_finding(findings, "scope_mismatch")
            if expected_audience is not None and doc.get("audience") != expected_audience:
                _add_finding(findings, "audience_mismatch")
            if require_complete and doc.get("missing_versions"):
                _add_finding(findings, "incomplete_source_versions")
            if require_complete and doc.get("incomplete_versions"):
                _add_finding(findings, "incomplete_snapshot")
            exports = doc.get("exports")
            if isinstance(exports, Mapping):
                for export_doc in exports.values():
                    if export_doc is not None:
                        _audit_scope_export_doc(
                            export_doc,
                            vis_fields=vis_fields,
                            expected_scope=expected_scope,
                            expected_audience=expected_audience,
                            findings=findings,
                        )
            else:
                _add_finding(findings, "scope_invalid_export")
        else:
            _add_finding(findings, "scope_invalid_export")

    new_findings = findings[before:]
    hard = [f for f in new_findings if f not in _UNKNOWN_FINDINGS]
    status = "FAIL" if hard else ("UNKNOWN" if new_findings else "PASS")
    return {"status": status, "documents": len(scope_docs)}


def _verify_report(
    report_doc: Mapping[str, Any] | None,
    findings: list[str],
) -> dict[str, Any]:
    if report_doc is None:
        return {"status": "NOT_PRESENT", "schema": None}
    before = len(findings)
    if not isinstance(report_doc, Mapping):
        _add_finding(findings, "report_invalid_structure")
        return {"status": "FAIL", "schema": None}

    schema = report_doc.get("schema")
    if schema not in (REPORT_V1_SCHEMA, REPORT_V2_SCHEMA):
        _add_finding(findings, "report_invalid_schema")
    if report_doc.get("authority") != "none":
        _add_finding(findings, "authority_violation")
    for field in ("id", "owner", "scope", "coverage", "checks", "evidence"):
        if field not in report_doc:
            _add_finding(findings, "report_invalid_structure")
    if "status" in report_doc and report_doc.get("status") not in VALID_REPORT_STATUSES:
        _add_finding(findings, "report_invalid_status")

    if schema == REPORT_V2_SCHEMA:
        delivery = report_doc.get("delivery")
        if not isinstance(delivery, Mapping) or set(delivery) != _DELIVERY_FIELDS:
            _add_finding(findings, "report_invalid_delivery_plan")
        else:
            plan = delivery.get("plan")
            plan_sha = delivery.get("plan_sha256")
            if not isinstance(plan, Mapping) or not _DELIVERY_PLAN_REQUIRED_FIELDS.issubset(plan):
                _add_finding(findings, "report_invalid_delivery_plan")
            else:
                if plan.get("schema") != DOCS_DELIVERY_PLAN_SCHEMA:
                    _add_finding(findings, "report_invalid_delivery_plan")
                if plan.get("scope") not in ("repository", "organization"):
                    _add_finding(findings, "report_invalid_delivery_plan")
                if not isinstance(plan.get("standard_revision"), str) or not _REV_RE.fullmatch(
                    plan["standard_revision"]
                ):
                    _add_finding(findings, "report_invalid_delivery_plan")
                if not _is_digest(plan.get("policy_sha256")):
                    _add_finding(findings, "report_invalid_delivery_plan")
                if (
                    "document_schema" in plan
                    and plan["document_schema"] != DOCS_DOCUMENT_V2_SCHEMA
                ):
                    _add_finding(findings, "report_invalid_delivery_plan")
                if not _is_digest(plan_sha):
                    _add_finding(findings, "report_invalid_delivery_plan")
                else:
                    computed = hashlib.sha256(
                        json.dumps(dict(plan), sort_keys=True).encode("utf-8")
                    ).hexdigest()
                    if computed != plan_sha:
                        _add_finding(findings, "report_delivery_digest_mismatch")

    new_findings = findings[before:]
    hard = [f for f in new_findings if f not in _UNKNOWN_FINDINGS]
    status = "FAIL" if hard else ("UNKNOWN" if new_findings else "PASS")
    return {"status": status, "schema": schema if isinstance(schema, str) else None}


def _verify_urg(
    gaps: Sequence[Mapping[str, Any]],
    assessments: Sequence[Mapping[str, Any]],
    urg_markdown_receipts: Sequence[Mapping[str, Any]] = (),
    urg_criterion_reports: Sequence[Mapping[str, Any]] = (),
    *,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    if not gaps and not assessments and not urg_markdown_receipts and not urg_criterion_reports:
        return {"status": "NOT_PRESENT", "gaps": 0, "assessments": 0}
    before = len(findings)

    for gap in gaps:
        if not isinstance(gap, Mapping) or set(gap) != _URG_GAP_FIELDS:
            _add_finding(findings, "urg_invalid_gap")
            continue
        if gap.get("schema") != URG_GAP_SCHEMA:
            _add_finding(findings, "urg_invalid_gap")
        if not isinstance(gap.get("id"), str) or not _URG_GAP_URN_RE.fullmatch(gap["id"]):
            _add_finding(findings, "urg_invalid_gap_id")
        rev = gap.get("revision")
        if type(rev) is not int or rev < 1:
            _add_finding(findings, "urg_invalid_gap")
        prev = gap.get("previous")
        if prev is not None and not _is_prefixed_digest(prev):
            _add_finding(findings, "urg_invalid_gap")
        if not isinstance(gap.get("scope"), str) or not _SCOPE_URI_RE.fullmatch(gap["scope"]):
            _add_finding(findings, "urg_invalid_gap")

    for item in assessments:
        if not isinstance(item, Mapping) or set(item) != _URG_ASSESSMENT_FIELDS:
            _add_finding(findings, "urg_invalid_assessment")
            continue
        if item.get("schema") != URG_ASSESSMENT_SCHEMA:
            _add_finding(findings, "urg_invalid_assessment")
        if not isinstance(item.get("gap"), str) or not _URG_GAP_URN_RE.fullmatch(item["gap"]):
            _add_finding(findings, "urg_invalid_assessment")
        if not _is_prefixed_digest(item.get("gap_digest")):
            _add_finding(findings, "urg_invalid_assessment")
        ignored = item.get("ignored")
        if not isinstance(ignored, list):
            _add_finding(findings, "urg_invalid_assessment")
        else:
            for entry in ignored:
                if (
                    not isinstance(entry, Mapping)
                    or set(entry) != {"id", "reason"}
                    or entry.get("reason") not in _URG_IGNORED_REASONS
                ):
                    _add_finding(findings, "urg_invalid_assessment")
        state = item.get("state")
        if state not in VALID_URG_STATES:
            _add_finding(findings, "urg_invalid_assessment")
        elif state == "contradicted":
            _add_finding(findings, "urg_assessment_contradicted")
        elif require_complete and state in UNRESOLVED_URG_STATES:
            _add_finding(findings, "urg_assessment_unresolved")

    for receipt in urg_markdown_receipts:
        for code in validate_urg_markdown_receipt(receipt):
            _add_finding(findings, code)

    for report in urg_criterion_reports:
        for code in validate_urg_criterion_report(report):
            _add_finding(findings, code)

    new_findings = findings[before:]
    hard = [f for f in new_findings if f not in _UNKNOWN_FINDINGS]
    status = "FAIL" if hard else ("UNKNOWN" if new_findings else "PASS")
    result: dict[str, Any] = {
        "status": status,
        "gaps": len(gaps),
        "assessments": len(assessments),
    }
    if urg_markdown_receipts:
        result["markdown_receipts"] = len(urg_markdown_receipts)
    if urg_criterion_reports:
        result["criterion_reports"] = len(urg_criterion_reports)
    return result


def _build_verdict(
    *,
    layers: dict[str, dict[str, Any]],
    findings: list[str],
    expected_scope: str | None,
    expected_audience: str | None,
) -> dict[str, Any]:
    hard = [f for f in findings if f not in _UNKNOWN_FINDINGS]
    if hard:
        status = "FAIL"
    elif findings:
        status = "UNKNOWN"
    else:
        status = "PASS"

    digest_input = {
        "schema": RETURN_VALIDATION_SCHEMA,
        "status": status,
        "scope": expected_scope,
        "audience": expected_audience,
        "layers": layers,
        "findings": findings,
    }
    return {
        "schema": RETURN_VALIDATION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        "scope": expected_scope,
        "audience": expected_audience,
        "layers": layers,
        "findings": tuple(findings),
        "verdict_digest": _canonical_sha256(digest_input),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def validate_return_package(
    manifest: Mapping[str, Any],
    *,
    files_bytes: Mapping[str, bytes] | None = None,
    scope_docs: Sequence[Mapping[str, Any]] = (),
    report_doc: Mapping[str, Any] | None = None,
    urg_gaps: Sequence[Mapping[str, Any]] = (),
    urg_assessments: Sequence[Mapping[str, Any]] = (),
    urg_markdown_receipts: Sequence[Mapping[str, Any]] = (),
    urg_criterion_reports: Sequence[Mapping[str, Any]] = (),
    visibility: Mapping[str, Any] | None = None,
    expected_scope: str | None = None,
    expected_audience: str | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Validate a return package across manifest, Scope, Report v2, and URG v1alpha2."""
    if type(require_complete) is not bool:
        raise TypeError("require_complete must be a bool")

    findings: list[str] = []
    manifest_layer = _verify_manifest(
        manifest,
        files_bytes,
        expected_scope=expected_scope,
        expected_audience=expected_audience,
        require_complete=require_complete,
        findings=findings,
    )
    all_json_docs: list[Any] = [
        manifest,
        *scope_docs,
        *urg_gaps,
        *urg_assessments,
        *urg_markdown_receipts,
        *urg_criterion_reports,
    ]
    if report_doc is not None:
        all_json_docs.append(report_doc)
    scope_layer = _verify_scope(
        scope_docs,
        all_json_docs=all_json_docs,
        visibility=visibility,
        expected_scope=expected_scope,
        expected_audience=expected_audience,
        require_complete=require_complete,
        findings=findings,
    )
    report_layer = _verify_report(report_doc, findings)
    urg_layer = _verify_urg(
        urg_gaps,
        urg_assessments,
        urg_markdown_receipts,
        urg_criterion_reports,
        require_complete=require_complete,
        findings=findings,
    )
    layers = {
        "manifest": manifest_layer,
        "scope": scope_layer,
        "report": report_layer,
        "urg": urg_layer,
    }
    return _build_verdict(
        layers=layers,
        findings=findings,
        expected_scope=expected_scope,
        expected_audience=expected_audience,
    )


def _load_strict_json(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid constant: {c}")),
    )


def validate_return_zip(
    zip_path: str | Path,
    *,
    visibility: Mapping[str, Any] | None = None,
    expected_scope: str | None = None,
    expected_audience: str | None = None,
    require_complete: bool = True,
    max_zip_bytes: int = MAX_ZIP_BYTES,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Read and validate a return-package ZIP without extracting files to disk."""
    if type(require_complete) is not bool:
        raise TypeError("require_complete must be a bool")

    target = Path(zip_path)
    findings: list[str] = []
    if not target.exists() or target.is_symlink() or not target.is_file():
        _add_finding(findings, "zip_unreadable")
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )

    if target.stat().st_size > max_zip_bytes:
        _add_finding(findings, "zip_size_limit_exceeded")
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )

    files_bytes: dict[str, bytes] = {}
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(target, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                _add_finding(findings, "zip_entry_limit_exceeded")
            seen: set[str] = set()
            for info in infos:
                name = info.filename
                if name in seen:
                    _add_finding(findings, "zip_duplicate_entry")
                    continue
                seen.add(name)
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    _add_finding(findings, "zip_symlink_entry")
                    continue
                if not _is_safe_rel_path(name):
                    _add_finding(findings, "unsafe_path")
                    continue
                total_uncompressed += info.file_size
                if total_uncompressed > max_uncompressed_bytes:
                    _add_finding(findings, "zip_uncompressed_limit_exceeded")
                    break
                files_bytes[name] = archive.read(info)
    except (zipfile.BadZipFile, OSError, RuntimeError):
        _add_finding(findings, "zip_unreadable")

    if findings:
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )

    raw_manifest = files_bytes.get(MANIFEST_FILE)
    if raw_manifest is None:
        _add_finding(findings, "missing_manifest")
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )
    try:
        manifest = _load_strict_json(raw_manifest)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        _add_finding(findings, "manifest_invalid_json")
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )

    scope_docs: list[Mapping[str, Any]] = []
    report_doc: Mapping[str, Any] | None = None
    urg_gaps: list[Mapping[str, Any]] = []
    urg_assessments: list[Mapping[str, Any]] = []
    urg_markdown_receipts: list[Mapping[str, Any]] = []
    urg_criterion_reports: list[Mapping[str, Any]] = []
    extra_json_docs: list[Any] = []
    for name, raw in sorted(files_bytes.items()):
        if name == MANIFEST_FILE or not name.endswith(".json"):
            continue
        try:
            doc = _load_strict_json(raw)
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            _add_finding(findings, "invalid_json_artifact")
            continue
        if not isinstance(doc, Mapping):
            extra_json_docs.append(doc)
            continue
        schema = doc.get("schema")
        if schema in (SCOPE_EXPORT_SCHEMA, SCOPE_RECEIPT_SCHEMA, SCOPE_SOURCE_DIFF_SCHEMA):
            scope_docs.append(doc)
        elif schema in (REPORT_V1_SCHEMA, REPORT_V2_SCHEMA):
            report_doc = doc
        elif schema == URG_GAP_SCHEMA:
            urg_gaps.append(doc)
        elif schema == URG_ASSESSMENT_SCHEMA:
            urg_assessments.append(doc)
        elif isinstance(schema, str) and schema in URG_MARKDOWN_RECEIPT_SCHEMAS:
            urg_markdown_receipts.append(doc)
        elif isinstance(schema, str) and schema in URG_CRITERION_REPORT_SCHEMAS:
            urg_criterion_reports.append(doc)
        else:
            extra_json_docs.append(doc)

    if findings:
        return _build_verdict(
            layers={"manifest": {"status": "FAIL", "schema": None, "file_count": 0}},
            findings=findings,
            expected_scope=expected_scope,
            expected_audience=expected_audience,
        )

    verdict = validate_return_package(
        manifest,
        files_bytes=files_bytes,
        scope_docs=scope_docs,
        report_doc=report_doc,
        urg_gaps=urg_gaps,
        urg_assessments=urg_assessments,
        urg_markdown_receipts=urg_markdown_receipts,
        urg_criterion_reports=urg_criterion_reports,
        visibility=visibility,
        expected_scope=expected_scope,
        expected_audience=expected_audience,
        require_complete=require_complete,
    )
    if extra_json_docs:
        extra_findings: list[str] = []
        for doc in extra_json_docs:
            _scan_secrets(doc, extra_findings)
        if extra_findings:
            merged = list(verdict["findings"])
            for code in extra_findings:
                _add_finding(merged, code)
            verdict = _build_verdict(
                layers=verdict["layers"],
                findings=merged,
                expected_scope=expected_scope,
                expected_audience=expected_audience,
            )
    return verdict


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a return-package ZIP read-only.")
    sub = parser.add_subparsers(dest="command", required=True)
    verify_cmd = sub.add_parser("verify-zip", help="Validate a return-package ZIP.")
    verify_cmd.add_argument("zip_path", help="Path to the return-package ZIP file.")
    verify_cmd.add_argument("--visibility", help="Optional Scope visibility JSON file.")
    verify_cmd.add_argument("--expected-scope", help="Optional expected scope:// URI.")
    verify_cmd.add_argument("--expected-audience", help="Optional expected audience.")
    verify_cmd.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="Treat partial/unknown snapshots and assessments as PASS instead of UNKNOWN.",
    )
    args = parser.parse_args(argv)

    visibility: Mapping[str, Any] | None = None
    if args.visibility:
        visibility = _load_strict_json(Path(args.visibility).read_bytes())

    verdict = validate_return_zip(
        args.zip_path,
        visibility=visibility,
        expected_scope=args.expected_scope,
        expected_audience=args.expected_audience,
        require_complete=not args.allow_incomplete,
    )
    printable = dict(verdict)
    printable["findings"] = list(verdict["findings"])
    print(json.dumps(printable, sort_keys=True, ensure_ascii=False, indent=2))
    if verdict["status"] == "PASS":
        return 0
    if verdict["status"] == "UNKNOWN":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
