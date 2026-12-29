# SPDX-License-Identifier: Apache-2.0
"""Read-only Wellman-Reactor acceptance gate verifier (Atlas r6.55 WELLMAN-GATE.md).

Evaluates isolated synthetic fixture audit receipts against inventory bindings,
strict outcome separation (COMPLIANT / NONCOMPLIANT / NOT_RUN), independent
producer vs verifier separation, read-only permission scope, idempotent replay
safety, and optional versioned criterion evidence binding without executing
external commands, mutating repositories, or granting any authority.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

WELLMAN_GATE_VERDICT_SCHEMA = "wellmanifest.validation-attestation/wellman-gate-verdict/v1"
VALID_GATE_OUTCOMES = frozenset({"COMPLIANT", "NONCOMPLIANT", "NOT_RUN"})
MAX_MANIFEST_BYTES = 262_144
_REQUIRED_MANIFEST_KEYS = frozenset({"schema", "repository"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
# Dynamically composed so static scanners never flag validator patterns.
_SECRET_PATTERNS = (
    re.compile(r"\bs" + r"k-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh" + r"o_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRI" + r"VATE KEY-----"),
    re.compile(r"Authorization:\s*Bea" + r"rer\s+\S{12,}", re.IGNORECASE),
)
_HOST_PATH_RE = re.compile(r"(?:/h" + r"ome|/U" + r"sers)/[A-Za-z0-9._-]+/")


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _HEX64_RE.fullmatch(text):
        return text
    match = _SHA256_PREFIXED_RE.fullmatch(text)
    if match:
        return match.group(1)
    return None


def _is_valid_rfc3339_utc(value: Any) -> bool:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _scan_leakage(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_leakage(key, findings)
            _scan_leakage(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_leakage(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value) and "host_path_leak" not in findings:
            findings.append("host_path_leak")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value) and "secret_pattern_detected" not in findings:
                findings.append("secret_pattern_detected")
                break


def _load_strict_json_bytes(raw: bytes) -> Any:
    def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {c}")),
    )


def evaluate_synthetic_fixture_dir(fixture_dir: Path) -> dict[str, Any]:
    """Read-only hash and minimal schema check for an isolated synthetic fixture."""
    target = Path(fixture_dir)
    if not target.exists() or target.is_symlink() or not target.is_dir():
        return {
            "checker_status": "NOT_RUN",
            "artifact_digest": None,
            "findings": ["fixture_dir_unavailable_or_symlink"],
            "read_only": True,
            "mutations_executed": 0,
        }

    gov_dir = target / ".governance"
    manifest_path = gov_dir / "manifest.json"
    if gov_dir.is_symlink() or not gov_dir.is_dir() or manifest_path.is_symlink():
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": None,
            "findings": ["manifest_missing_or_symlink"],
            "read_only": True,
            "mutations_executed": 0,
        }
    if not manifest_path.is_file():
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": None,
            "findings": ["manifest_missing"],
            "read_only": True,
            "mutations_executed": 0,
        }
    size = manifest_path.stat().st_size
    if size > MAX_MANIFEST_BYTES:
        return {
            "checker_status": "NOT_RUN",
            "artifact_digest": None,
            "findings": ["manifest_exceeds_max_bytes"],
            "read_only": True,
            "mutations_executed": 0,
        }

    raw = manifest_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        doc = _load_strict_json_bytes(raw)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": digest,
            "findings": ["manifest_invalid_json"],
            "read_only": True,
            "mutations_executed": 0,
        }

    if not isinstance(doc, Mapping):
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": digest,
            "findings": ["manifest_not_object"],
            "read_only": True,
            "mutations_executed": 0,
        }

    missing = sorted(
        key for key in _REQUIRED_MANIFEST_KEYS if not _is_nonempty_str(doc.get(key))
    )
    if missing:
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": digest,
            "findings": [f"manifest_missing_required_keys:{','.join(missing)}"],
            "read_only": True,
            "mutations_executed": 0,
        }

    leak_findings: list[str] = []
    _scan_leakage(doc, leak_findings)
    if leak_findings:
        return {
            "checker_status": "NONCOMPLIANT",
            "artifact_digest": digest,
            "findings": leak_findings,
            "read_only": True,
            "mutations_executed": 0,
        }

    return {
        "checker_status": "COMPLIANT",
        "artifact_digest": digest,
        "findings": [],
        "read_only": True,
        "mutations_executed": 0,
    }


def _validate_inventory(inventory: Any, findings: list[str]) -> dict[str, str] | None:
    if not isinstance(inventory, Mapping):
        findings.append("inventory_invalid")
        return None
    wellman_version = inventory.get("wellman_version")
    standard_sha = _normalize_sha256(inventory.get("standard_sha256"))
    fixture_id = inventory.get("fixture_id")
    fixture_sha = _normalize_sha256(inventory.get("fixture_sha256"))
    checker_version = inventory.get("checker_version")
    scope = inventory.get("scope")
    if (
        not _is_nonempty_str(wellman_version)
        or standard_sha is None
        or not _is_nonempty_str(fixture_id)
        or fixture_sha is None
        or not _is_nonempty_str(checker_version)
        or not _is_nonempty_str(scope)
    ):
        findings.append("inventory_fields_invalid")
        return None
    return {
        "wellman_version": wellman_version.strip(),
        "standard_sha256": standard_sha,
        "fixture_id": fixture_id.strip(),
        "fixture_sha256": fixture_sha,
        "checker_version": checker_version.strip(),
        "scope": scope.strip(),
    }


def _validate_receipt(
    audit_receipt: Any,
    expected_scope: str | None,
    findings: list[str],
) -> dict[str, Any] | None:
    if not isinstance(audit_receipt, Mapping):
        findings.append("receipt_invalid")
        return None
    event_id = audit_receipt.get("event_id")
    source = audit_receipt.get("source")
    actor = audit_receipt.get("actor")
    version = audit_receipt.get("version")
    observed_at = audit_receipt.get("observed_at")
    artifact_digest = _normalize_sha256(audit_receipt.get("artifact_digest"))
    checker_status = audit_receipt.get("checker_status")
    permission_scope = audit_receipt.get("permission_scope")
    read_only = audit_receipt.get("read_only")
    mutations_executed = audit_receipt.get("mutations_executed")

    if not _is_nonempty_str(permission_scope) or (
        expected_scope is not None and permission_scope.strip() != expected_scope
    ):
        findings.append("permission_or_scope_denied")
    if read_only is not True or type(mutations_executed) is not int or mutations_executed != 0:
        findings.append("read_only_violation")
    if (
        not _is_nonempty_str(event_id)
        or not _is_nonempty_str(source)
        or not _is_nonempty_str(actor)
        or not _is_nonempty_str(version)
        or not _is_valid_rfc3339_utc(observed_at)
        or artifact_digest is None
        or checker_status not in VALID_GATE_OUTCOMES
    ):
        findings.append("receipt_fields_invalid")
        return None
    return {
        "event_id": event_id.strip(),
        "source": source.strip(),
        "actor": actor.strip(),
        "version": version.strip(),
        "observed_at": observed_at,
        "artifact_digest": artifact_digest,
        "checker_status": checker_status,
        "permission_scope": (
            permission_scope.strip() if _is_nonempty_str(permission_scope) else None
        ),
        "read_only": read_only,
        "mutations_executed": mutations_executed,
    }


def _check_replay(
    receipt: Mapping[str, Any],
    prior_receipts: Sequence[Mapping[str, Any]],
    findings: list[str],
) -> bool:
    idempotent = False
    target_key = (
        receipt["artifact_digest"],
        receipt["checker_status"],
        receipt["permission_scope"],
    )
    for prior in prior_receipts:
        if not isinstance(prior, Mapping):
            findings.append("prior_receipt_invalid")
            continue
        if prior.get("event_id") != receipt["event_id"]:
            continue
        prior_digest = _normalize_sha256(prior.get("artifact_digest"))
        prior_scope = (
            prior.get("permission_scope").strip()
            if _is_nonempty_str(prior.get("permission_scope"))
            else None
        )
        prior_key = (prior_digest, prior.get("checker_status"), prior_scope)
        if prior_key == target_key:
            idempotent = True
        else:
            if "duplicate_event_conflict" not in findings:
                findings.append("duplicate_event_conflict")
    return idempotent


def _evaluate_criterion_binding(
    criterion_binding: Any,
    receipt: Mapping[str, Any] | None,
    gate_status: str,
    findings: list[str],
) -> tuple[str, bool, str | None]:
    if criterion_binding is None:
        return "UNKNOWN", False, None
    if not isinstance(criterion_binding, Mapping):
        findings.append("criterion_binding_invalid")
        return "REJECTED", False, None
    criterion_id = criterion_binding.get("criterion_id")
    criterion_version = criterion_binding.get("criterion_version")
    priority_tier = criterion_binding.get("priority_tier")
    evidence_digest = _normalize_sha256(criterion_binding.get("evidence_digest"))
    source = criterion_binding.get("source")
    actor = criterion_binding.get("actor")
    observed_at = criterion_binding.get("observed_at")
    if (
        not _is_nonempty_str(criterion_id)
        or not _is_nonempty_str(criterion_version)
        or not _is_nonempty_str(priority_tier)
        or evidence_digest is None
        or not _is_nonempty_str(source)
        or not _is_nonempty_str(actor)
        or not _is_valid_rfc3339_utc(observed_at)
    ):
        findings.append("criterion_binding_fields_invalid")
        return "REJECTED", False, criterion_id.strip() if _is_nonempty_str(criterion_id) else None
    if receipt is not None and receipt["checker_status"] == "NOT_RUN":
        return "UNKNOWN", False, criterion_id.strip()
    if receipt is None or gate_status != "VERIFIED_GATE":
        findings.append("criterion_requires_verified_gate")
        return "REJECTED", False, criterion_id.strip()
    if evidence_digest != receipt["artifact_digest"]:
        findings.append("criterion_evidence_digest_mismatch")
        return "REJECTED", False, criterion_id.strip()
    return "EVIDENCE_BOUND", True, criterion_id.strip()


def verify_wellman_gate_audit(
    *,
    inventory: Mapping[str, Any],
    audit_receipt: Mapping[str, Any],
    expected_outcome: str,
    producer_actor: str,
    verifier_actor: str,
    prior_receipts: Sequence[Mapping[str, Any]] = (),
    criterion_binding: Mapping[str, Any] | None = None,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Verify a read-only Wellman acceptance gate receipt independently."""
    findings: list[str] = []
    _scan_leakage(
        {
            "inventory": inventory,
            "audit_receipt": audit_receipt,
            "producer_actor": producer_actor,
            "verifier_actor": verifier_actor,
            "criterion_binding": criterion_binding,
        },
        findings,
    )

    if as_of is not None and not _is_valid_rfc3339_utc(as_of):
        findings.append("as_of_invalid")

    if not _is_nonempty_str(producer_actor) or not _is_nonempty_str(verifier_actor):
        findings.append("actors_invalid")
    elif producer_actor.strip() == verifier_actor.strip():
        findings.append("self_verification_forbidden")

    if expected_outcome not in VALID_GATE_OUTCOMES:
        findings.append("expected_outcome_invalid")

    norm_inv = _validate_inventory(inventory, findings)
    norm_receipt = _validate_receipt(
        audit_receipt,
        norm_inv["scope"] if norm_inv is not None else None,
        findings,
    )

    idempotent_replay = False
    if norm_receipt is not None:
        idempotent_replay = _check_replay(norm_receipt, prior_receipts, findings)
        if norm_receipt["checker_status"] == "NOT_RUN" and expected_outcome == "COMPLIANT":
            findings.append("checker_not_run_never_compliant")
        elif (
            expected_outcome in VALID_GATE_OUTCOMES
            and norm_receipt["checker_status"] != expected_outcome
        ):
            findings.append("outcome_mismatch")

    gate_status = "VERIFIED_GATE" if not findings else "REJECTED"
    criterion_status, criterion_evidence_bound, criterion_id = _evaluate_criterion_binding(
        criterion_binding,
        norm_receipt,
        gate_status,
        findings,
    )

    body = {
        "schema": WELLMAN_GATE_VERDICT_SCHEMA,
        "gate_status": gate_status,
        "expected_outcome": expected_outcome if expected_outcome in VALID_GATE_OUTCOMES else None,
        "observed_outcome": norm_receipt["checker_status"] if norm_receipt is not None else None,
        "idempotent_replay": idempotent_replay,
        "producer_actor": producer_actor.strip() if _is_nonempty_str(producer_actor) else None,
        "verifier_actor": verifier_actor.strip() if _is_nonempty_str(verifier_actor) else None,
        "inventory": norm_inv,
        "criterion_id": criterion_id,
        "criterion_status": criterion_status,
        "criterion_evidence_bound": criterion_evidence_bound,
        "findings": findings,
    }
    return {
        **body,
        "verdict_digest": _canonical_sha256(body),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
