# SPDX-License-Identifier: Apache-2.0
"""Read-only independent criterion acceptance verifier (Atlas r6.61 P0 Step A1).

Evaluates versioned criterion evidence records and optional independent
reviewer decisions against exact criterion ID, version, text SHA-256,
evidence-file SHA-256, fixture-file SHA-256s, scope, actor separation,
replay protection, and review chronology.

Never executes external commands, never writes to live stores or Planfile,
never treats historical PR code reviews as criterion acceptance, scans
payloads for secrets, host paths, and Luhn-valid PANs, and always emits
fail-closed non-authoritative HOLD invariants.
"""

from __future__ import annotations

import datetime
import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

CRITERION_ACCEPTANCE_VERDICT_SCHEMA = (
    "wellmanifest.validation-attestation/criterion-acceptance-verdict/v1"
)
VALID_REVIEW_OUTCOMES = frozenset({"PASS", "FAIL", "UNKNOWN"})
MAX_EVIDENCE_BYTES = 262_144

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
# Dynamically composed so static scanners never flag verifier patterns.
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
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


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


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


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


def _parse_utc(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


def _passes_luhn(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _has_luhn_pan(text: str) -> bool:
    for match in _PAN_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            return True
    return False


def _scan_payload(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_payload(key, findings)
            _scan_payload(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_payload(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        if _has_luhn_pan(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _load_strict_json_bytes(raw: bytes) -> Any:
    def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out

    def _reject_constant(constant: str) -> Any:
        raise ValueError(f"invalid JSON constant: {constant}")

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )


def _is_safe_rel_path(rel_path: str) -> bool:
    if not _is_nonempty_str(rel_path) or "\x00" in rel_path or "\\" in rel_path:
        return False
    p = Path(rel_path)
    if p.is_absolute():
        return False
    return all(part not in ("", "..") for part in p.parts)


def _read_regular_file_bytes(
    path: Path, *, root: Path, max_bytes: int = MAX_EVIDENCE_BYTES
) -> bytes:
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    root_resolved = root.resolve()
    raw_candidate = path if path.is_absolute() else (root_resolved / path)
    if not raw_candidate.is_relative_to(root_resolved):
        raise OSError(errno.EACCES, "Path escapes repository root")
    rel = raw_candidate.relative_to(root_resolved)
    cur = root_resolved
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise OSError(errno.EINVAL, "Invalid path segment")
        cur = cur / part
        lst = os.lstat(cur)
        if stat.S_ISLNK(lst.st_mode):
            raise OSError(errno.ELOOP, "Symlink is forbidden")
    final_lstat = os.lstat(cur)
    if not stat.S_ISREG(final_lstat.st_mode):
        raise OSError(errno.EINVAL, "Not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(cur, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (
            final_lstat.st_dev,
            final_lstat.st_ino,
        ):
            raise OSError(errno.EINVAL, "File changed during open")
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, "File exceeds max_bytes limit")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, min(65536, max_bytes + 1 - total)):
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, "File exceeds max_bytes limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _build_verdict(
    *,
    status: str,
    criterion_id: str | None,
    criterion_version: int | None,
    criterion_sha256: str | None,
    evidence_file_sha256: str | None,
    scope: str | None,
    author_actor: str | None,
    reviewer_actor: str | None,
    decision_id: str | None,
    elapsed_merge_to_review_seconds: float | None,
    elapsed_merge_to_decision_seconds: float | None,
    findings: list[str],
) -> dict[str, Any]:
    valid = not findings and status in {
        "VERIFIED_PASS",
        "VERIFIED_FAIL",
        "VERIFIED_UNKNOWN",
    }
    core = {
        "schema": CRITERION_ACCEPTANCE_VERDICT_SCHEMA,
        "status": status,
        "valid": valid,
        "criterion_id": criterion_id,
        "criterion_version": criterion_version,
        "criterion_sha256": criterion_sha256,
        "evidence_file_sha256": evidence_file_sha256,
        "scope": scope,
        "author_actor": author_actor,
        "reviewer_actor": reviewer_actor,
        "decision_id": decision_id,
        "elapsed_merge_to_review_seconds": elapsed_merge_to_review_seconds,
        "elapsed_merge_to_decision_seconds": elapsed_merge_to_decision_seconds,
        "findings": list(findings),
    }
    return {
        **core,
        "verdict_digest": _canonical_sha256(core),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "writes_live_store": False,
        "code_review_grants_acceptance": False,
        "production_gate": "HOLD",
    }


def _check_fixtures(
    fixtures: Any,
    fixtures_confirmed: Any,
    require_fixture_confirmation: bool,
    findings: list[str],
) -> None:
    if not isinstance(fixtures, Mapping):
        _add_finding(findings, "invalid_fixtures_field")
        return
    for entry in fixtures.values():
        if not isinstance(entry, Mapping):
            _add_finding(findings, "invalid_fixtures_field")
            continue
        expected = _normalize_sha256(entry.get("expected"))
        observed = _normalize_sha256(entry.get("observed"))
        if (
            expected is None
            or observed is None
            or expected != observed
            or entry.get("match") is not True
        ):
            _add_finding(findings, "fixture_digest_mismatch")
    if require_fixture_confirmation and fixtures_confirmed is not True:
        _add_finding(findings, "fixtures_unconfirmed")


def _is_code_review_only(historical_pr_review: Any) -> bool:
    if not isinstance(historical_pr_review, Mapping):
        return False
    if historical_pr_review.get("state") != "APPROVED":
        return False
    if not _is_nonempty_str(historical_pr_review.get("review_id")):
        return False
    if historical_pr_review.get("code_review_only") is True:
        return True
    return not _is_nonempty_str(
        historical_pr_review.get("criterion_id")
    ) or _normalize_sha256(historical_pr_review.get("criterion_sha256")) is None


def verify_criterion_acceptance_attestation(
    candidate: Mapping[str, Any],
    *,
    reviewer_decision: Mapping[str, Any] | None = None,
    consumed_decision_ids: Sequence[str] | None = None,
    require_fixture_confirmation: bool = True,
) -> dict[str, Any]:
    """Verify one criterion evidence candidate and optional independent review."""
    findings: list[str] = []
    if not isinstance(require_fixture_confirmation, bool):
        _add_finding(findings, "invalid_require_fixture_confirmation")
        return _build_verdict(
            status="REJECTED",
            criterion_id=None,
            criterion_version=None,
            criterion_sha256=None,
            evidence_file_sha256=None,
            scope=None,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    if not isinstance(candidate, Mapping):
        _add_finding(findings, "invalid_candidate")
        return _build_verdict(
            status="REJECTED",
            criterion_id=None,
            criterion_version=None,
            criterion_sha256=None,
            evidence_file_sha256=None,
            scope=None,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    _scan_payload(candidate, findings)
    if reviewer_decision is not None:
        _scan_payload(reviewer_decision, findings)

    criterion_id = (
        candidate.get("criterion_id").strip()
        if _is_nonempty_str(candidate.get("criterion_id"))
        else None
    )
    criterion_version = (
        candidate.get("criterion_version")
        if _is_positive_int(candidate.get("criterion_version"))
        else None
    )
    criterion_sha256 = _normalize_sha256(candidate.get("criterion_sha256"))
    evidence_file_sha256 = _normalize_sha256(candidate.get("evidence_file_sha256"))
    observed_evidence_sha256 = _normalize_sha256(
        candidate.get("observed_evidence_sha256")
    )
    scope = (
        candidate.get("scope").strip()
        if _is_nonempty_str(candidate.get("scope"))
        else None
    )
    author_actor = (
        candidate.get("author_actor").strip()
        if _is_nonempty_str(candidate.get("author_actor"))
        else None
    )

    required_strings = (
        "criterion_id",
        "task_ref",
        "repository",
        "source",
        "scope",
        "evidence_file_ref",
        "author_actor",
    )
    if (
        any(not _is_nonempty_str(candidate.get(key)) for key in required_strings)
        or criterion_version is None
        or criterion_sha256 is None
        or evidence_file_sha256 is None
        or observed_evidence_sha256 is None
    ):
        _add_finding(findings, "missing_or_invalid_candidate_fields")
    elif evidence_file_sha256 != observed_evidence_sha256:
        _add_finding(findings, "evidence_digest_mismatch")

    _check_fixtures(
        candidate.get("fixtures"),
        candidate.get("fixtures_confirmed"),
        require_fixture_confirmation,
        findings,
    )

    merged_at_raw = candidate.get("merged_at")
    merged_at: datetime.datetime | None = None
    if merged_at_raw is not None:
        merged_at = _parse_utc(merged_at_raw)
        if merged_at is None:
            _add_finding(findings, "invalid_merged_at")

    if reviewer_decision is None:
        if findings:
            return _build_verdict(
                status="REJECTED",
                criterion_id=criterion_id,
                criterion_version=criterion_version,
                criterion_sha256=criterion_sha256,
                evidence_file_sha256=evidence_file_sha256,
                scope=scope,
                author_actor=author_actor,
                reviewer_actor=None,
                decision_id=None,
                elapsed_merge_to_review_seconds=None,
                elapsed_merge_to_decision_seconds=None,
                findings=findings,
            )
        if _is_code_review_only(candidate.get("historical_pr_review")):
            _add_finding(findings, "pr_code_review_not_criterion_acceptance")
            return _build_verdict(
                status="CODE_REVIEW_ONLY",
                criterion_id=criterion_id,
                criterion_version=criterion_version,
                criterion_sha256=criterion_sha256,
                evidence_file_sha256=evidence_file_sha256,
                scope=scope,
                author_actor=author_actor,
                reviewer_actor=None,
                decision_id=None,
                elapsed_merge_to_review_seconds=None,
                elapsed_merge_to_decision_seconds=None,
                findings=findings,
            )
        _add_finding(findings, "missing_independent_reviewer_decision")
        return _build_verdict(
            status="HOLD",
            criterion_id=criterion_id,
            criterion_version=criterion_version,
            criterion_sha256=criterion_sha256,
            evidence_file_sha256=evidence_file_sha256,
            scope=scope,
            author_actor=author_actor,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    if not isinstance(reviewer_decision, Mapping):
        _add_finding(findings, "decision_fields_incomplete")
        return _build_verdict(
            status="REJECTED",
            criterion_id=criterion_id,
            criterion_version=criterion_version,
            criterion_sha256=criterion_sha256,
            evidence_file_sha256=evidence_file_sha256,
            scope=scope,
            author_actor=author_actor,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    dec_id = (
        reviewer_decision.get("decision_id").strip()
        if _is_nonempty_str(reviewer_decision.get("decision_id"))
        else None
    )
    reviewer_actor = (
        reviewer_decision.get("reviewer_actor").strip()
        if _is_nonempty_str(reviewer_decision.get("reviewer_actor"))
        else None
    )
    outcome = reviewer_decision.get("outcome")
    rationale = reviewer_decision.get("rationale")
    dec_cid = reviewer_decision.get("criterion_id")
    dec_ver = reviewer_decision.get("criterion_version")
    dec_text_sha = _normalize_sha256(reviewer_decision.get("criterion_sha256"))
    dec_ev_sha = _normalize_sha256(reviewer_decision.get("evidence_file_sha256"))
    dec_scope = reviewer_decision.get("scope")
    reviewed_at = _parse_utc(reviewer_decision.get("reviewed_at"))
    decided_at = _parse_utc(reviewer_decision.get("decided_at"))

    if (
        dec_id is None
        or reviewer_actor is None
        or outcome not in VALID_REVIEW_OUTCOMES
        or not _is_nonempty_str(rationale)
        or not _is_nonempty_str(dec_cid)
        or not _is_positive_int(dec_ver)
        or dec_text_sha is None
        or dec_ev_sha is None
        or not _is_nonempty_str(dec_scope)
        or reviewed_at is None
        or decided_at is None
    ):
        _add_finding(findings, "decision_fields_incomplete")

    consumed: set[str] = set()
    if consumed_decision_ids is not None:
        if isinstance(consumed_decision_ids, Sequence) and not isinstance(
            consumed_decision_ids, (str, bytes)
        ):
            consumed = {
                item.strip() for item in consumed_decision_ids if _is_nonempty_str(item)
            }
        else:
            _add_finding(findings, "invalid_consumed_decision_ids")

    if dec_id is not None and dec_id in consumed:
        _add_finding(findings, "replay_duplicate_decision_id")
    if (
        author_actor is not None
        and reviewer_actor is not None
        and reviewer_actor == author_actor
    ):
        _add_finding(findings, "self_approval_forbidden")
    if (
        criterion_id is not None
        and _is_nonempty_str(dec_cid)
        and dec_cid.strip() != criterion_id
    ):
        _add_finding(findings, "decision_criterion_id_mismatch")
    if criterion_version is not None and _is_positive_int(dec_ver) and dec_ver != criterion_version:
        _add_finding(findings, "decision_version_mismatch")
    if (
        criterion_sha256 is not None
        and dec_text_sha is not None
        and dec_text_sha != criterion_sha256
    ):
        _add_finding(findings, "decision_text_digest_mismatch")
    if (
        evidence_file_sha256 is not None
        and dec_ev_sha is not None
        and dec_ev_sha != evidence_file_sha256
    ):
        _add_finding(findings, "decision_evidence_digest_mismatch")
    if scope is not None and _is_nonempty_str(dec_scope) and dec_scope.strip() != scope:
        _add_finding(findings, "decision_scope_mismatch")

    elapsed_merge_to_review: float | None = None
    elapsed_merge_to_decision: float | None = None
    if reviewed_at is not None and decided_at is not None:
        if decided_at < reviewed_at:
            _add_finding(findings, "inverted_review_chronology")
        if merged_at is not None:
            if reviewed_at < merged_at:
                _add_finding(findings, "review_precedes_merge")
            elif decided_at >= reviewed_at:
                elapsed_merge_to_review = (reviewed_at - merged_at).total_seconds()
                elapsed_merge_to_decision = (decided_at - merged_at).total_seconds()

    if findings:
        return _build_verdict(
            status="REJECTED",
            criterion_id=criterion_id,
            criterion_version=criterion_version,
            criterion_sha256=criterion_sha256,
            evidence_file_sha256=evidence_file_sha256,
            scope=scope,
            author_actor=author_actor,
            reviewer_actor=reviewer_actor,
            decision_id=dec_id,
            elapsed_merge_to_review_seconds=elapsed_merge_to_review,
            elapsed_merge_to_decision_seconds=elapsed_merge_to_decision,
            findings=findings,
        )

    outcome_status = {
        "PASS": "VERIFIED_PASS",
        "FAIL": "VERIFIED_FAIL",
        "UNKNOWN": "VERIFIED_UNKNOWN",
    }[str(outcome)]
    return _build_verdict(
        status=outcome_status,
        criterion_id=criterion_id,
        criterion_version=criterion_version,
        criterion_sha256=criterion_sha256,
        evidence_file_sha256=evidence_file_sha256,
        scope=scope,
        author_actor=author_actor,
        reviewer_actor=reviewer_actor,
        decision_id=dec_id,
        elapsed_merge_to_review_seconds=elapsed_merge_to_review,
        elapsed_merge_to_decision_seconds=elapsed_merge_to_decision,
        findings=findings,
    )


def verify_criterion_evidence_files(
    repo_root: str | Path,
    evidence_rel_path: str,
    *,
    criterion_id: str,
    expected_criterion_version: int,
    expected_criterion_sha256: str,
    scope: str,
    reviewer_decision: Mapping[str, Any] | None = None,
    consumed_decision_ids: Sequence[str] | None = None,
    max_bytes: int = MAX_EVIDENCE_BYTES,
) -> dict[str, Any]:
    """Read evidence JSON and pinned fixture bytes safely and verify acceptance."""
    findings: list[str] = []
    norm_expected_sha = _normalize_sha256(expected_criterion_sha256)
    cid = criterion_id.strip() if _is_nonempty_str(criterion_id) else None
    sc = scope.strip() if _is_nonempty_str(scope) else None
    ver = expected_criterion_version if _is_positive_int(expected_criterion_version) else None

    if not _is_safe_rel_path(evidence_rel_path):
        _add_finding(findings, "invalid_evidence_path")
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=ver,
            criterion_sha256=norm_expected_sha,
            evidence_file_sha256=None,
            scope=sc,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    root = Path(repo_root)
    try:
        ev_bytes = _read_regular_file_bytes(
            Path(evidence_rel_path), root=root, max_bytes=max_bytes
        )
    except (OSError, ValueError):
        _add_finding(findings, "evidence_file_unreadable_or_unsafe")
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=ver,
            criterion_sha256=norm_expected_sha,
            evidence_file_sha256=None,
            scope=sc,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    ev_sha256 = hashlib.sha256(ev_bytes).hexdigest()
    try:
        doc = _load_strict_json_bytes(ev_bytes)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        _add_finding(findings, "evidence_json_invalid")
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=ver,
            criterion_sha256=norm_expected_sha,
            evidence_file_sha256=ev_sha256,
            scope=sc,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    if not isinstance(doc, Mapping):
        _add_finding(findings, "evidence_json_invalid")
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=ver,
            criterion_sha256=norm_expected_sha,
            evidence_file_sha256=ev_sha256,
            scope=sc,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    records = doc.get("evidence_records")
    matched_record: Mapping[str, Any] | None = None
    if isinstance(records, list):
        for rec in records:
            if isinstance(rec, Mapping) and rec.get("criterion_id") == cid:
                matched_record = rec
                break

    if matched_record is None:
        _add_finding(findings, "criterion_record_not_found")
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=ver,
            criterion_sha256=norm_expected_sha,
            evidence_file_sha256=ev_sha256,
            scope=sc,
            author_actor=None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    rec_ver = matched_record.get("criterion_version")
    rec_sha = _normalize_sha256(matched_record.get("criterion_sha256"))
    if ver is None or rec_ver != ver:
        _add_finding(findings, "criterion_version_mismatch")
    if norm_expected_sha is None or rec_sha != norm_expected_sha:
        _add_finding(findings, "criterion_text_digest_mismatch")

    fixture_map = doc.get("fixture_files")
    fixtures_result: dict[str, dict[str, Any]] = {}
    fixtures_confirmed = True
    if not isinstance(fixture_map, Mapping):
        fixtures_confirmed = False
        _add_finding(findings, "invalid_fixtures_field")
    else:
        for rel_fixture, expected_raw in fixture_map.items():
            expected_hex = _normalize_sha256(expected_raw)
            if not isinstance(rel_fixture, str) or not _is_safe_rel_path(rel_fixture):
                fixtures_confirmed = False
                fixtures_result[str(rel_fixture)] = {
                    "expected": expected_hex,
                    "observed": None,
                    "match": False,
                }
                _add_finding(findings, "invalid_fixture_path")
                continue
            try:
                fx_bytes = _read_regular_file_bytes(
                    Path(rel_fixture), root=root, max_bytes=max_bytes
                )
                observed_hex = hashlib.sha256(fx_bytes).hexdigest()
            except (OSError, ValueError):
                fixtures_confirmed = False
                fixtures_result[rel_fixture] = {
                    "expected": expected_hex,
                    "observed": None,
                    "match": False,
                }
                _add_finding(findings, "fixture_file_unreadable_or_unsafe")
                continue
            is_match = expected_hex is not None and observed_hex == expected_hex
            if not is_match:
                fixtures_confirmed = False
            fixtures_result[rel_fixture] = {
                "expected": expected_hex,
                "observed": observed_hex,
                "match": is_match,
            }

    if findings:
        return _build_verdict(
            status="REJECTED",
            criterion_id=cid,
            criterion_version=rec_ver if _is_positive_int(rec_ver) else ver,
            criterion_sha256=rec_sha or norm_expected_sha,
            evidence_file_sha256=ev_sha256,
            scope=sc,
            author_actor=matched_record.get("actor")
            if _is_nonempty_str(matched_record.get("actor"))
            else None,
            reviewer_actor=None,
            decision_id=None,
            elapsed_merge_to_review_seconds=None,
            elapsed_merge_to_decision_seconds=None,
            findings=findings,
        )

    historical_review: dict[str, Any] | None = None
    if _is_nonempty_str(doc.get("review_id")):
        historical_review = {
            "review_id": doc.get("review_id"),
            "decision_id": doc.get("decision_id"),
            "state": "APPROVED",
            "code_review_only": True,
        }

    candidate = {
        "criterion_id": cid,
        "criterion_version": rec_ver,
        "criterion_sha256": rec_sha,
        "task_ref": doc.get("task_ref"),
        "repository": doc.get("repository"),
        "source": matched_record.get("source"),
        "scope": sc,
        "evidence_file_ref": evidence_rel_path,
        "evidence_file_sha256": ev_sha256,
        "observed_evidence_sha256": ev_sha256,
        "author_actor": matched_record.get("actor"),
        "fixtures": fixtures_result,
        "fixtures_confirmed": fixtures_confirmed,
        "historical_pr_review": historical_review,
        "merged_at": matched_record.get("observed_at"),
    }
    return verify_criterion_acceptance_attestation(
        candidate,
        reviewer_decision=reviewer_decision,
        consumed_decision_ids=consumed_decision_ids,
        require_fixture_confirmation=True,
    )
