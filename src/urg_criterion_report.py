# SPDX-License-Identifier: Apache-2.0
"""Read-only structural validator for URG criterion reports in return packages.

Never resolves evidence paths on disk or grants execution, import, or acceptance
authority. Mirrors wellmanifest/report/operations/criterion_report.py exactly.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from typing import Any

URG_CRITERION_GAPS_SCHEMA = "wellmanifest.urg/criterion-evidence-gaps/v1alpha1"
URG_CRITERION_FILE_AUDIT_SCHEMA = "wellmanifest.urg/criterion-evidence-file-audit/v1alpha1"
URG_CRITERION_REPORT_SCHEMAS = frozenset({
    URG_CRITERION_GAPS_SCHEMA,
    URG_CRITERION_FILE_AUDIT_SCHEMA,
})

_FLAGS = frozenset({"authority", "execution_allowed", "acceptance_granted", "auto_import"})
_ENVELOPE = _FLAGS | {"schema", "valid", "report_digest", "production_gate"}
_BODY = frozenset({
    "priority_scope",
    "as_of",
    "status",
    "counts",
    "priority_cards_summary",
    "evaluations",
    "missing_evidence_refs",
    "conflicts",
})
_ROW_FIELDS = frozenset({
    "criterion_id",
    "task_ref",
    "review_label",
    "version",
    "status",
    "gap_codes",
})
_FILE_FIELDS = frozenset({
    "task_ref",
    "evidence_ref",
    "file_status",
    "file_sha256",
    "size_bytes",
    "criteria_count",
    "gap_codes",
})
_REASONS = {
    "MISSING_REF": "MISSING-EVIDENCE-REF",
    "ABSENT_FILE": "ABSENT-EVIDENCE-FILE",
    "NON_JSON_EVIDENCE": "NON-JSON-EVIDENCE",
}
_FILE_PRESENT = frozenset({
    "VALID_JSON_BOUND",
    "UNVERSIONED_OR_INCOMPLETE_EVIDENCE",
    "NON_JSON_EVIDENCE",
})
_UNKNOWN_CODES = frozenset(
    "GAP-CRIT-" + suffix
    for suffix in (
        *_REASONS.values(),
        "INCOMPLETE-PROVENANCE",
        "MISSING-INDEPENDENT-VERIFIER",
        "SELF-VERIFIED",
        "VERSION-MISMATCH",
        "DIGEST-MISMATCH",
    )
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _same_typed(left: Any, right: Any) -> bool:
    return _canonical_sha256(left) == _canonical_sha256(right)


def _require(condition: Any) -> None:
    if not condition:
        raise ValueError("inconsistent criterion report")


def _safe_rel_ref(ref: Any) -> bool:
    return (
        _text(ref)
        and "\\" not in ref
        and "\x00" not in ref
        and not ref.startswith("/")
        and not _DRIVE_RE.match(ref)
        and all(part not in {"", ".", ".."} for part in ref.split("/"))
    )


def _empty_counts() -> dict[str, int]:
    return {"total": 0, "unknown": 0, "evidence_bound": 0, "conflict": 0}


def _check_file_audits(
    payload: Mapping[str, Any],
    tasks: dict[str, list[dict[str, Any]]],
) -> None:
    rows = payload["task_audits"]
    _require(isinstance(rows, list) and len(rows) == len(tasks))
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    for row in rows:
        _require(isinstance(row, dict) and set(row) == _FILE_FIELDS)
        task = row["task_ref"]
        state = row["file_status"]
        _require(task in tasks and task not in seen)
        seen.add(task)
        counts[state] += 1
        items = tasks[task]
        _require(_same_typed(row["criteria_count"], len(items)))
        ref = row["evidence_ref"]
        _require(ref is None if state == "MISSING_REF" else _safe_rel_ref(ref))
        if state in _FILE_PRESENT:
            _require(
                isinstance(row["file_sha256"], str)
                and bool(_SHA256_HEX_RE.fullmatch(row["file_sha256"]))
            )
            _require(type(row["size_bytes"]) is int and row["size_bytes"] >= 0)
            _require(ref.lower().endswith(".json") == (state != "NON_JSON_EVIDENCE"))
        else:
            _require(row["file_sha256"] is None and row["size_bytes"] is None)
        if state in _REASONS:
            codes = ["GAP-CRIT-" + _REASONS[state]]
            _require(row["gap_codes"] == codes and all(i["gap_codes"] == codes for i in items))
        elif state == "VALID_JSON_BOUND":
            _require(
                row["gap_codes"] == []
                and all(i["status"] == "EVIDENCE_BOUND" for i in items)
            )
        else:
            _require(state == "UNVERSIONED_OR_INCOMPLETE_EVIDENCE")
            _require(any(i["status"] == "UNKNOWN" for i in items))
            if row["gap_codes"] != []:
                codes = ["GAP-CRIT-MISSING-EVIDENCE-REF"]
                _require(
                    row["gap_codes"] == codes
                    and all(i["gap_codes"] == codes for i in items)
                )
    expected_task_counts = {"total_tasks": len(tasks), "by_file_status": dict(counts)}
    _require(_same_typed(payload["task_counts"], expected_task_counts))


def _check_evaluations(payload: Mapping[str, Any]) -> None:
    rows = payload["evaluations"]
    _require(isinstance(rows, list) and rows)
    seen: set[str] = set()
    groups: dict[str, dict[str, int]] = {}
    tasks: dict[str, list[dict[str, Any]]] = {}
    missing: list[dict[str, Any]] = []
    totals = _empty_counts()
    for row in rows:
        _require(isinstance(row, dict) and set(row) == _ROW_FIELDS)
        cid, task, label = row["criterion_id"], row["task_ref"], row["review_label"]
        _require(_text(cid) and _text(task) and _text(label) and cid not in seen)
        _require(type(row["version"]) is int and row["version"] > 0)
        seen.add(cid)
        status, codes = row["status"], row["gap_codes"]
        if status == "UNKNOWN":
            _require(isinstance(codes, list) and codes and set(codes) <= _UNKNOWN_CODES)
            _require(codes == sorted(set(codes)))
            missing.append(row)
        else:
            _require(status == "EVIDENCE_BOUND" and codes == [])
        for bucket in (totals, groups.setdefault(label, _empty_counts())):
            bucket["total"] += 1
            bucket[status.lower()] += 1
        tasks.setdefault(task, []).append(row)
    _require(_same_typed(payload["counts"], totals))
    _require(_same_typed(payload["priority_cards_summary"], groups))
    _require(_same_typed(payload["missing_evidence_refs"], missing))
    _require(payload["status"] == ("UNKNOWN" if missing else "PASS"))
    _require(payload["valid"] is (not missing))
    if payload["schema"] == URG_CRITERION_FILE_AUDIT_SCHEMA:
        _check_file_audits(payload, tasks)


def validate_urg_criterion_report(payload: Any) -> list[str]:
    """Validate URG criterion report integrity fail-closed.

    A source ``status == 'FAIL'`` always blocks return packages with
    ``['urg_criterion_source_failed']``.
    """
    try:
        _require(isinstance(payload, Mapping))
        schema = payload["schema"]
        _require(schema in URG_CRITERION_REPORT_SCHEMAS)
        fields = _BODY | (
            {"task_counts", "task_audits"}
            if schema == URG_CRITERION_FILE_AUDIT_SCHEMA
            else frozenset()
        )
        _require(set(payload.keys()) == fields | _ENVELOPE)
        _require(
            all(payload[k] is False for k in _FLAGS)
            and payload["production_gate"] == "HOLD"
        )
        body = {k: payload[k] for k in fields}
        if payload["report_digest"] != "sha256:" + _canonical_sha256(body):
            return ["urg_criterion_digest_mismatch"]
        _require(_text(payload["priority_scope"]))
        as_of = payload["as_of"]
        _require(isinstance(as_of, str) and bool(_ISO_UTC_RE.fullmatch(as_of)))
        datetime.fromisoformat(as_of[:-1])
        if payload["status"] == "FAIL":
            return ["urg_criterion_source_failed"]
        _require(payload["conflicts"] == [])
        _check_evaluations(payload)
    except (ValueError, KeyError, TypeError, OverflowError):
        return ["urg_criterion_invalid"]
    return []
