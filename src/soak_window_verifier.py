# SPDX-License-Identifier: Apache-2.0
"""Independent read-only soak-window receipt and criterion-separation verifier.

Independently verifies ``urireactor.r4.soak-audit/v1`` summaries and (when
supplied) raw immutable observer JSONL receipts, keeping criterion verification
strictly separated from soak continuity verification. Never mutates state or
grants execution, import, acceptance, or production authority.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SOAK_VERDICT_SCHEMA = "wellmanifest.validation-attestation/soak-window-verdict/v1"
EXPECTED_AUDIT_SCHEMA = "urireactor.r4.soak-audit/v1"
OBSERVATION_ONLY_AUTHORITY = "observation_only_no_execution_grant"
HOURS_US = 3_600 * 1_000_000
MAX_FILE_BYTES = 16 * 1024 * 1024
_INSTANT_PREFIX = "urt:v1:instant:"

_WINDOW_INT_FIELDS = (
    "first_seq",
    "last_seq",
    "unique_slots",
    "expected_slots",
    "absent_slots",
    "elapsed_us",
    "expired_count",
    "budget_exhausted_count",
    "read_errors_count",
    "incomplete_slots",
)
_METRICS_INT_FIELDS = (
    "reactions_total",
    "reactions_done",
    "breakers_count",
    "reactions_attempts_min",
    "reactions_attempts_max",
)
_RECOMPUTED_COMPARE_FIELDS = (
    "first_seq",
    "last_seq",
    "unique_slots",
    "expected_slots",
    "absent_slots",
    "elapsed_us",
    "expired_count",
    "budget_exhausted_count",
    "read_errors_count",
    "incomplete_slots",
)


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _is_finite_nonneg(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _is_finite_pos(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value > 0


_IDEMPOTENT_REPLAY_ACCEPTS = frozenset({"accepted", "repeated"})


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _receipt_payload_digest(record: Mapping[str, Any]) -> str:
    """Digest receipt payload excluding the replay-marker ``accept`` field."""
    return _canonical_sha256({k: v for k, v in record.items() if k != "accept"})


def _parse_instant(raw: Any) -> datetime.datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("timestamp must be a non-empty string")
    text = raw.strip()
    if text.startswith(_INSTANT_PREFIX):
        text = text[len(_INSTANT_PREFIX):]
    dt = datetime.datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"naive timestamp rejected: {raw!r}")
    return dt.astimezone(datetime.UTC)


def _parse_strict_json_text(text: str) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {c}")),
    )


def _read_regular_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
    if path.is_symlink():
        raise ValueError(f"symlink rejected: {path.name}")
    try:
        st = path.lstat()
    except OSError as exc:
        raise ValueError(f"cannot inspect {path.name}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"non-regular file rejected: {path.name}")
    if st.st_size > max_bytes:
        raise ValueError(f"file exceeds size limit ({max_bytes} bytes): {path.name}")
    return path.read_text(encoding="utf-8")


def _load_strict_json_file(path: Path, max_bytes: int = MAX_FILE_BYTES) -> Any:
    return _parse_strict_json_text(_read_regular_text(path, max_bytes=max_bytes))


def _load_observer_jsonl_file(path: Path, max_bytes: int = MAX_FILE_BYTES) -> list[dict[str, Any]]:
    text = _read_regular_text(path, max_bytes=max_bytes)
    records: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        parsed = _parse_strict_json_text(stripped)
        if not isinstance(parsed, dict):
            raise ValueError("observer JSONL entry must be an object")
        records.append(parsed)
    return records


def _build_verdict(
    *,
    soak_status: str,
    criteria: dict[str, Any],
    receipts_independently_recomputed: bool,
    receipt_verification_scope: str,
    meets_target_duration: bool,
    clean_window: bool,
    target_hours: int,
    target_us: int | None,
    elapsed_us: int | None,
    producer_actor: str,
    verifier_actor: str,
    recomputed_window: dict[str, Any] | None,
    findings: list[str],
) -> dict[str, Any]:
    unique_findings = sorted(set(findings))
    body = {
        "schema": SOAK_VERDICT_SCHEMA,
        "soak_status": soak_status,
        "criteria_status": criteria["status"],
        "receipts_independently_recomputed": receipts_independently_recomputed,
        "receipt_verification_scope": receipt_verification_scope,
        "meets_target_duration": meets_target_duration,
        "clean_window": clean_window,
        "target_hours": target_hours,
        "target_us": target_us,
        "elapsed_us": elapsed_us,
        "producer_actor": producer_actor,
        "verifier_actor": verifier_actor,
        "recomputed_window": recomputed_window,
        "criteria": criteria,
        "findings": unique_findings,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
    return {**body, "verdict_digest": _canonical_sha256(body)}


_CRITERION_STATE_KEYS = frozenset({"VERIFIED", "FAILED", "UNKNOWN"})


def _evaluate_criteria(
    criteria_snapshot: Mapping[str, Any] | None,
    producer: str,
) -> dict[str, Any]:
    if criteria_snapshot is None:
        return {
            "status": "UNKNOWN",
            "total": None,
            "verified": 0,
            "failed": 0,
            "unknown": None,
            "findings": ["criteria_snapshot_not_supplied"],
        }
    if not isinstance(criteria_snapshot, Mapping):
        return {
            "status": "FAIL",
            "total": None,
            "verified": 0,
            "failed": 0,
            "unknown": None,
            "findings": ["invalid_criteria_snapshot"],
        }

    findings: list[str] = []
    flat_keys = ("total", "verified", "failed", "unknown")
    has_flat_keys = any(key in criteria_snapshot for key in flat_keys)
    states_map: Any = None
    if not has_flat_keys:
        if "criterion_states" in criteria_snapshot:
            states_map = criteria_snapshot.get("criterion_states")
        elif isinstance(criteria_snapshot.get("summary"), Mapping) and (
            "criterion_states" in criteria_snapshot["summary"]
        ):
            states_map = criteria_snapshot["summary"].get("criterion_states")

    if not has_flat_keys and states_map is not None:
        if (
            isinstance(states_map, Mapping)
            and bool(states_map)
            and all(
                isinstance(key, str) and key in _CRITERION_STATE_KEYS and _is_nonneg_int(val)
                for key, val in states_map.items()
            )
        ):
            verified = states_map.get("VERIFIED", 0)
            failed = states_map.get("FAILED", 0)
            unknown = states_map.get("UNKNOWN", 0)
            total = verified + failed + unknown
            counts_valid = total > 0
        else:
            verified = 0
            failed = 0
            unknown = None
            total = None
            counts_valid = False
    else:
        total = criteria_snapshot.get("total")
        verified = criteria_snapshot.get("verified")
        failed = criteria_snapshot.get("failed")
        unknown = criteria_snapshot.get("unknown")
        counts_valid = (
            _is_pos_int(total)
            and _is_nonneg_int(verified)
            and _is_nonneg_int(failed)
            and _is_nonneg_int(unknown)
            and (verified + failed + unknown == total)
        )
    if not counts_valid:
        findings.append("invalid_criteria_counts")

    crit_verifier = criteria_snapshot.get("verifier_actor")
    if isinstance(crit_verifier, str) and producer and crit_verifier.strip() == producer:
        findings.append("criteria_self_attestation_forbidden")

    if findings:
        status = "FAIL"
    elif failed > 0:
        status = "FAIL"
    elif unknown > 0 or verified < total:
        status = "UNKNOWN"
    else:
        status = "PASS"

    return {
        "status": status,
        "total": total if _is_nonneg_int(total) else None,
        "verified": verified if _is_nonneg_int(verified) else 0,
        "failed": failed if _is_nonneg_int(failed) else 0,
        "unknown": unknown if _is_nonneg_int(unknown) else None,
        "findings": sorted(set(findings)),
    }


def _recompute_from_receipts(
    receipts: Sequence[Mapping[str, Any]],
    *,
    min_seq: int | None,
    expected_seq_step: int,
) -> tuple[dict[str, Any] | None, list[str]]:
    hard_findings: list[str] = []
    entries_by_seq: dict[int, tuple[datetime.datetime, Mapping[str, Any], str]] = {}
    repeated_entries = 0

    for record in receipts:
        if not isinstance(record, Mapping):
            hard_findings.append("invalid_receipt_record")
            continue
        receipt_id = record.get("receipt")
        if not isinstance(receipt_id, str) or ":" not in receipt_id:
            hard_findings.append("invalid_receipt_id")
            continue
        try:
            seq = int(receipt_id.rsplit(":", 1)[1])
        except ValueError:
            hard_findings.append("invalid_receipt_seq")
            continue
        if min_seq is not None and seq < min_seq:
            continue
        try:
            obs_ts = _parse_instant(record.get("observed_at"))
        except ValueError:
            hard_findings.append("invalid_receipt_timestamp")
            continue
        rec_digest = _receipt_payload_digest(record)
        if seq in entries_by_seq:
            _, prev_rec, prev_digest = entries_by_seq[seq]
            prev_accept = prev_rec.get("accept")
            cur_accept = record.get("accept")
            is_idempotent_replay = (
                prev_digest == rec_digest
                and (
                    prev_accept == cur_accept
                    or {prev_accept, cur_accept} == _IDEMPOTENT_REPLAY_ACCEPTS
                )
            )
            if not is_idempotent_replay:
                hard_findings.append("receipt_seq_conflict")
            else:
                if (
                    {prev_accept, cur_accept} == _IDEMPOTENT_REPLAY_ACCEPTS
                    and cur_accept == "accepted"
                ):
                    entries_by_seq[seq] = (obs_ts, record, rec_digest)
                repeated_entries += 1
            continue
        entries_by_seq[seq] = (obs_ts, record, rec_digest)

    if not entries_by_seq:
        hard_findings.append("empty_receipts")
        return None, hard_findings

    ordered = sorted(entries_by_seq.items(), key=lambda item: item[0])
    for idx in range(1, len(ordered)):
        if ordered[idx][1][0] < ordered[idx - 1][1][0]:
            hard_findings.append("receipt_non_monotonic_timestamp")
            break

    first_seq, (first_ts, _, _) = ordered[0]
    last_seq, (last_ts, _, _) = ordered[-1]
    unique_slots = len(ordered)
    expected_slots = ((last_seq - first_seq) // expected_seq_step) + 1
    absent_slots = max(0, expected_slots - unique_slots)
    elapsed_us = max(0, int(round((last_ts - first_ts).total_seconds() * 1_000_000)))

    expired_count = 0
    budget_exhausted_count = 0
    read_errors_count = 0
    incomplete_slots = 0
    for _, (_, record, _) in ordered:
        is_expired = bool(record.get("expired"))
        summary = record.get("summary")
        act = summary.get("activity_states", {}) if isinstance(summary, Mapping) else {}
        if not isinstance(act, Mapping):
            act = {}
        has_budget = int(act.get("BUDGET_EXHAUSTED", 0) or 0) > 0
        has_read_err = int(act.get("READ_ERROR", 0) or 0) > 0
        if is_expired:
            expired_count += 1
        if has_budget:
            budget_exhausted_count += 1
        if has_read_err:
            read_errors_count += 1
        if is_expired or has_budget or has_read_err:
            incomplete_slots += 1

    recomputed = {
        "first_seq": first_seq,
        "last_seq": last_seq,
        "unique_slots": unique_slots,
        "expected_slots": expected_slots,
        "absent_slots": absent_slots,
        "repeated_entries": repeated_entries,
        "elapsed_us": elapsed_us,
        "expired_count": expired_count,
        "budget_exhausted_count": budget_exhausted_count,
        "read_errors_count": read_errors_count,
        "incomplete_slots": incomplete_slots,
        "receipts_digest": _canonical_sha256(
            [{"seq": seq, "digest": rec_digest} for seq, (_, _, rec_digest) in ordered]
        ),
    }
    return recomputed, hard_findings


def verify_soak_window_receipts(
    soak_audit: Mapping[str, Any],
    *,
    receipts: Sequence[Mapping[str, Any]] | None = None,
    criteria_snapshot: Mapping[str, Any] | None = None,
    producer_actor: str,
    verifier_actor: str,
    target_hours: int = 24,
    max_p95_latency_s: float = 60.0,
    expected_seq_step: int = 3,
) -> dict[str, Any]:
    """Verify soak continuity independently from criterion acceptance and authority."""
    hard_findings: list[str] = []
    degradation_findings: list[str] = []
    advisory_findings: list[str] = []

    target_us: int | None = None
    if not _is_pos_int(target_hours):
        hard_findings.append("invalid_target_hours")
    else:
        target_us = target_hours * HOURS_US
    if not _is_finite_pos(max_p95_latency_s):
        hard_findings.append("invalid_max_p95_latency")
    if not _is_pos_int(expected_seq_step):
        hard_findings.append("invalid_seq_step")

    producer = producer_actor.strip() if isinstance(producer_actor, str) else ""
    verifier = verifier_actor.strip() if isinstance(verifier_actor, str) else ""
    if not producer:
        hard_findings.append("missing_producer_actor")
    if not verifier:
        hard_findings.append("missing_independent_verifier")
    if producer and verifier and producer == verifier:
        hard_findings.append("self_attestation_forbidden")

    criteria = _evaluate_criteria(criteria_snapshot, producer)

    if not isinstance(soak_audit, Mapping):
        hard_findings.append("invalid_audit_schema")
        return _build_verdict(
            soak_status="REJECTED",
            criteria=criteria,
            receipts_independently_recomputed=False,
            receipt_verification_scope="invalid_audit_input",
            meets_target_duration=False,
            clean_window=False,
            target_hours=target_hours if _is_pos_int(target_hours) else 0,
            target_us=target_us,
            elapsed_us=None,
            producer_actor=producer,
            verifier_actor=verifier,
            recomputed_window=None,
            findings=hard_findings,
        )

    if soak_audit.get("schema") != EXPECTED_AUDIT_SCHEMA:
        hard_findings.append("invalid_audit_schema")
    if (
        soak_audit.get("authority") != OBSERVATION_ONLY_AUTHORITY
        or soak_audit.get("grants_execution_authority") is not False
        or soak_audit.get("execution_allowed") is not False
        or soak_audit.get("acceptance_granted") is not False
        or soak_audit.get("production_gate") != "HOLD"
    ):
        hard_findings.append("authority_violation")

    window = soak_audit.get("window")
    window_valid = isinstance(window, Mapping) and all(
        _is_nonneg_int(window.get(field)) for field in _WINDOW_INT_FIELDS
    )
    latency = window.get("latency_s") if isinstance(window, Mapping) else None
    latency_valid = isinstance(latency, Mapping) and _is_finite_nonneg(latency.get("p95_s"))
    if not window_valid or not latency_valid:
        hard_findings.append("invalid_window_fields")

    metrics = soak_audit.get("metrics")
    metrics_valid = isinstance(metrics, Mapping) and all(
        _is_nonneg_int(metrics.get(field)) for field in _METRICS_INT_FIELDS
    )
    if not metrics_valid:
        hard_findings.append("invalid_metrics_fields")

    audit_elapsed_us: int | None = None
    if window_valid and latency_valid:
        assert isinstance(window, Mapping)
        assert isinstance(latency, Mapping)
        audit_elapsed_us = window["elapsed_us"]
        if window["unique_slots"] == 0 or window["unique_slots"] != window["expected_slots"]:
            degradation_findings.append("incomplete_slot_coverage")
        if window["absent_slots"] > 0:
            degradation_findings.append("nonzero_absent_slots")
        if window["incomplete_slots"] > 0:
            degradation_findings.append("nonzero_incomplete_slots")
        if window["expired_count"] > 0:
            degradation_findings.append("nonzero_expired_count")
        if window["budget_exhausted_count"] > 0:
            degradation_findings.append("nonzero_budget_exhausted_count")
        if window["read_errors_count"] > 0:
            degradation_findings.append("nonzero_read_errors_count")
        if _is_finite_pos(max_p95_latency_s) and float(latency["p95_s"]) > float(max_p95_latency_s):
            degradation_findings.append("p95_latency_exceeded")

    if metrics_valid:
        assert isinstance(metrics, Mapping)
        if (
            metrics["reactions_total"] == 0
            or metrics["reactions_done"] != metrics["reactions_total"]
        ):
            degradation_findings.append("observer_reaction_gap")
        if metrics["breakers_count"] > 0:
            degradation_findings.append("nonzero_breakers_count")
        if (
            metrics["reactions_attempts_min"] < 1
            or metrics["reactions_attempts_max"] < metrics["reactions_attempts_min"]
        ):
            degradation_findings.append("invalid_reaction_attempts")

    uribench = soak_audit.get("uribench_signals")
    if isinstance(uribench, Mapping):
        if uribench.get("contract_drift") is not False:
            degradation_findings.append("uribench_contract_drift")
        if uribench.get("environment_unevaluable") is not False:
            degradation_findings.append("uribench_environment_unevaluable")
        if uribench.get("failing_tests") != 0:
            degradation_findings.append("uribench_failing_tests")
        if uribench.get("schema_errors") != 0:
            degradation_findings.append("uribench_schema_errors")
        halt_reasons = uribench.get("halt_reasons")
        if isinstance(halt_reasons, list) and halt_reasons:
            degradation_findings.append("uribench_halt_reasons_present")

    recomputed_window: dict[str, Any] | None = None
    receipts_recomputed = False
    if receipts is not None:
        if not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes)):
            hard_findings.append("invalid_receipts_container")
            scope = "invalid_receipts_container"
        elif _is_pos_int(expected_seq_step):
            min_seq = window["first_seq"] if window_valid and isinstance(window, Mapping) else None
            recomputed_window, rec_hard = _recompute_from_receipts(
                receipts, min_seq=min_seq, expected_seq_step=expected_seq_step
            )
            hard_findings.extend(rec_hard)
            if recomputed_window is not None and window_valid and isinstance(window, Mapping):
                for field in _RECOMPUTED_COMPARE_FIELDS:
                    if recomputed_window[field] != window[field]:
                        hard_findings.append(f"audit_receipt_mismatch:{field}")
            receipts_recomputed = True
            scope = "raw_immutable_receipts_recomputed"
        else:
            scope = "invalid_seq_step"
    else:
        advisory_findings.append("raw_receipts_not_supplied")
        scope = "summary_only_raw_receipts_not_supplied"

    effective_elapsed_us = audit_elapsed_us
    if recomputed_window is not None:
        effective_elapsed_us = recomputed_window["elapsed_us"]

    meets_duration = False
    if target_us is not None and audit_elapsed_us is not None:
        meets_duration = audit_elapsed_us >= target_us
        if recomputed_window is not None:
            meets_duration = meets_duration and recomputed_window["elapsed_us"] >= target_us
    if not meets_duration and target_us is not None and audit_elapsed_us is not None:
        advisory_findings.append("duration_below_target")

    clean_window = not hard_findings and not degradation_findings
    if hard_findings:
        soak_status = "REJECTED"
    elif degradation_findings:
        soak_status = "DEGRADED"
    elif not meets_duration:
        soak_status = "INCOMPLETE_DURATION"
    elif receipts_recomputed:
        soak_status = "VERIFIED_RECEIPTS"
    else:
        soak_status = "VERIFIED_SUMMARY_ONLY"

    all_findings = [*hard_findings, *degradation_findings, *advisory_findings]
    return _build_verdict(
        soak_status=soak_status,
        criteria=criteria,
        receipts_independently_recomputed=receipts_recomputed,
        receipt_verification_scope=scope,
        meets_target_duration=meets_duration,
        clean_window=clean_window,
        target_hours=target_hours if _is_pos_int(target_hours) else 0,
        target_us=target_us,
        elapsed_us=effective_elapsed_us,
        producer_actor=producer,
        verifier_actor=verifier,
        recomputed_window=recomputed_window,
        findings=all_findings,
    )


def verify_soak_window_files(
    soak_audit_path: str | Path,
    *,
    observer_log_path: str | Path | None = None,
    criteria_path: str | Path | None = None,
    producer_actor: str,
    verifier_actor: str,
    target_hours: int = 24,
    max_p95_latency_s: float = 60.0,
    expected_seq_step: int = 3,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Load strict JSON/JSONL artifacts from disk and verify soak continuity read-only."""
    producer = producer_actor.strip() if isinstance(producer_actor, str) else ""
    verifier = verifier_actor.strip() if isinstance(verifier_actor, str) else ""
    target_us = target_hours * HOURS_US if _is_pos_int(target_hours) else None

    try:
        loaded_audit = _load_strict_json_file(Path(soak_audit_path), max_bytes=max_bytes)
        if (
            isinstance(loaded_audit, Mapping)
            and loaded_audit.get("schema") != EXPECTED_AUDIT_SCHEMA
            and isinstance(loaded_audit.get("soak_audit_result"), Mapping)
        ):
            soak_audit = loaded_audit["soak_audit_result"]
        else:
            soak_audit = loaded_audit
        receipts = (
            _load_observer_jsonl_file(Path(observer_log_path), max_bytes=max_bytes)
            if observer_log_path is not None
            else None
        )
        criteria = (
            _load_strict_json_file(Path(criteria_path), max_bytes=max_bytes)
            if criteria_path is not None
            else None
        )
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        return _build_verdict(
            soak_status="REJECTED",
            criteria=_evaluate_criteria(None, producer),
            receipts_independently_recomputed=False,
            receipt_verification_scope="io_error",
            meets_target_duration=False,
            clean_window=False,
            target_hours=target_hours if _is_pos_int(target_hours) else 0,
            target_us=target_us,
            elapsed_us=None,
            producer_actor=producer,
            verifier_actor=verifier,
            recomputed_window=None,
            findings=[f"io_error:{exc}"],
        )

    return verify_soak_window_receipts(
        soak_audit,
        receipts=receipts,
        criteria_snapshot=criteria,
        producer_actor=producer_actor,
        verifier_actor=verifier_actor,
        target_hours=target_hours,
        max_p95_latency_s=max_p95_latency_s,
        expected_seq_step=expected_seq_step,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "audit",
        type=Path,
        help="Path to urireactor.r4.soak-audit/v1 JSON (or wrapper)",
    )
    parser.add_argument(
        "--observer-log",
        type=Path,
        default=None,
        help="Optional observer JSONL receipts",
    )
    parser.add_argument(
        "--criteria",
        type=Path,
        default=None,
        help="Optional criteria snapshot JSON",
    )
    parser.add_argument("--producer", required=True, help="Producer actor id")
    parser.add_argument("--verifier", required=True, help="Independent verifier actor id")
    parser.add_argument("--target-hours", type=int, default=24)
    parser.add_argument("--max-p95-latency-s", type=float, default=60.0)
    parser.add_argument("--seq-step", type=int, default=3)
    args = parser.parse_args(argv)

    verdict = verify_soak_window_files(
        args.audit,
        observer_log_path=args.observer_log,
        criteria_path=args.criteria,
        producer_actor=args.producer,
        verifier_actor=args.verifier,
        target_hours=args.target_hours,
        max_p95_latency_s=args.max_p95_latency_s,
        expected_seq_step=args.seq_step,
    )
    print(json.dumps(verdict, indent=2))
    status = verdict["soak_status"]
    if status in ("VERIFIED_RECEIPTS", "VERIFIED_SUMMARY_ONLY"):
        return 0
    if status in ("INCOMPLETE_DURATION", "DEGRADED"):
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
