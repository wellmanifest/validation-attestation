#!/usr/bin/env python3
"""Verify pre-publication gate state and post-publication read-back receipts.

This module implements Section 6 of the Wellmanifest Validation Attestation Standard.
It compares supplied records deterministically without contacting GitHub, approving
pull requests, executing merges, or proving who collected the records.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from attestation_check import validate_document  # noqa: E402
from attestation_io import StrictJsonError, _safe_read_json  # noqa: E402
from attestation_primitives import (  # noqa: E402
    ATTESTATION_ID,
    AUDIENCE_URI,
    CHECKS,
    CORRELATION_ID,
    DECISION,
    INDEPENDENCE,
    PROFILE,
    REPLAY,
    SHA,
    SUBJECT,
    SYNTAX,
    TICKET_ID,
    TIME,
    Finding,
    _add,
    _closed,
    _digest,
    _principal,
    _scan_secrets,
    _time,
)
from check_runs import evaluate as evaluate_check_runs  # noqa: E402

ATTESTATION_SCHEMA = "wellmanifest.validation/attestation/v1"
PROFILE_SCHEMA = "wellmanifest.validation/profile/v1"
LIVE_STATE_SCHEMA = "wellmanifest.validation/live-state/v1"
PRE_PUBLISH_REPORT_SCHEMA = "wellmanifest.validation/pre-publication-decision/v1"
RECEIPT_SCHEMA = "wellmanifest.validation/publication-receipt/v1"
READBACK_REPORT_SCHEMA = "wellmanifest.validation/publication-readback/v1"

RECORD_KINDS = {"autonomous-validator-proof", "manual-owner-override"}
EFFECT_STATUSES = {"verified", "pending", "failed", "unknown"}
NONCE_RE = re.compile(r"\A[A-Za-z0-9_-]{24,128}\Z")
REPO_RE = re.compile(r"\A[a-z0-9_.-]+/[a-z0-9_.-]+\Z")

LIVE_STATE_FIELDS = {
    "schema",
    "repository",
    "pullRequest",
    "headSha",
    "baseSha",
    "ticket",
    "correlationId",
    "grantDigest",
    "policyDigest",
    "profileDigest",
    "changeDigest",
    "expectedAudience",
    "observedAt",
}
EXPECTED_SUBJECT_FIELDS = (
    "repository",
    "pullRequest",
    "headSha",
    "baseSha",
    "ticket",
    "correlationId",
    "grantDigest",
    "policyDigest",
    "profileDigest",
    "changeDigest",
)
RECEIPT_REQUIRED_FIELDS = {
    "schema",
    "repository",
    "pullRequest",
    "headSha",
    "baseSha",
    "mergeCommitSha",
    "mergedAt",
    "ticket",
    "attestationId",
    "consumedNonce",
    "publisher",
    "mergeActor",
    "recordKind",
}
RECEIPT_ALLOWED_FIELDS = RECEIPT_REQUIRED_FIELDS | {"effectReadback"}
EFFECT_FIELDS = {"status", "evidenceDigest", "observedAt", "observer"}


def _positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _validate_check_name_map(
    check_name_map: dict[str, str] | None,
    findings: list[Finding],
) -> dict[str, str]:
    if check_name_map is None:
        return {}
    if not isinstance(check_name_map, dict):
        _add(findings, SYNTAX, "/checkNameMap", "must be an object mapping strings to strings")
        return {}
    _scan_secrets(check_name_map, "/checkNameMap", findings)
    validated: dict[str, str] = {}
    for key, val in check_name_map.items():
        if not isinstance(key, str) or not key.strip():
            _add(findings, SYNTAX, "/checkNameMap", "keys must be non-empty strings")
            continue
        if not isinstance(val, str) or not val.strip():
            _add(findings, SYNTAX, f"/checkNameMap/{key}", "values must be non-empty strings")
            continue
        validated[key] = val
    return validated


def _validate_live_state(
    live_state: Any,
    findings: list[Finding],
) -> tuple[dict[str, Any] | None, datetime | None]:
    state = _closed(
        live_state,
        "/liveState",
        LIVE_STATE_FIELDS,
        LIVE_STATE_FIELDS,
        findings,
    )
    if state is None:
        return None, None
    _scan_secrets(state, "/liveState", findings)
    if state.get("schema") != LIVE_STATE_SCHEMA:
        _add(findings, SYNTAX, "/liveState/schema", "unsupported live-state schema")
    repo = state.get("repository")
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        _add(findings, SUBJECT, "/liveState/repository", "exact owner/repository required")
    if not _positive_int(state.get("pullRequest")):
        _add(findings, SUBJECT, "/liveState/pullRequest", "positive PR number required")
    for field in ("headSha", "baseSha"):
        if not isinstance(state.get(field), str) or not SHA.fullmatch(state[field]):
            _add(findings, SUBJECT, f"/liveState/{field}", "exact 40-character SHA required")
    ticket = state.get("ticket")
    if not isinstance(ticket, str) or not TICKET_ID.fullmatch(ticket):
        _add(findings, SUBJECT, "/liveState/ticket", "canonical ticket identifier required")
    correlation = state.get("correlationId")
    if not isinstance(correlation, str) or not CORRELATION_ID.fullmatch(correlation):
        _add(findings, SUBJECT, "/liveState/correlationId", "valid correlationId required")
    for field in ("grantDigest", "policyDigest", "profileDigest", "changeDigest"):
        _digest(state.get(field), f"/liveState/{field}", findings, SUBJECT)
    audience = state.get("expectedAudience")
    if not isinstance(audience, str) or not AUDIENCE_URI.fullmatch(audience):
        _add(findings, REPLAY, "/liveState/expectedAudience", "exact audience URI required")
    observed_at = _time(state.get("observedAt"), "/liveState/observedAt", findings)
    return state, observed_at


def _check_subject_from_mapping(mapping: dict[str, Any]) -> dict[str, Any] | None:
    repo = mapping.get("repository")
    pr = mapping.get("pullRequest")
    head = mapping.get("headSha")
    base = mapping.get("baseSha")
    if (
        isinstance(repo, str)
        and REPO_RE.fullmatch(repo)
        and _positive_int(pr)
        and isinstance(head, str)
        and SHA.fullmatch(head)
        and isinstance(base, str)
        and SHA.fullmatch(base)
    ):
        return {
            "repository": repo,
            "pullRequest": pr,
            "headSha": head,
            "baseSha": base,
        }
    return None


def _profile_principals(profile: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    bindings = profile.get("bindings")
    if not isinstance(bindings, list):
        return result
    for item in bindings:
        if not isinstance(item, dict):
            continue
        stage = item.get("stage")
        principal = item.get("principal")
        if isinstance(stage, str) and isinstance(principal, dict):
            uri = principal.get("uri")
            if isinstance(uri, str):
                result[stage] = uri
    return result


def _attestation_principal_uri(container: Any, key: str = "principal") -> str | None:
    if not isinstance(container, dict):
        return None
    principal = container.get(key)
    if not isinstance(principal, dict):
        return None
    uri = principal.get("uri")
    return uri if isinstance(uri, str) else None


def _check_profile_alignment(
    profile: Any,
    attestation: dict[str, Any],
    findings: list[Finding],
) -> None:
    if not isinstance(profile, dict):
        _add(findings, PROFILE, "/profile", "profile must be an object")
        return
    if profile.get("schema") != PROFILE_SCHEMA:
        _add(findings, PROFILE, "/profile/schema", "unsupported validation profile schema")
        return
    findings.extend(validate_document(profile))
    stage_uris = _profile_principals(profile)
    subject = attestation.get("subject") if isinstance(attestation.get("subject"), dict) else {}
    pairs = (
        ("attest", _attestation_principal_uri(attestation.get("issuer")), "/issuer/principal"),
        (
            "verify",
            _attestation_principal_uri(attestation.get("verification"), "verifier"),
            "/verification/verifier",
        ),
        (
            "publish",
            _attestation_principal_uri(subject, "publisher"),
            "/subject/publisher",
        ),
    )
    for stage, att_uri, path in pairs:
        prof_uri = stage_uris.get(stage)
        if prof_uri is not None and att_uri is not None and prof_uri != att_uri:
            _add(
                findings,
                INDEPENDENCE,
                path,
                f"principal URI does not match profile stage '{stage}'",
            )


def _check_required_coverage(
    inventory: Any,
    attestation: dict[str, Any],
    cutoff: datetime,
    name_map: dict[str, str],
    findings: list[Finding],
) -> None:
    if not isinstance(inventory, dict):
        return
    required = inventory.get("required")
    if not isinstance(required, list):
        return
    checks = attestation.get("checks")
    if not isinstance(checks, list):
        return
    att_checks: dict[str, dict[str, Any]] = {}
    for item in checks:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            att_checks[item["name"]] = item
    for index, item in enumerate(required):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        req_name = item["name"]
        mapped_name = name_map.get(req_name, req_name)
        entry = att_checks.get(mapped_name)
        path = f"/inventory/required/{index}"
        if entry is None:
            _add(
                findings,
                CHECKS,
                path,
                f"required check '{req_name}' missing from attestation checks",
            )
            continue
        if entry.get("conclusion") != "success":
            _add(
                findings,
                CHECKS,
                path,
                f"required check '{req_name}' did not succeed in attestation",
            )
            continue
        completed_raw = entry.get("completedAt")
        tmp: list[Finding] = []
        completed_at = _time(completed_raw, f"/checks/{mapped_name}/completedAt", tmp)
        if tmp or completed_at is None or completed_at >= cutoff:
            _add(
                findings,
                CHECKS,
                path,
                f"required check '{req_name}' completed at or after cutoff",
            )


def verify_pre_publication_gate(
    attestation: Any,
    live_state: Any,
    inventory: Any,
    snapshot: Any,
    *,
    consumed_nonces: set[str] | None = None,
    profile: Any | None = None,
    check_name_map: dict[str, str] | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Evaluate whether an attestation authorizes bounded publication for live state."""
    findings: list[Finding] = []
    state, observed_at = _validate_live_state(live_state, findings)
    name_map = _validate_check_name_map(check_name_map, findings)

    is_attestation = (
        isinstance(attestation, dict) and attestation.get("schema") == ATTESTATION_SCHEMA
    )
    if not is_attestation:
        _add(findings, SYNTAX, "/schema", "attestation document schema v1 required")

    if is_attestation:
        expected_subject = (
            {field: state[field] for field in EXPECTED_SUBJECT_FIELDS}
            if state is not None
            else None
        )
        findings.extend(
            validate_document(
                attestation,
                at=observed_at,
                expected=expected_subject,
                consumed_nonces=consumed_nonces,
            )
        )
        anti_replay = attestation.get("antiReplay")
        if state is not None and isinstance(anti_replay, dict):
            expected_audience = state.get("expectedAudience")
            if (
                isinstance(expected_audience, str)
                and anti_replay.get("audience") != expected_audience
            ):
                _add(
                    findings,
                    REPLAY,
                    "/antiReplay/audience",
                    "attestation audience does not match live expectedAudience",
                )
        decision = attestation.get("decision")
        if not isinstance(decision, dict) or decision.get("outcome") != "approved":
            _add(
                findings,
                DECISION,
                "/decision/outcome",
                "publication requires an approved attestation decision",
            )
        if profile is not None:
            _check_profile_alignment(profile, attestation, findings)
    elif profile is not None:
        _check_profile_alignment(profile, {}, findings)

    checks_report: list[dict[str, Any]] = []
    check_subject = _check_subject_from_mapping(state) if state is not None else None
    if observed_at is not None and check_subject is not None:
        checks_report, run_findings = evaluate_check_runs(
            inventory, snapshot, check_subject, observed_at
        )
        findings.extend(run_findings)
        if is_attestation:
            _check_required_coverage(inventory, attestation, observed_at, name_map, findings)

    eligible = not findings
    nonce_to_consume: str | None = None
    if eligible and is_attestation:
        anti_replay = attestation.get("antiReplay")
        if isinstance(anti_replay, dict) and isinstance(anti_replay.get("nonce"), str):
            nonce_to_consume = anti_replay["nonce"]

    report = {
        "schema": PRE_PUBLISH_REPORT_SCHEMA,
        "eligibleForBoundedPublication": eligible,
        "mergeProvesEffect": False,
        "requiresReadback": True,
        "nonceToConsume": nonce_to_consume,
        "checks": checks_report,
        "findings": [item.render() for item in findings],
    }
    return report, findings


def _validate_receipt(
    receipt: Any,
    findings: list[Finding],
) -> tuple[dict[str, Any] | None, datetime | None, dict[str, Any] | None, dict[str, Any] | None]:
    data = _closed(
        receipt,
        "/receipt",
        RECEIPT_REQUIRED_FIELDS,
        RECEIPT_ALLOWED_FIELDS,
        findings,
    )
    if data is None:
        return None, None, None, None
    _scan_secrets(data, "/receipt", findings)
    if data.get("schema") != RECEIPT_SCHEMA:
        _add(findings, SYNTAX, "/receipt/schema", "unsupported publication receipt schema")
    repo = data.get("repository")
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        _add(findings, SUBJECT, "/receipt/repository", "exact owner/repository required")
    if not _positive_int(data.get("pullRequest")):
        _add(findings, SUBJECT, "/receipt/pullRequest", "positive PR number required")
    for field in ("headSha", "baseSha", "mergeCommitSha"):
        if not isinstance(data.get(field), str) or not SHA.fullmatch(data[field]):
            _add(findings, SUBJECT, f"/receipt/{field}", "exact 40-character SHA required")
    ticket = data.get("ticket")
    if not isinstance(ticket, str) or not TICKET_ID.fullmatch(ticket):
        _add(findings, SUBJECT, "/receipt/ticket", "canonical ticket identifier required")
    att_id = data.get("attestationId")
    if not isinstance(att_id, str) or not ATTESTATION_ID.fullmatch(att_id):
        _add(findings, SYNTAX, "/receipt/attestationId", "invalid attestation identifier URI")
    nonce = data.get("consumedNonce")
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        _add(findings, REPLAY, "/receipt/consumedNonce", "strong opaque nonce required")
    record_kind = data.get("recordKind")
    if not isinstance(record_kind, str) or record_kind not in RECORD_KINDS:
        _add(findings, DECISION, "/receipt/recordKind", "unsupported publication recordKind")
    publisher = _principal(data.get("publisher"), "/receipt/publisher", findings)
    merge_actor = _principal(data.get("mergeActor"), "/receipt/mergeActor", findings)
    merged_at = _time(data.get("mergedAt"), "/receipt/mergedAt", findings)
    return data, merged_at, publisher, merge_actor


def _validate_effect_readback(
    effect_raw: Any,
    merged_at: datetime | None,
    implementer_uri: str | None,
    findings: list[Finding],
) -> dict[str, Any] | None:
    effect = _closed(
        effect_raw,
        "/receipt/effectReadback",
        EFFECT_FIELDS,
        EFFECT_FIELDS,
        findings,
    )
    if effect is None:
        return None
    status = effect.get("status")
    if not isinstance(status, str) or status not in EFFECT_STATUSES:
        _add(findings, DECISION, "/receipt/effectReadback/status", "unknown effect status")
    _digest(
        effect.get("evidenceDigest"),
        "/receipt/effectReadback/evidenceDigest",
        findings,
        SUBJECT,
    )
    observed_at = _time(effect.get("observedAt"), "/receipt/effectReadback/observedAt", findings)
    if merged_at is not None and observed_at is not None and observed_at < merged_at:
        _add(
            findings,
            TIME,
            "/receipt/effectReadback/observedAt",
            "effect read-back cannot precede mergedAt",
        )
    observer = _principal(effect.get("observer"), "/receipt/effectReadback/observer", findings)
    if (
        status == "verified"
        and observer is not None
        and implementer_uri is not None
        and observer.get("uri") == implementer_uri
    ):
        _add(
            findings,
            INDEPENDENCE,
            "/receipt/effectReadback/observer",
            "effect read-back verifier must differ from implementer",
        )
    return effect


def verify_publication_readback(
    attestation: Any,
    receipt: Any,
    *,
    inventory: Any | None = None,
    snapshot: Any | None = None,
    check_name_map: dict[str, str] | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Verify a post-publication receipt and separate merge proof from effect read-back."""
    findings: list[Finding] = []
    rec, merged_at, rec_publisher, rec_merge_actor = _validate_receipt(receipt, findings)
    name_map = _validate_check_name_map(check_name_map, findings)

    is_attestation = (
        isinstance(attestation, dict) and attestation.get("schema") == ATTESTATION_SCHEMA
    )
    if not is_attestation:
        _add(findings, SYNTAX, "/schema", "attestation document schema v1 required")

    att_subject: dict[str, Any] = {}
    implementer_uri: str | None = None
    publisher_uri: str | None = None
    if is_attestation:
        if merged_at is not None:
            findings.extend(validate_document(attestation, at=merged_at))
        else:
            findings.extend(validate_document(attestation))
        raw_subject = attestation.get("subject")
        if isinstance(raw_subject, dict):
            att_subject = raw_subject
            implementer_uri = _attestation_principal_uri(att_subject, "implementer")
            publisher_uri = _attestation_principal_uri(att_subject, "publisher")

    if rec is not None and is_attestation:
        for field in ("repository", "pullRequest", "headSha", "baseSha", "ticket"):
            if rec.get(field) != att_subject.get(field):
                _add(
                    findings,
                    SUBJECT,
                    f"/receipt/{field}",
                    f"receipt {field} does not match attestation subject",
                )
        if rec.get("attestationId") != attestation.get("attestationId"):
            _add(
                findings,
                SUBJECT,
                "/receipt/attestationId",
                "receipt attestationId does not match attestation",
            )
        anti_replay = attestation.get("antiReplay")
        att_nonce = anti_replay.get("nonce") if isinstance(anti_replay, dict) else None
        if rec.get("consumedNonce") != att_nonce:
            _add(
                findings,
                REPLAY,
                "/receipt/consumedNonce",
                "receipt consumedNonce does not match attestation nonce",
            )

        if merged_at is not None:
            validity = attestation.get("validity")
            if isinstance(validity, dict):
                tmp: list[Finding] = []
                issued_at = _time(validity.get("issuedAt"), "/validity/issuedAt", tmp)
                expires_at = _time(validity.get("expiresAt"), "/validity/expiresAt", tmp)
                if issued_at is not None and merged_at < issued_at:
                    _add(findings, TIME, "/receipt/mergedAt", "merge precedes attestation issuance")
                if expires_at is not None and merged_at >= expires_at:
                    _add(
                        findings,
                        TIME,
                        "/receipt/mergedAt",
                        "merge occurred at or after attestation expiry",
                    )
            verification = attestation.get("verification")
            if isinstance(verification, dict):
                tmp = []
                verified_at = _time(verification.get("verifiedAt"), "/verification/verifiedAt", tmp)
                if verified_at is not None and merged_at < verified_at:
                    _add(
                        findings,
                        TIME,
                        "/receipt/mergedAt",
                        "merge precedes attestation verification",
                    )

    record_kind = rec.get("recordKind") if rec is not None else None
    if record_kind == "autonomous-validator-proof" and is_attestation:
        decision = attestation.get("decision")
        if not isinstance(decision, dict) or decision.get("outcome") != "approved":
            _add(
                findings,
                DECISION,
                "/decision/outcome",
                "autonomous-validator-proof requires an approved attestation",
            )
        if rec_publisher is not None and rec_publisher.get("uri") != publisher_uri:
            _add(
                findings,
                INDEPENDENCE,
                "/receipt/publisher",
                "receipt publisher does not match attestation publisher",
            )
        if rec_merge_actor is not None:
            if rec_merge_actor.get("kind") not in {"validator-app", "publisher"}:
                _add(
                    findings,
                    INDEPENDENCE,
                    "/receipt/mergeActor",
                    "autonomous merge actor must be validator-app or publisher",
                )
            if implementer_uri is not None and rec_merge_actor.get("uri") == implementer_uri:
                _add(
                    findings,
                    INDEPENDENCE,
                    "/receipt/mergeActor",
                    "autonomous merge actor cannot be the implementer",
                )

    checks_report: list[dict[str, Any]] = []
    if (inventory is None) != (snapshot is None):
        _add(
            findings,
            SYNTAX,
            "/audit",
            "inventory and snapshot must be supplied together for post-merge check audit",
        )
    elif inventory is not None and snapshot is not None and rec is not None and merged_at:
        check_subject = _check_subject_from_mapping(rec)
        if check_subject is not None:
            checks_report, run_findings = evaluate_check_runs(
                inventory, snapshot, check_subject, merged_at
            )
            findings.extend(run_findings)
            if is_attestation:
                _check_required_coverage(inventory, attestation, merged_at, name_map, findings)

    effect_readback: dict[str, Any] | None = None
    if rec is not None and "effectReadback" in rec and rec["effectReadback"] is not None:
        effect_readback = _validate_effect_readback(
            rec["effectReadback"], merged_at, implementer_uri, findings
        )

    merge_verified = not findings
    effect_verified = (
        merge_verified
        and isinstance(effect_readback, dict)
        and effect_readback.get("status") == "verified"
    )
    closure_ready = merge_verified and effect_verified
    if closure_ready:
        closure_status = "CLOSED_WITH_READBACK"
    elif merge_verified:
        closure_status = "AWAITING_EFFECT_READBACK"
    else:
        closure_status = "REJECTED"

    report = {
        "schema": READBACK_REPORT_SCHEMA,
        "mergeVerified": merge_verified,
        "effectVerified": effect_verified,
        "closureReady": closure_ready,
        "closureStatus": closure_status,
        "autonomousValidatorProof": (
            merge_verified and record_kind == "autonomous-validator-proof"
        ),
        "manualOwnerOverride": record_kind == "manual-owner-override",
        "mergeProvesEffect": False,
        "checks": checks_report,
        "findings": [item.render() for item in findings],
    }
    return report, findings


def _load_json_arg(path: Path) -> Any:
    return _safe_read_json(path)


def _load_consumed_nonces(path: Path | None) -> set[str]:
    if path is None:
        return set()
    data = _load_json_arg(path)
    if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
        raise ValueError("consumed nonces file must contain a JSON array of strings")
    return set(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    pre = subparsers.add_parser("pre-publish")
    pre.add_argument("--attestation", type=Path, required=True)
    pre.add_argument("--live-state", type=Path, required=True)
    pre.add_argument("--inventory", type=Path, required=True)
    pre.add_argument("--snapshot", type=Path, required=True)
    pre.add_argument("--profile", type=Path)
    pre.add_argument("--consumed-nonces", type=Path)
    pre.add_argument("--check-name-map", type=Path)

    rb = subparsers.add_parser("readback")
    rb.add_argument("--attestation", type=Path, required=True)
    rb.add_argument("--receipt", type=Path, required=True)
    rb.add_argument("--inventory", type=Path)
    rb.add_argument("--snapshot", type=Path)
    rb.add_argument("--check-name-map", type=Path)

    args = parser.parse_args(argv)
    try:
        attestation = _load_json_arg(args.attestation)
        check_name_map = (
            _load_json_arg(args.check_name_map) if args.check_name_map is not None else None
        )
        if args.command == "pre-publish":
            live_state = _load_json_arg(args.live_state)
            inventory = _load_json_arg(args.inventory)
            snapshot = _load_json_arg(args.snapshot)
            profile = _load_json_arg(args.profile) if args.profile is not None else None
            consumed = _load_consumed_nonces(args.consumed_nonces)
            report, findings = verify_pre_publication_gate(
                attestation,
                live_state,
                inventory,
                snapshot,
                consumed_nonces=consumed,
                profile=profile,
                check_name_map=check_name_map,
            )
        else:
            receipt = _load_json_arg(args.receipt)
            inventory = _load_json_arg(args.inventory) if args.inventory is not None else None
            snapshot = _load_json_arg(args.snapshot) if args.snapshot is not None else None
            report, findings = verify_publication_readback(
                attestation,
                receipt,
                inventory=inventory,
                snapshot=snapshot,
                check_name_map=check_name_map,
            )
    except (OSError, UnicodeDecodeError, ValueError, StrictJsonError) as error:
        finding = Finding(SYNTAX, "", str(error))
        error_schema = (
            PRE_PUBLISH_REPORT_SCHEMA if args.command == "pre-publish" else READBACK_REPORT_SCHEMA
        )
        print(
            json.dumps(
                {"schema": error_schema, "findings": [finding.render()]},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 1

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
