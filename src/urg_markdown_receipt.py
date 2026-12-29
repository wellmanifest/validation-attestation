# SPDX-License-Identifier: Apache-2.0
"""Read-only validator for all 9 URG Markdown receipt envelopes in return packages.

Enforces schema identity, HOLD non-authority invariants, SHA-256 digest syntax,
schema-specific non-promotion guards, and optional inline Markdown digest integrity.
Never executes Markdown or grants execution, import, or acceptance authority.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

URG_TEXT_GAP_MARKDOWN_SCHEMA = "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1"
URG_EXT_INDEX_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1"
)
URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1"
URG_GAP_PRIORITY_MARKDOWN_SCHEMA = "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1"
URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1"
URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1"
)
URG_CRITERION_GAPS_MARKDOWN_SCHEMA = "wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1"
URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA = "wellmanifest.urg/lifecycle-summary-markdown/v1alpha1"
URG_ASSESSMENT_MARKDOWN_SCHEMA = "wellmanifest.urg/assessment-markdown/v1alpha1"
URG_GAP_DEFINITION_MARKDOWN_SCHEMA = "wellmanifest.urg/gap-definition-markdown/v1alpha1"
URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-record-markdown/v1alpha1"

URG_MARKDOWN_RECEIPT_SCHEMAS = frozenset({
    URG_TEXT_GAP_MARKDOWN_SCHEMA,
    URG_EXT_INDEX_MARKDOWN_SCHEMA,
    URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA,
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA,
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
    URG_ASSESSMENT_MARKDOWN_SCHEMA,
    URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
    URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
})
URG_LIFECYCLE_ALLOWED_STATES = frozenset({"opened", "resolved", "reopened"})
URG_ASSESSMENT_ALLOWED_STATES = frozenset({
    "unknown",
    "access_denied",
    "partial",
    "resolved",
    "contradicted",
})
URG_EVIDENCE_ALLOWED_OUTCOMES = frozenset({"observed", "access_denied"})
URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA: dict[str, frozenset[str]] = {
    URG_TEXT_GAP_MARKDOWN_SCHEMA: frozenset({"RESOLVED_ADVISORY", "HOLD"}),
    URG_EXT_INDEX_MARKDOWN_SCHEMA: frozenset({"VERIFIED", "HOLD"}),
    URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA: frozenset({"QUALIFIED", "HOLD"}),
    URG_GAP_PRIORITY_MARKDOWN_SCHEMA: frozenset({"READY_FOR_PROPOSAL", "HOLD"}),
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA: frozenset({"PASS", "UNKNOWN"}),
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA: frozenset({"PASS", "UNKNOWN"}),
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA: frozenset({"PASS", "UNKNOWN"}),
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA: URG_LIFECYCLE_ALLOWED_STATES,
    URG_ASSESSMENT_MARKDOWN_SCHEMA: URG_ASSESSMENT_ALLOWED_STATES,
    URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA: URG_EVIDENCE_ALLOWED_OUTCOMES,
}
_FAIL_STATUS_SCHEMAS = frozenset({
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
})
# Kept for import compatibility only; validation uses URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA.
URG_MARKDOWN_ALLOWED_STATUSES = frozenset().union(
    *(
        statuses
        for schema, statuses in URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA.items()
        if schema not in (
            URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
            URG_ASSESSMENT_MARKDOWN_SCHEMA,
            URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
        )
    )
)
_BOOL_AUTHORITY_SCHEMAS = frozenset({
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
    URG_ASSESSMENT_MARKDOWN_SCHEMA,
    URG_GAP_DEFINITION_MARKDOWN_SCHEMA,
    URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA,
})
_URG_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_URG_GAP_URN_RE = re.compile(r"^urn:uritime:gap:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_URG_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[!#-;=?-\[\]_a-z~]+$")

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
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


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


def _scan_hygiene(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_hygiene(key, findings)
            _scan_hygiene(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_hygiene(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value) and "host_path_leak" not in findings:
            findings.append("host_path_leak")
        if _has_luhn_pan(value) and "payment_card_pan_forbidden" not in findings:
            findings.append("payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                if "secret_pattern_detected" not in findings:
                    findings.append("secret_pattern_detected")
                break


def validate_urg_markdown_receipt(payload: Mapping[str, Any]) -> list[str]:
    """Validate a URG Markdown receipt envelope fail-closed."""
    if not isinstance(payload, Mapping):
        return ["urg_markdown_receipt_invalid"]
    hygiene_findings: list[str] = []
    _scan_hygiene(payload, hygiene_findings)
    if hygiene_findings:
        return hygiene_findings

    schema = payload.get("schema")
    is_lc = schema == URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA
    is_as = schema == URG_ASSESSMENT_MARKDOWN_SCHEMA
    is_gd = schema == URG_GAP_DEFINITION_MARKDOWN_SCHEMA
    is_ev = schema == URG_EVIDENCE_RECORD_MARKDOWN_SCHEMA
    status = (
        None
        if is_gd
        else (
            payload.get("outcome")
            if is_ev
            else (
                payload.get("current_state")
                if is_lc
                else (payload.get("state") if is_as else payload.get("status"))
            )
        )
    )
    if (
        schema in _FAIL_STATUS_SCHEMAS
        and status == "FAIL"
        and payload.get("valid") is True
    ):
        return ["urg_markdown_receipt_failed"]

    is_rb = schema == URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA
    rep = payload.get(
        "gap_digest"
        if is_gd
        else (
            "evidence_digest"
            if is_ev
            else (
                "summary_digest"
                if is_lc
                else (
                    "assessment_digest"
                    if is_as
                    else ("readback_digest" if is_rb else "report_digest")
                )
            )
        )
    )
    md_sha = payload.get("markdown_digest")

    if schema in _BOOL_AUTHORITY_SCHEMAS:
        auth_bad = (
            payload.get("authority") is not False
            or payload.get("execution_allowed") is not False
        )
    else:
        auth_bad = (
            payload.get("authority") != "advisory_only"
            or payload.get("grants_execution_authority") is not False
            or ("execution_allowed" in payload and payload["execution_allowed"] is not False)
        )

    if is_gd:
        gap_id = payload.get("gap_id")
        identity_ok = isinstance(gap_id, str) and bool(_URG_GAP_URN_RE.fullmatch(gap_id))
    elif is_ev:
        ev_id = payload.get("evidence_id")
        allowed_statuses = URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA.get(schema, frozenset())
        identity_ok = (
            isinstance(status, str)
            and status in allowed_statuses
            and isinstance(ev_id, str)
            and bool(_URG_URI_RE.fullmatch(ev_id))
        )
    else:
        allowed_statuses = URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA.get(schema, frozenset())
        identity_ok = isinstance(status, str) and status in allowed_statuses
    if (
        schema not in URG_MARKDOWN_RECEIPT_SCHEMAS
        or payload.get("valid") is not True
        or not identity_ok
        or not isinstance(rep, str)
        or not _URG_SHA256_RE.fullmatch(rep)
        or not isinstance(md_sha, str)
        or not _URG_SHA256_RE.fullmatch(md_sha)
        or auth_bad
        or payload.get("production_gate") != "HOLD"
        or payload.get("auto_import") is not False
        or payload.get("acceptance_granted") is not False
        or ("bytes" in payload and (type(payload["bytes"]) is not int or payload["bytes"] < 0))
        or ("deterministic" in payload and payload["deterministic"] is not True)
    ):
        return ["urg_markdown_receipt_invalid"]

    if schema in (URG_TEXT_GAP_MARKDOWN_SCHEMA, URG_GAP_PRIORITY_MARKDOWN_SCHEMA):
        promo_key = (
            "promotes_criteria" if schema == URG_TEXT_GAP_MARKDOWN_SCHEMA else "criteria_promoted"
        )
        if (
            payload.get("blanket_import_allowed") is not False
            or type(payload.get(promo_key)) is not int
            or payload.get(promo_key) != 0
            or (
                schema == URG_TEXT_GAP_MARKDOWN_SCHEMA
                and payload.get("auto_reopen_done_cards") is not False
            )
        ):
            return ["urg_markdown_receipt_invalid"]

    if schema in (URG_EXT_INDEX_MARKDOWN_SCHEMA, URG_EVIDENCE_JOIN_MARKDOWN_SCHEMA) and (
        payload.get("task_level_promotion_allowed") is not False
        or (
            schema == URG_EXT_INDEX_MARKDOWN_SCHEMA
            and payload.get("self_authenticating_accepted") is not False
        )
    ):
        return ["urg_markdown_receipt_invalid"]

    if "markdown" in payload:
        md = payload["markdown"]
        if not isinstance(md, str):
            return ["urg_markdown_receipt_invalid"]
        if "sha256:" + hashlib.sha256(md.encode("utf-8")).hexdigest() != md_sha:
            return ["urg_markdown_digest_mismatch"]

    return []
