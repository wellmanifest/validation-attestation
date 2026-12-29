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
})
URG_LIFECYCLE_ALLOWED_STATES = frozenset({"opened", "resolved", "reopened"})
URG_ASSESSMENT_ALLOWED_STATES = frozenset({
    "unknown",
    "access_denied",
    "partial",
    "resolved",
    "contradicted",
})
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
        if schema not in (URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA, URG_ASSESSMENT_MARKDOWN_SCHEMA)
    )
)
_BOOL_AUTHORITY_SCHEMAS = frozenset({
    URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    URG_CRITERION_FILE_AUDIT_MARKDOWN_SCHEMA,
    URG_CRITERION_GAPS_MARKDOWN_SCHEMA,
    URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
    URG_ASSESSMENT_MARKDOWN_SCHEMA,
})
_URG_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def validate_urg_markdown_receipt(payload: Mapping[str, Any]) -> list[str]:
    """Validate a URG Markdown receipt envelope fail-closed."""
    if not isinstance(payload, Mapping):
        return ["urg_markdown_receipt_invalid"]

    schema = payload.get("schema")
    is_lc = schema == URG_LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA
    is_as = schema == URG_ASSESSMENT_MARKDOWN_SCHEMA
    status = (
        payload.get("current_state")
        if is_lc
        else (payload.get("state") if is_as else payload.get("status"))
    )
    if (
        schema in _FAIL_STATUS_SCHEMAS
        and status == "FAIL"
        and payload.get("valid") is True
    ):
        return ["urg_markdown_receipt_failed"]

    is_rb = schema == URG_EVIDENCE_READBACK_MARKDOWN_SCHEMA
    rep = payload.get(
        "summary_digest"
        if is_lc
        else (
            "assessment_digest"
            if is_as
            else ("readback_digest" if is_rb else "report_digest")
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

    allowed_statuses = URG_MARKDOWN_ALLOWED_STATUSES_BY_SCHEMA.get(schema, frozenset())
    if (
        schema not in URG_MARKDOWN_RECEIPT_SCHEMAS
        or payload.get("valid") is not True
        or not isinstance(status, str)
        or status not in allowed_statuses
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
