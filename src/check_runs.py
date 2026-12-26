#!/usr/bin/env python3
"""Decide which observed check runs prove the required checks of one candidate.

A list of check names is not enough: another workflow can use the same name, and a run
after the merge can report `skipped` under the name of a check that failed before it.
The inventory comes from the protected base, never from the candidate. The snapshot must
be collected by the protected verifier. This module compares records; it cannot prove
who collected them, and its result approves nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from attestation_io import StrictJsonError, _safe_read_json  # noqa: E402
from attestation_primitives import (  # noqa: E402
    CHECKS,
    SHA,
    SUBJECT,
    SYNTAX,
    Finding,
    _add,
    _closed,
    _time,
)

INVENTORY_SCHEMA = "wellmanifest.validation/check-inventory/v1"
SNAPSHOT_SCHEMA = "wellmanifest.validation/check-runs/v1"
IDENTITY = ("name", "app", "workflow")
SUBJECT_FIELDS = {"repository", "pullRequest", "headSha", "baseSha"}
RUN_FIELDS = {
    "id", *IDENTITY, "headSha", "baseSha", "conclusion", "startedAt", "completedAt",
}  # fmt: skip
CONCLUSIONS = {
    "success", "failure", "neutral", "cancelled", "skipped", "timed_out",
    "action_required", "stale", "startup_failure",
}  # fmt: skip


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


def _identity(value: dict[str, Any], path: str, findings: list[Finding]) -> tuple[str, ...]:
    for name in IDENTITY:
        text = value.get(name)
        if not isinstance(text, str) or not text.strip() or len(text) > 200:
            _add(findings, SYNTAX, f"{path}/{name}", "non-empty text of at most 200 characters")
    return tuple(str(value.get(name)) for name in IDENTITY)


def _check_subject(value: Any, path: str, findings: list[Finding]) -> None:
    subject = _closed(value, path, SUBJECT_FIELDS, SUBJECT_FIELDS, findings)
    if subject is None:
        return
    if not isinstance(subject.get("repository"), str) or "/" not in subject["repository"]:
        _add(findings, SUBJECT, f"{path}/repository", "exact owner/repository required")
    if not _positive(subject.get("pullRequest")):
        _add(findings, SUBJECT, f"{path}/pullRequest", "positive number required")
    for name in ("headSha", "baseSha"):
        if not isinstance(subject.get(name), str) or not SHA.fullmatch(subject[name]):
            _add(findings, SUBJECT, f"{path}/{name}", "exact commit SHA required")


def _required(value: Any, subject: Any, findings: list[Finding]) -> list[tuple[str, ...]]:
    fields = {"schema", "repository", "sourceSha", "required"}
    inventory = _closed(value, "/inventory", fields, fields, findings)
    if inventory is None:
        return []
    if inventory.get("schema") != INVENTORY_SCHEMA:
        _add(findings, SYNTAX, "/inventory/schema", "unsupported inventory schema")
    if isinstance(subject, dict):
        if inventory.get("repository") != subject.get("repository"):
            _add(findings, SUBJECT, "/inventory/repository", "inventory of another repository")
        if inventory.get("sourceSha") != subject.get("baseSha"):
            _add(findings, SUBJECT, "/inventory/sourceSha", "inventory must come from the base")
    items = inventory.get("required")
    if not isinstance(items, list) or not items:
        _add(findings, CHECKS, "/inventory/required", "at least one required check is needed")
        return []
    required = []
    for index, item in enumerate(items):
        path = f"/inventory/required/{index}"
        check = _closed(item, path, set(IDENTITY), set(IDENTITY), findings)
        if check is not None:
            required.append(_identity(check, path, findings))
    if len(set(required)) != len(required):
        _add(findings, CHECKS, "/inventory/required", "required checks must be unique")
    return required


def _runs(value: Any, subject: Any, findings: list[Finding]) -> list[dict[str, Any]]:
    fields = {"schema", "subject", "complete", "runs"}
    snapshot = _closed(value, "/snapshot", fields, fields, findings)
    if snapshot is None:
        return []
    if snapshot.get("schema") != SNAPSHOT_SCHEMA:
        _add(findings, SYNTAX, "/snapshot/schema", "unsupported snapshot schema")
    if snapshot.get("subject") != subject:
        _add(findings, SUBJECT, "/snapshot/subject", "snapshot of another candidate")
    if snapshot.get("complete") is not True:
        _add(findings, CHECKS, "/snapshot/complete", "every page of runs is required")
    items = snapshot.get("runs")
    if not isinstance(items, list):
        _add(findings, SYNTAX, "/snapshot/runs", "must be an array")
        return []
    runs, ids = [], set()
    for index, item in enumerate(items):
        path = f"/snapshot/runs/{index}"
        run = _closed(item, path, RUN_FIELDS, RUN_FIELDS, findings)
        if run is None:
            continue
        if not _positive(run.get("id")) or run["id"] in ids:
            _add(findings, SYNTAX, f"{path}/id", "unique positive run id required")
        else:
            ids.add(run["id"])
        for name in ("headSha", "baseSha"):
            sha = run.get(name)
            if not (name == "baseSha" and sha is None) and not (
                isinstance(sha, str) and SHA.fullmatch(sha)
            ):
                _add(findings, SUBJECT, f"{path}/{name}", "exact commit SHA required")
        conclusion, completed = run.get("conclusion"), run.get("completedAt")
        if conclusion is not None and (
            not isinstance(conclusion, str) or conclusion not in CONCLUSIONS
        ):
            _add(findings, CHECKS, f"{path}/conclusion", "unknown conclusion")
        if (conclusion is None) != (completed is None):
            _add(findings, CHECKS, f"{path}/completedAt", "set together with the conclusion")
        started = _time(run.get("startedAt"), f"{path}/startedAt", findings)
        completed_at = None if completed is None else _time(completed, f"{path}/completedAt", findings)
        if started is not None and completed_at is not None and completed_at < started:
            _add(findings, CHECKS, f"{path}/completedAt", "cannot precede startedAt")
        runs.append(
            {
                **run,
                "identity": _identity(run, path, findings),
                "started": started,
                "completed": completed_at,
            }
        )
    return runs


def _decide(
    identity: tuple[str, ...], runs: list[dict[str, Any]], subject: dict[str, Any], cutoff: datetime
) -> tuple[str, int | None]:
    """Return the status of one required check and the run that decides it."""
    named = [run for run in runs if run["name"] == identity[0]]
    same = [run for run in named if run["identity"] == identity]
    if not same:
        return ("other_identity" if named else "missing"), None
    same = [run for run in same if run["headSha"] == subject["headSha"]]
    if not same:
        return "other_head", None
    before = [run for run in same if run["started"] < cutoff]
    if not before:
        return "only_after_cutoff", None
    open_runs = [run for run in before if run["completed"] is None or run["completed"] >= cutoff]
    if open_runs:
        return "pending", max(run["id"] for run in open_runs)
    # A skipped run did not check anything, so it can neither prove nor replace a result.
    decided = [run for run in before if run["conclusion"] != "skipped"]
    if not decided:
        return "skipped", max(run["id"] for run in before)
    newest = max(run["completed"] for run in decided)
    latest = [run for run in decided if run["completed"] == newest]
    bad = [run for run in latest if run["conclusion"] != "success"]
    run = max(bad or latest, key=lambda item: item["id"])
    if bad:
        return "not_successful", run["id"]
    if run["baseSha"] is None:
        return "base_unknown", run["id"]
    if run["baseSha"] != subject["baseSha"]:
        return "other_base", run["id"]
    return "satisfied", run["id"]


def evaluate(
    inventory: Any, snapshot: Any, subject: Any, cutoff: datetime
) -> tuple[list[dict[str, Any]], list[Finding]]:
    """Evaluate every required check as it stood at `cutoff`.

    `cutoff` is the current time before a publication, or the time of the merge in a
    later audit. Findings are empty only when every required check is satisfied.
    """
    findings: list[Finding] = []
    if cutoff.tzinfo is None:
        raise ValueError("cutoff requires a time zone")
    _check_subject(subject, "/subject", findings)
    required = _required(inventory, subject, findings)
    runs = _runs(snapshot, subject, findings)
    if findings:
        return [], findings
    checks = []
    for index, identity in enumerate(required):
        status, run_id = _decide(identity, runs, subject, cutoff)
        checks.append({**dict(zip(IDENTITY, identity)), "status": status, "runId": run_id})
        if status != "satisfied":
            _add(findings, CHECKS, f"/inventory/required/{index}", f"{identity[0]}: {status}")
    return checks, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("inventory", "snapshot", "subject"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--at", help="RFC3339 time to evaluate; default: now")
    args = parser.parse_args(argv)
    findings: list[Finding] = []
    cutoff = _time(args.at, "/at", findings) if args.at else datetime.now(UTC)
    checks: list[dict[str, Any]] = []
    if cutoff is not None:
        try:
            documents = [
                _safe_read_json(getattr(args, n)) for n in ("inventory", "snapshot", "subject")
            ]
        except (OSError, ValueError, StrictJsonError) as error:
            _add(findings, SYNTAX, "", str(error))
        else:
            checks, findings = evaluate(*documents, cutoff)
    report = {
        "satisfied": not findings,
        "checks": checks,
        "findings": [f.render() for f in findings],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
