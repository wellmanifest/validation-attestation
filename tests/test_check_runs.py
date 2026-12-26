from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import check_runs  # noqa: E402

HEAD = "2737acb233ddf9bbd898ebead5d9132e8867764e"
BASE = "b883ed91cd59d4c6bc7d8faf174f4ada682a1d67"
OTHER = "f" * 40
WORKFLOW = ".github/workflows/new-project-governance.yml"
SUBJECT = {"repository": "wellmanifest/gui", "pullRequest": 15, "headSha": HEAD, "baseSha": BASE}
MERGED = datetime(2026, 12, 24, 13, 0, 25, tzinfo=UTC)
AFTER = datetime(2026, 12, 24, 14, tzinfo=UTC)


def run(
    run_id: int, conclusion: str | None, start: str, end: str | None, **changes: object
) -> dict:
    return {
        "id": run_id,
        "name": "governance / enforce",
        "app": "github-actions",
        "workflow": WORKFLOW,
        "headSha": HEAD,
        "baseSha": BASE,
        "conclusion": conclusion,
        "startedAt": f"2026-12-24T{start}Z",
        "completedAt": end and f"2026-12-24T{end}Z",
        **changes,
    }


# Observed runs of wellmanifest/gui#15. GitHub no longer reports their base after the merge.
FAILED = run(159452910514, "failure", "12:59:51", "13:00:10", baseSha=None)
SKIPPED = run(159453410336, "skipped", "13:00:29", "13:00:29", baseSha=None)
PASSED = run(1, "success", "12:50:00", "12:51:00")


class CheckRunsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.inventory = {
            "schema": check_runs.INVENTORY_SCHEMA,
            "repository": "wellmanifest/gui",
            "sourceSha": BASE,
            "required": [
                {"name": "governance / enforce", "app": "github-actions", "workflow": WORKFLOW}
            ],
        }

    def snapshot(self, *runs: dict) -> dict:
        return {
            "schema": check_runs.SNAPSHOT_SCHEMA,
            "subject": dict(SUBJECT),
            "complete": True,
            "runs": copy.deepcopy(list(runs)),
        }

    def status(self, *runs: dict, cutoff: datetime = MERGED) -> tuple[str, int | None]:
        for order in (runs, runs[::-1]):
            checks, findings = check_runs.evaluate(
                self.inventory, self.snapshot(*order), SUBJECT, cutoff
            )
            self.assertEqual(len(checks), 1, findings)
            self.assertEqual(checks[0]["status"] == "satisfied", not findings)
        return checks[0]["status"], checks[0]["runId"]

    def test_later_skipped_run_does_not_hide_the_failure_before_the_merge(self) -> None:
        for cutoff in (MERGED, AFTER):
            self.assertEqual(
                self.status(FAILED, SKIPPED, cutoff=cutoff), ("not_successful", FAILED["id"])
            )

    def test_skipped_run_is_not_a_success(self) -> None:
        self.assertEqual(self.status(SKIPPED, cutoff=AFTER)[0], "skipped")
        self.assertEqual(self.status(SKIPPED)[0], "only_after_cutoff")
        self.assertEqual(self.status(PASSED, SKIPPED, cutoff=AFTER), ("satisfied", 1))

    def test_newest_result_counts(self) -> None:
        self.assertEqual(self.status(PASSED, FAILED)[0], "not_successful")
        again = run(2, "success", "13:00:11", "13:00:20")
        self.assertEqual(self.status(FAILED, again), ("satisfied", 2))
        tie = run(3, "failure", "13:00:11", "13:00:20")
        self.assertEqual(self.status(again, tie), ("not_successful", 3))

    def test_success_after_the_merge_proves_nothing(self) -> None:
        late = run(4, "success", "13:00:30", "13:00:40")
        self.assertEqual(self.status(late)[0], "only_after_cutoff")
        self.assertEqual(self.status(FAILED, late)[0], "not_successful")
        self.assertEqual(self.status(run(5, "success", "13:00:00", "13:00:40"))[0], "pending")
        self.assertEqual(self.status(PASSED, run(6, None, "13:00:00", None))[0], "pending")
        self.assertEqual(self.status(run(7, "success", "13:00:00", "13:00:25"))[0], "pending")
        self.assertEqual(
            self.status(run(8, "success", "13:00:00", "13:00:24.999999")), ("satisfied", 8)
        )
        self.assertEqual(self.status(run(9, "success", "13:00:25", "13:00:25"))[0], "only_after_cutoff")

    def test_inverted_chronology_is_rejected(self) -> None:
        inverted = run(10, "success", "12:52:00", "12:51:00")
        checks, findings = check_runs.evaluate(
            self.inventory, self.snapshot(inverted), SUBJECT, MERGED
        )
        self.assertEqual(checks, [])
        self.assertTrue(any("cannot precede startedAt" in f.message for f in findings), findings)
        inverted_skipped = run(11, "skipped", "12:52:00", "12:51:59.999999")
        checks, findings = check_runs.evaluate(
            self.inventory, self.snapshot(inverted_skipped), SUBJECT, MERGED
        )
        self.assertEqual(checks, [])
        self.assertTrue(any("cannot precede startedAt" in f.message for f in findings), findings)
        self.assertEqual(self.status(SKIPPED, cutoff=AFTER)[0], "skipped")

    def test_every_other_conclusion_fails(self) -> None:
        for conclusion in check_runs.CONCLUSIONS - {"success", "skipped"}:
            with self.subTest(conclusion=conclusion):
                self.assertEqual(
                    self.status(run(7, conclusion, "12:50:00", "12:51:00"))[0], "not_successful"
                )

    def test_identity_head_and_base_are_exact(self) -> None:
        for changes, status in (
            ({"workflow": ".github/workflows/other.yml"}, "other_identity"),
            ({"app": "other-app"}, "other_identity"),
            ({"name": "governance"}, "missing"),
            ({"headSha": OTHER}, "other_head"),
            ({"baseSha": OTHER}, "other_base"),
            ({"baseSha": None}, "base_unknown"),
        ):
            with self.subTest(changes=changes):
                self.assertEqual(self.status({**PASSED, **changes})[0], status)
        self.assertEqual(self.status()[0], "missing")

    def test_untrusted_or_malformed_input_is_refused(self) -> None:
        def refuse(change) -> None:
            inventory, snapshot = copy.deepcopy(self.inventory), self.snapshot(PASSED)
            change(inventory, snapshot)
            checks, findings = check_runs.evaluate(inventory, snapshot, SUBJECT, MERGED)
            self.assertEqual(checks, [])
            self.assertTrue(findings)

        for change in (
            lambda i, s: i.update(sourceSha=HEAD),
            lambda i, s: i.update(repository="wellmanifest/other"),
            lambda i, s: i.update(schema="v0"),
            lambda i, s: i.update(required=[]),
            lambda i, s: i.update(required=i["required"] * 2),
            lambda i, s: i["required"][0].update(app=""),
            lambda i, s: i["required"][0].update(optional=True),
            lambda i, s: s.update(schema="v0"),
            lambda i, s: s.update(complete=False),
            lambda i, s: s.update(runs=None),
            lambda i, s: s["subject"].update(headSha=OTHER),
            lambda i, s: s.update(runs=s["runs"] * 2),
            lambda i, s: s["runs"][0].update(conclusion="green"),
            lambda i, s: s["runs"][0].update(conclusion=["success"]),
            lambda i, s: s["runs"][0].update(completedAt=None),
            lambda i, s: s["runs"][0].update(startedAt="yesterday"),
            lambda i, s: s["runs"][0].update(headSha="main"),
            lambda i, s: s["runs"][0].update(id=True),
            lambda i, s: s["runs"][0].pop("workflow"),
        ):
            refuse(change)
        with self.assertRaises(ValueError):
            check_runs.evaluate(
                self.inventory, self.snapshot(PASSED), SUBJECT, datetime(2026, 1, 1)
            )

    def test_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, value in (
                ("inventory", self.inventory),
                ("snapshot", self.snapshot(FAILED, SKIPPED)),
                ("subject", SUBJECT),
            ):
                path = Path(folder).resolve() / f"{name}.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                paths += [f"--{name}", str(path)]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = check_runs.main(paths)
        report = json.loads(output.getvalue())
        self.assertEqual((code, report["satisfied"]), (1, False))
        self.assertEqual(report["checks"][0]["status"], "not_successful")


if __name__ == "__main__":
    unittest.main()
