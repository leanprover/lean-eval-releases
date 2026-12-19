#!/usr/bin/env python3
"""Report production release admission without publication authority.

The disabled-publication preflight binds the exact materialized queue with a
``mode=preflight`` qualification and evaluates the same original recording
floor the publication controller applies. It never copies that binding into a
release request, never emits a ``release.started`` transition, and writes a
closed report whose kind the controller cannot consume as an execution plan.

Two views are reported. ``controller_outcome`` is what the publication
planner would do at the same clock: the head-of-line candidate it selects and
whether admission would execute, defer, or fail closed. ``tasks`` classifies
every queued task independently so operators can see the whole backlog.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

if __package__:
    from .original_recording_floor import (
        REPOSITORY as RESULTS_REPOSITORY,
        RecordingFloorError,
        request_recording_floor,
    )
    from .embargo import parse_utc_milliseconds
    from .release_orchestrator import (
        MAX_RELEASE_ATTEMPTS,
        ReleaseError,
        plan_next,
        validate_preflight_qualification,
        validate_release_queue,
    )
    from .release_qualification import QualificationError, qualify_repository
else:
    from original_recording_floor import (
        REPOSITORY as RESULTS_REPOSITORY,
        RecordingFloorError,
        request_recording_floor,
    )
    from embargo import parse_utc_milliseconds
    from release_orchestrator import (
        MAX_RELEASE_ATTEMPTS,
        ReleaseError,
        plan_next,
        validate_preflight_qualification,
        validate_release_queue,
    )
    from release_qualification import QualificationError, qualify_repository

STATE_REPOSITORY = "leanprover/lean-eval-state"
OUTCOMES = ("admitted", "recording_floor_not_due", "held", "not_due", "exhausted")


def _classify(
    queue: dict[str, Any],
    task: dict[str, Any],
    trusted_as_of: str,
    state_commit: str,
    *,
    state_root: pathlib.Path,
    results_root: pathlib.Path,
) -> dict[str, Any]:
    identity = {"result_id": task["result_id"]}
    if task["release_at"] > trusted_as_of:
        return {**identity, "outcome": "not_due", "next_release_at": task["release_at"]}
    if task["attempt"] >= MAX_RELEASE_ATTEMPTS:
        return {**identity, "outcome": "exhausted"}
    # Planning a one-task copy reuses the exact request the controller would
    # build for this task. The copy carries no controller binding.
    plan = plan_next({**queue, "tasks": [task]}, trusted_as_of)
    if plan["kind"] != "execution":
        raise ReleaseError("due task did not produce a candidate request")
    try:
        floor = request_recording_floor(
            plan["request"], state_commit,
            state_root=state_root, results_root=results_root,
        )
    except RecordingFloorError as error:
        return {**identity, "outcome": "held", "reason": str(error)}
    if parse_utc_milliseconds(trusted_as_of) < parse_utc_milliseconds(floor):
        return {**identity, "outcome": "recording_floor_not_due", "next_release_at": floor}
    return {**identity, "outcome": "admitted", "recording_floor": floor}


def _controller_outcome(
    plan: dict[str, Any],
    classified: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if plan["kind"] != "execution":
        return plan
    candidate = classified[plan["request"]["result"]["result_id"]]
    outcome = candidate["outcome"]
    if outcome == "admitted":
        return {"schema_version": 1, "kind": "execution",
                "result_id": candidate["result_id"]}
    if outcome == "recording_floor_not_due":
        return {"schema_version": 1, "kind": "not_due",
                "next_release_at": candidate["next_release_at"]}
    if outcome == "held":
        # The publication planner raises here, so its workflow fails closed.
        return {"schema_version": 1, "kind": "held",
                "result_id": candidate["result_id"], "reason": candidate["reason"]}
    raise ReleaseError("controller candidate has an impossible admission outcome")


def preflight(
    queue_value: Any,
    qualification_value: Any,
    trusted_as_of: str,
    *,
    state_root: pathlib.Path,
    results_root: pathlib.Path,
) -> dict[str, Any]:
    queue = validate_release_queue(queue_value)
    if queue["environment"] != "production":
        raise ReleaseError("admission preflight requires the production queue")
    binding = validate_preflight_qualification(qualification_value, queue)
    # The unbound publication planner selects the same head-of-line candidate
    # and validates the trusted clock before any per-task comparison.
    head_plan = plan_next(queue, trusted_as_of)
    state_commit = binding["state_commit"]
    # Repository qualification failures are global, never per-task holds.
    qualify_repository(state_root, STATE_REPOSITORY, expected_head=state_commit)
    results_commit = qualify_repository(results_root, RESULTS_REPOSITORY)
    tasks = [
        _classify(queue, task, trusted_as_of, state_commit,
                  state_root=state_root, results_root=results_root)
        for task in queue["tasks"]
    ]
    classified = {task["result_id"]: task for task in tasks}
    return {
        "schema_version": 1,
        "kind": "admission_preflight",
        "qualification_mode": binding["mode"],
        "release_commit": binding["release_commit"],
        "state_commit": state_commit,
        "results_commit": results_commit,
        "trusted_as_of": trusted_as_of,
        "controller_outcome": _controller_outcome(head_plan, classified),
        "counts": {
            outcome: sum(task["outcome"] == outcome for task in tasks)
            for outcome in OUTCOMES
        },
        "tasks": tasks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=pathlib.Path)
    parser.add_argument("--preflight-qualification", required=True, type=pathlib.Path)
    parser.add_argument("--trusted-as-of", required=True)
    parser.add_argument("--state-root", required=True, type=pathlib.Path)
    parser.add_argument("--original-results-root", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ReleaseError("refusing to overwrite admission preflight output")
        report = preflight(
            json.loads(args.queue.read_text(encoding="utf-8")),
            json.loads(args.preflight_qualification.read_text(encoding="utf-8")),
            args.trusted_as_of,
            state_root=args.state_root,
            results_root=args.original_results_root,
        )
        args.output.write_text(
            json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        ReleaseError,
        QualificationError,
        ValueError,
    ) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    counts = " ".join(f"{key}={value}" for key, value in report["counts"].items())
    print(f"admission preflight: controller={report['controller_outcome']['kind']} {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
