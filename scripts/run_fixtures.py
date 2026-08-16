#!/usr/bin/env python3
"""Run the five required JSON fixtures against a live API server.

Only the Python standard library is used so this script can also serve as a
small black-box acceptance check outside the application's virtualenv.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = PROJECT_ROOT / "fixtures"
FIXTURE_FILES = (
    "duplicate_event_id.json",
    "conflicting_alerts_tie.json",
    "out_of_order_arrival.json",
    "late_event_reanchor.json",
    "clean_single_source.json",
)


class ScenarioFailure(Exception):
    """An expected API outcome was not observed."""


def _json_request(
    base_url: str, path: str, payload: object, timeout: float
) -> tuple[int, Any]:
    request = Request(
        f"{base_url.rstrip('/')}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else None
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body: Any = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            body = raw
        return exc.code, body
    except URLError as exc:
        raise ScenarioFailure(f"cannot reach {base_url}: {exc.reason}") from exc


def _load_fixture(filename: str) -> dict[str, Any]:
    path = FIXTURE_DIR / filename
    try:
        fixture = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScenarioFailure(f"missing fixture {path}") from exc
    except json.JSONDecodeError as exc:
        raise ScenarioFailure(f"invalid JSON in {path}: {exc}") from exc

    if not isinstance(fixture, dict):
        raise ScenarioFailure(f"{filename}: top level must be an object")
    events = fixture.get("events")
    expected = fixture.get("expected")
    if not isinstance(events, list) or not events:
        raise ScenarioFailure(f"{filename}: 'events' must be a non-empty array")
    if not all(isinstance(event, dict) for event in events):
        raise ScenarioFailure(f"{filename}: every event must be an object")
    if not isinstance(expected, dict):
        raise ScenarioFailure(f"{filename}: 'expected' must be an object")
    return fixture


def _unwrap_trace(value: Any) -> dict[str, Any] | None:
    """Accept either a bare decision trace or an audit-style envelope."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ScenarioFailure("decision_trace must be an object or null")
    nested = value.get("decision_trace")
    if "conflict_id" not in value and isinstance(nested, dict):
        return nested
    return value


def _replay_results(body: Any) -> list[dict[str, Any]]:
    if isinstance(body, list):
        raw_results = body
    elif isinstance(body, dict):
        raw_results = body.get("results", body.get("event_results"))
    else:
        raw_results = None
    if not isinstance(raw_results, list) or not all(
        isinstance(item, dict) for item in raw_results
    ):
        raise ScenarioFailure("POST /replay did not return a results array")
    return raw_results


def _run_duplicate(
    fixture: dict[str, Any], base_url: str, timeout: float
) -> str:
    events = fixture["events"]
    if len(events) == 1:
        events = [events[0], events[0]]
    event_ids = [event.get("event_id") for event in events]
    if not event_ids[0] or len(set(event_ids)) != 1:
        raise ScenarioFailure("duplicate fixture must repeat one event_id")

    observed: list[int] = []
    bodies: list[Any] = []
    for event in events:
        status, body = _json_request(base_url, "/events", event, timeout)
        observed.append(status)
        bodies.append(body)

    expected_codes = fixture["expected"].get("http_statuses", [200, 409])
    if len(expected_codes) != len(observed):
        raise ScenarioFailure(
            f"fixture expects {len(expected_codes)} posts, made {len(observed)}"
        )

    # On a clean database this is [200, 409]. On a rerun the already-stored
    # first copy also returns 409; that still proves the duplicate contract.
    for index, (actual, expected) in enumerate(zip(observed, expected_codes)):
        allowed = {expected}
        if expected == 200:
            allowed.add(409)
        if actual not in allowed:
            raise ScenarioFailure(
                f"POST {index + 1} returned HTTP {actual}, expected {expected}"
            )
    if observed[-1] != 409:
        raise ScenarioFailure(f"second duplicate POST returned HTTP {observed[-1]}")
    duplicate_body = bodies[-1]
    if not isinstance(duplicate_body, dict) or duplicate_body.get("status") != "duplicate":
        raise ScenarioFailure("HTTP 409 body did not report status=duplicate")
    if duplicate_body.get("event_id") != event_ids[-1]:
        raise ScenarioFailure("duplicate response event_id does not match the fixture")

    replay_code, replay_body = _json_request(
        base_url, "/replay", {"event_list": events}, timeout
    )
    if replay_code != 200:
        raise ScenarioFailure(
            f"duplicate replay returned HTTP {replay_code}: {replay_body}"
        )
    replay_results = _replay_results(replay_body)
    replay_statuses = [item.get("status") for item in replay_results]
    expected_replay = fixture["expected"].get(
        "replay_statuses", ["already_processed"] * len(events)
    )
    if replay_statuses != expected_replay:
        raise ScenarioFailure(
            f"replay statuses {replay_statuses!r}, expected {expected_replay!r}"
        )
    return (
        f"POST /events HTTP statuses {observed}; "
        f"POST /replay statuses={replay_statuses}"
    )


def _find_final_trace(results: list[dict[str, Any]]) -> dict[str, Any] | None:
    traces = [_unwrap_trace(item.get("decision_trace")) for item in results]
    return next((trace for trace in reversed(traces) if trace is not None), None)


def _assert_rule(trace: dict[str, Any], expected_rule: str) -> None:
    rule_trace = trace.get("rule_trace")
    if not isinstance(rule_trace, list):
        raise ScenarioFailure("decision trace has no rule_trace array")
    decisive = [
        rule.get("rule")
        for rule in rule_trace
        if isinstance(rule, dict) and rule.get("decisive") is True
    ]
    if expected_rule not in decisive:
        raise ScenarioFailure(
            f"decisive rule is {decisive or 'missing'}, expected {expected_rule!r}"
        )


def _assert_out_of_order(trace: dict[str, Any]) -> None:
    for rule in trace.get("rule_trace", []):
        if not isinstance(rule, dict) or rule.get("rule") != "temporal_consistency":
            continue
        detail = rule.get("detail")
        if isinstance(detail, dict) and detail.get("out_of_order_arrival") is True:
            return
    raise ScenarioFailure("temporal rule did not report out_of_order_arrival=true")


def _run_replay(
    fixture: dict[str, Any], base_url: str, timeout: float
) -> str:
    events = fixture["events"]
    status, body = _json_request(
        base_url, "/replay", {"event_list": events}, timeout
    )
    if status != 200:
        raise ScenarioFailure(f"POST /replay returned HTTP {status}: {body}")

    results = _replay_results(body)
    if len(results) != len(events):
        raise ScenarioFailure(
            f"POST /replay returned {len(results)} results for {len(events)} events"
        )
    actual_ids = [item.get("event_id") for item in results]
    expected_ids = [event.get("event_id") for event in events]
    if actual_ids != expected_ids:
        raise ScenarioFailure(
            f"result event order/IDs {actual_ids!r} do not match {expected_ids!r}"
        )
    for item in results:
        if item.get("status") not in {"processed", "already_processed"}:
            raise ScenarioFailure(f"invalid replay status in result: {item!r}")
        if "decision_trace" not in item:
            raise ScenarioFailure("replay result omitted decision_trace")

    expected = fixture["expected"]
    trace = _find_final_trace(results)
    expected_source = expected.get("resolved_by_source")
    if expected_source:
        if trace is None:
            raise ScenarioFailure("expected a resolved conflict, got no decision trace")
        actual_source = trace.get("resolved_by_source", trace.get("chosen_source"))
        if actual_source != expected_source:
            raise ScenarioFailure(
                f"resolved_by_source={actual_source!r}, expected {expected_source!r}"
            )

    expected_rule = expected.get("decisive_rule")
    if expected_rule:
        if trace is None:
            raise ScenarioFailure("cannot check decisive rule without a decision trace")
        _assert_rule(trace, expected_rule)

    if expected.get("out_of_order_arrival") is True:
        if trace is None:
            raise ScenarioFailure("cannot check arrival order without a decision trace")
        _assert_out_of_order(trace)

    if expected.get("superseded_conflict_id_present") is True:
        if trace is None:
            raise ScenarioFailure("cannot check re-anchor breadcrumb without a trace")
        breadcrumb = trace.get("superseded_conflict_id")
        breadcrumbs = trace.get("superseded_conflict_ids")
        if not breadcrumb and not breadcrumbs:
            raise ScenarioFailure("late-event trace has no superseded conflict breadcrumb")

    if expected.get("conflict_created") is False and trace is not None:
        raise ScenarioFailure("single-source fixture unexpectedly created a conflict")

    statuses = [item["status"] for item in results]
    detail = f"POST /replay HTTP 200, statuses={statuses}"
    if trace is not None:
        detail += f", conflict_id={trace.get('conflict_id')}"
    return detail


def main() -> int:
    parser = argparse.ArgumentParser(
        description="POST all required fixtures to a running reconciliation API."
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("EDR_BASE_URL", "http://127.0.0.1:8000"),
        help="API base URL (default: %(default)s; env: EDR_BASE_URL)",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    passed = 0
    for filename in FIXTURE_FILES:
        label = filename.removesuffix(".json").replace("_", " ")
        try:
            fixture = _load_fixture(filename)
            if filename == "duplicate_event_id.json":
                detail = _run_duplicate(fixture, args.base_url, args.timeout)
            else:
                detail = _run_replay(fixture, args.base_url, args.timeout)
        except (ScenarioFailure, OSError, ValueError) as exc:
            print(f"FAIL {label}: {exc}")
        else:
            passed += 1
            print(f"PASS {label}: {detail}")

    print(f"\n{passed}/{len(FIXTURE_FILES)} scenarios passed")
    return 0 if passed == len(FIXTURE_FILES) else 1


if __name__ == "__main__":
    sys.exit(main())
