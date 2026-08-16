"""Reconciliation engine -- four rules, fixed order, structured rule_trace.

Resolution is a funnel: start with the conflict's valid candidate events and
let each rule narrow the set. Exactly one rule actually picks the winner and
is marked `decisive: true`; the rest are context. All four entries are always
emitted, in order, even when a rule is a no-op -- "this rule did nothing" is
itself a finding.

  1. temporal_consistency  orders (never narrows) by each event's own
                           timestamp; records arrival order separately so
                           out-of-order arrival is visible but provably not
                           an input
  2. evidence_weighting    narrows to the events holding the maximum
                           confidence_score
  3. source_precedence     fires ONLY on an exact tie:
                           defender > sentinelone > carbonblack > crowdstrike
  4. historical_state      never narrows; records escalation context.
                           Advisory in the MVP, `decisive` always false.

rule_trace is deliberately NOT part of decision_hash. The hash covers
(conflict_id, final_threat_category, final_confidence_score,
resolved_by_source, sorted event_ids) and must be stable across runs; the
trace carries arrival-order detail, so hashing it would make replay produce a
different hash for an identical decision. The hash proves the decision is the
same; the trace explains how it was reached.

Recompute-don't-patch: every pass re-derives the verdict from the full
current event set, never as a diff against the previous decision. A late
event just triggers another pass.
"""

import hashlib
import json
import logging

from app import config, db, timeutil

logger = logging.getLogger(__name__)

RULE_TEMPORAL = "temporal_consistency"
RULE_EVIDENCE = "evidence_weighting"
RULE_PRECEDENCE = "source_precedence"
RULE_HISTORY = "historical_state"


_CONFLICT_EVENTS = """
    SELECT e.event_id, e.source, e.event_timestamp, e.received_at,
           e.confidence_score, e.status, e.malformed_reason
      FROM conflict_events ce
      JOIN events e ON e.event_id = ce.event_id
     WHERE ce.conflict_id = %s
     ORDER BY e.event_timestamp ASC, e.event_id ASC
"""

_PREVIOUS_DECISION = """
    SELECT d.final_threat_category, d.final_confidence_score,
           d.resolved_by_source, d.decision_hash, c.conflict_id, c.window_start
      FROM decisions d
      JOIN conflicts c ON c.conflict_id = d.conflict_id
     WHERE c.endpoint_id = %s
       AND c.conflict_id <> %s
       AND c.window_start < %s
     ORDER BY c.window_start DESC, c.conflict_id DESC
     LIMIT 1
"""

_UPSERT_DECISION = """
    INSERT INTO decisions (
        conflict_id, revision, final_threat_category, final_confidence_score,
        resolved_by_source, reasoning, rule_trace_json, considered_event_ids,
        decision_hash, resolved_at
    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) AS new
    ON DUPLICATE KEY UPDATE
        revision               = new.revision,
        final_threat_category  = new.final_threat_category,
        final_confidence_score = new.final_confidence_score,
        resolved_by_source     = new.resolved_by_source,
        reasoning              = new.reasoning,
        rule_trace_json        = new.rule_trace_json,
        considered_event_ids   = new.considered_event_ids,
        decision_hash          = new.decision_hash,
        resolved_at            = new.resolved_at
"""

_INSERT_REVISION = """
    INSERT INTO decision_revisions (
        conflict_id, revision, final_threat_category, final_confidence_score,
        resolved_by_source, reasoning, rule_trace_json, considered_event_ids,
        decision_hash, resolved_at
    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) AS new
    ON DUPLICATE KEY UPDATE revision = decision_revisions.revision
"""

_SET_STATUS = """
    UPDATE conflicts SET conflict_resolution_status = %s, updated_at = %s
     WHERE conflict_id = %s
"""


def _precedence_rank(source: str) -> int:
    """Index in the precedence order; unknown sources sort last.

    An 'ok' event always has a known source (an unknown one forces
    status='malformed'), so the fallback is defensive only.
    """
    try:
        return config.SOURCE_PRECEDENCE.index(source)
    except ValueError:
        return len(config.SOURCE_PRECEDENCE)


def compute_decision_hash(
    conflict_id: str,
    final_threat_category: str,
    final_confidence_score: float,
    resolved_by_source: str,
    event_ids: list[str],
) -> str:
    """sha256 over canonical JSON of the decision and the evidence behind it.

    event_ids are the VALID candidates that fed the decision, not every event
    attached to the conflict: the hash should change exactly when the decision
    inputs change, so attaching a malformed event (which cannot influence the
    outcome) must not perturb it.

    No wall-clock field is included -- resolved_at and received_at would make
    the hash differ between runs and destroy the determinism proof.
    """
    canonical = json.dumps(
        {
            "conflict_id": conflict_id,
            "final_threat_category": final_threat_category,
            "final_confidence_score": final_confidence_score,
            "resolved_by_source": resolved_by_source,
            "event_ids": sorted(event_ids),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _rule_temporal(candidates: list[dict]) -> tuple[list[dict], dict]:
    """Rule 1: order by each event's own timestamp. Never narrows."""
    by_timestamp = sorted(
        candidates, key=lambda e: (timeutil.parse_ts(e["event_timestamp"]), e["event_id"])
    )
    by_arrival = sorted(
        candidates, key=lambda e: (timeutil.parse_ts(e["received_at"]), e["event_id"])
    )
    timestamp_order = [e["event_id"] for e in by_timestamp]
    arrival_order = [e["event_id"] for e in by_arrival]

    entry = {
        "step": 1,
        "rule": RULE_TEMPORAL,
        "candidates_before": len(candidates),
        "candidates_after": len(by_timestamp),
        "decisive": False,
        "detail": {
            "sorted_by": "event_timestamp",
            "timestamp_order": timestamp_order,
            "arrival_order": arrival_order,
            "out_of_order_arrival": timestamp_order != arrival_order,
            "note": (
                "sorted by each event's own timestamp; arrival order recorded "
                "but never used as a decision input"
            ),
        },
    }
    return by_timestamp, entry


def _rule_evidence(
    ordered: list[dict], excluded: list[dict]
) -> tuple[list[dict], dict]:
    """Rule 2: keep the events holding the maximum confidence_score."""
    scored = sorted(
        ordered,
        key=lambda e: (
            -e["confidence_score"],
            timeutil.parse_ts(e["event_timestamp"]),
            e["event_id"],
        ),
    )
    max_confidence = scored[0]["confidence_score"]
    survivors = [e for e in scored if e["confidence_score"] == max_confidence]

    entry = {
        "step": 2,
        "rule": RULE_EVIDENCE,
        "candidates_before": len(ordered),
        "candidates_after": len(survivors),
        "decisive": len(survivors) == 1,
        "detail": {
            "scored": [
                {
                    "event_id": e["event_id"],
                    "source": e["source"],
                    "confidence_score": e["confidence_score"],
                }
                for e in scored
            ],
            "excluded": [
                {
                    "event_id": e["event_id"],
                    "source": e["source"],
                    "status": e["status"],
                    "reason": e["malformed_reason"],
                }
                for e in excluded
            ],
            "max_confidence": max_confidence,
            "survivors": [e["event_id"] for e in survivors],
        },
    }
    return survivors, entry


def _rule_precedence(survivors: list[dict]) -> tuple[dict, dict]:
    """Rule 3: break an exact confidence tie by fixed source precedence."""
    before = len(survivors)

    if before == 1:
        entry = {
            "step": 3,
            "rule": RULE_PRECEDENCE,
            "candidates_before": 1,
            "candidates_after": 1,
            "decisive": False,
            "detail": {
                "fired": False,
                "trigger": "single candidate after evidence weighting; no tie to break",
                "precedence": list(config.SOURCE_PRECEDENCE),
            },
        }
        return survivors[0], entry

    ranked = sorted(
        survivors,
        key=lambda e: (
            _precedence_rank(e["source"]),
            timeutil.parse_ts(e["event_timestamp"]),
            e["event_id"],
        ),
    )
    winner = ranked[0]
    # Two events from the SAME source can tie on confidence, which precedence
    # cannot separate. Fall back to earliest timestamp, then event_id -- both
    # content-derived, so the outcome stays replay-stable.
    same_source_tie = (
        len(ranked) > 1
        and _precedence_rank(ranked[0]["source"]) == _precedence_rank(ranked[1]["source"])
    )

    entry = {
        "step": 3,
        "rule": RULE_PRECEDENCE,
        "candidates_before": before,
        "candidates_after": 1,
        "decisive": True,
        "detail": {
            "fired": True,
            "trigger": (
                f"exact confidence tie at {survivors[0]['confidence_score']} "
                f"between {len({e['source'] for e in survivors})} source(s)"
            ),
            "precedence": list(config.SOURCE_PRECEDENCE),
            "ranked": [
                {
                    "event_id": e["event_id"],
                    "source": e["source"],
                    "rank": _precedence_rank(e["source"]),
                }
                for e in ranked
            ],
            "winner": winner["event_id"],
            "same_source_tiebreak": (
                "earliest timestamp, then lexicographic event_id"
                if same_source_tie
                else None
            ),
        },
    }
    return winner, entry


def _rule_history(conn, conflict: dict, winner: dict) -> dict:
    """Rule 4: record escalation context. Advisory -- never changes the winner."""
    row = conn.execute(
        _PREVIOUS_DECISION,
        (
            conflict["endpoint_id"],
            conflict["conflict_id"],
            timeutil.to_mysql(conflict["window_start"]),
        ),
    ).fetchone()

    if row is None:
        detail = {
            "previous_decision": None,
            "assessment": "no_history",
            "advisory": True,
            "note": "no earlier resolved decision for this endpoint",
        }
    else:
        previous = float(row["final_confidence_score"])
        current = float(winner["confidence_score"])
        if current > previous:
            assessment = "escalated"
        elif current < previous:
            assessment = "de_escalated"
        else:
            assessment = "unchanged"
        detail = {
            "previous_decision": {
                "conflict_id": row["conflict_id"],
                "final_threat_category": row["final_threat_category"],
                "final_confidence_score": previous,
                "resolved_by_source": row["resolved_by_source"],
                "window_start": timeutil.to_iso(row["window_start"]),
            },
            "assessment": assessment,
            "advisory": True,
            "note": (
                "MVP: advisory only, does not override the "
                "confidence/precedence winner"
            ),
        }

    return {
        "step": 4,
        "rule": RULE_HISTORY,
        "candidates_before": 1,
        "candidates_after": 1,
        "decisive": False,
        "detail": detail,
    }


def _build_reasoning(winner: dict, trace: list[dict], valid_count: int) -> str:
    """One-line prose summary derived FROM the trace, never instead of it."""
    decisive = next((t for t in trace if t["decisive"]), None)
    history = trace[3]["detail"]["assessment"]

    if decisive is None:
        return f"{winner['source']} selected."

    if decisive["rule"] == RULE_EVIDENCE:
        head = (
            f"{winner['source']} selected: highest confidence "
            f"{winner['confidence_score']} among {valid_count} valid event(s) "
            f"(rule 2, evidence weighting)."
        )
    else:
        tied = ", ".join(
            sorted({r["source"] for r in decisive["detail"]["ranked"]})
        )
        head = (
            f"{winner['source']} selected: exact confidence tie at "
            f"{winner['confidence_score']} between [{tied}], broken by source "
            f"precedence (rule 3)."
        )
    return f"{head} Historical state: {history} (advisory)."


def resolve_conflict(conflict_id: str) -> dict | None:
    """Re-derive the decision for one conflict from its full current event set.

    Returns the stored decision, or None when the conflict cannot be resolved
    (fewer than MIN_DISTINCT_SOURCES valid sources), in which case it is left
    pending and no decision row is written.
    """
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM conflicts WHERE conflict_id = %s", (conflict_id,)
        ).fetchone()
        if row is None:
            return None
        conflict = dict(row)

        attached = [dict(r) for r in conn.execute(_CONFLICT_EVENTS, (conflict_id,)).fetchall()]
        candidates = [e for e in attached if e["status"] == config.STATUS_OK]
        excluded = [e for e in attached if e["status"] != config.STATUS_OK]

        # Guard, not a routine branch: detection counts only 'ok' events toward
        # the >= 2 distinct-source threshold, so a conflict cannot normally
        # exist without enough valid candidates. If it somehow does, refuse to
        # invent a winner -- leave it pending rather than resolve a non-conflict.
        if len({e["source"] for e in candidates}) < config.MIN_DISTINCT_SOURCES:
            logger.warning(
                "conflict %s has %d valid candidate(s) from %d distinct source(s); "
                "leaving pending without a decision",
                conflict_id,
                len(candidates),
                len({e["source"] for e in candidates}),
            )
            return None

        ordered, entry_temporal = _rule_temporal(candidates)
        survivors, entry_evidence = _rule_evidence(ordered, excluded)
        winner, entry_precedence = _rule_precedence(survivors)
        trace = [entry_temporal, entry_evidence, entry_precedence]
        trace.append(_rule_history(conn, conflict, winner))

        considered = [e["event_id"] for e in candidates]
        final_category = conflict["threat_category"]
        final_confidence = float(winner["confidence_score"])
        decision_hash = compute_decision_hash(
            conflict_id, final_category, final_confidence, winner["source"], considered
        )

        existing = conn.execute(
            "SELECT * FROM decisions WHERE conflict_id = %s", (conflict_id,)
        ).fetchone()
        now = timeutil.to_mysql(timeutil.now_utc())
        if existing is not None and existing["decision_hash"] == decision_hash:
            # The verdict is idempotent: decision/revision rows are untouched.
            # Known limitation: this status refresh advances conflicts.updated_at.
            conn.execute(_SET_STATUS, (config.CONFLICT_RESOLVED, now, conflict_id))
            record = dict(existing)
            record["rule_trace"] = json.loads(record.pop("rule_trace_json"))
            record["considered_event_ids"] = json.loads(
                record["considered_event_ids"]
            )
            return record

        revision = (existing["revision"] + 1) if existing is not None else 1
        reasoning = _build_reasoning(winner, trace, len(candidates))
        payload = (
            conflict_id,
            revision,
            final_category,
            final_confidence,
            winner["source"],
            reasoning,
            json.dumps(trace, sort_keys=True, separators=(",", ":")),
            json.dumps(sorted(considered), separators=(",", ":")),
            decision_hash,
            now,
        )
        conn.execute(_UPSERT_DECISION, payload)
        conn.execute(_INSERT_REVISION, payload)
        conn.execute(_SET_STATUS, (config.CONFLICT_RESOLVED, now, conflict_id))

        return {
            "conflict_id": conflict_id,
            "revision": revision,
            "final_threat_category": final_category,
            "final_confidence_score": final_confidence,
            "resolved_by_source": winner["source"],
            "reasoning": reasoning,
            "rule_trace": trace,
            "considered_event_ids": sorted(considered),
            "decision_hash": decision_hash,
        }


def get_decision(conflict_id: str) -> dict | None:
    """Current stored decision with rule_trace deserialized."""
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM decisions WHERE conflict_id = %s", (conflict_id,)
        ).fetchone()
    if row is None:
        return None
    record = dict(row)
    record["rule_trace"] = json.loads(record.pop("rule_trace_json"))
    record["considered_event_ids"] = json.loads(record["considered_event_ids"])
    return record
