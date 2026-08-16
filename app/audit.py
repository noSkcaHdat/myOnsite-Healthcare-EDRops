"""Read models for conflict listing and decision-audit endpoints.

The decision tables keep the immutable data that produced each verdict.
Event evidence is deliberately joined live through ``conflict_events`` so a
late, non-decisive event is still visible without manufacturing a decision
revision.  All MySQL ``DATETIME`` values are normalized back to explicit UTC
at the API boundary.
"""

import json

from app import config, db, timeutil


class ConflictNotFound(Exception):
    """The requested conflict id has no surviving conflict row."""


class ConflictUnresolved(Exception):
    """The conflict exists, but no decision trace exists yet."""


_LIST_CONFLICTS = """
    SELECT conflict_id,
           endpoint_id,
           threat_category,
           window_start,
           window_end,
           conflict_resolution_status,
           superseded_conflict_ids,
           supersede_note,
           created_at,
           updated_at
      FROM conflicts
"""

_AUDIT_DECISION = """
    SELECT c.conflict_id,
           c.endpoint_id,
           c.threat_category,
           c.window_start,
           c.window_end,
           c.conflict_resolution_status,
           c.superseded_conflict_ids,
           c.supersede_note,
           c.created_at,
           c.updated_at,
           d.conflict_id AS decision_conflict_id,
           d.revision,
           d.final_threat_category,
           d.final_confidence_score,
           d.resolved_by_source,
           d.reasoning,
           d.rule_trace_json,
           d.considered_event_ids,
           d.decision_hash,
           d.resolved_at
      FROM conflicts c
      LEFT JOIN decisions d ON d.conflict_id = c.conflict_id
     WHERE c.conflict_id = %s
"""

_AUDIT_EVIDENCE = """
    SELECT e.event_id,
           e.source,
           e.event_timestamp,
           e.confidence_score,
           e.event_type,
           e.evidence_json,
           e.status,
           e.malformed_reason
      FROM conflict_events ce
      JOIN events e ON e.event_id = ce.event_id
     WHERE ce.conflict_id = %s
     ORDER BY e.event_timestamp ASC, e.event_id ASC
"""

_REVISION_HISTORY = """
    SELECT revision,
           final_threat_category,
           final_confidence_score,
           resolved_by_source,
           reasoning,
           rule_trace_json,
           considered_event_ids,
           decision_hash,
           resolved_at
      FROM decision_revisions
     WHERE conflict_id = %s
     ORDER BY revision ASC
"""


def _json_or(raw: str | None, default):
    return json.loads(raw) if raw else default


def _superseded_ids(raw: str | None) -> list[str]:
    value = _json_or(raw, [])
    if not isinstance(value, list):
        raise ValueError("superseded_conflict_ids must contain a JSON array")
    return value


def _add_singular_breadcrumb(record: dict, ids: list[str]) -> None:
    """Expose the PRD/handoff's singular spelling when it is lossless."""
    if len(ids) == 1:
        record["superseded_conflict_id"] = ids[0]


def _serialize_conflict(row: dict) -> dict:
    ids = _superseded_ids(row["superseded_conflict_ids"])
    record = {
        "conflict_id": row["conflict_id"],
        "endpoint_id": row["endpoint_id"],
        "threat_category": row["threat_category"],
        "window_start": timeutil.to_iso(row["window_start"]),
        "window_end": timeutil.to_iso(row["window_end"]),
        "conflict_resolution_status": row["conflict_resolution_status"],
        "superseded_conflict_ids": ids,
        "supersede_note": row["supersede_note"],
        "created_at": timeutil.to_iso(row["created_at"]),
        "updated_at": timeutil.to_iso(row["updated_at"]),
    }
    _add_singular_breadcrumb(record, ids)
    return record


def list_conflicts(status: str) -> list[dict]:
    """Return conflicts in deterministic newest-window-first order."""
    sql = _LIST_CONFLICTS
    params: tuple = ()
    if status != "all":
        sql += " WHERE conflict_resolution_status = %s"
        params = (status,)
    sql += " ORDER BY window_start DESC, conflict_id ASC"

    with db.connection() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_serialize_conflict(dict(row)) for row in rows]


def _serialize_evidence(row: dict) -> dict:
    return {
        "event_id": row["event_id"],
        "source": row["source"],
        "timestamp": timeutil.to_iso(row["event_timestamp"]),
        "confidence_score": (
            float(row["confidence_score"])
            if row["confidence_score"] is not None
            else None
        ),
        "event_type": row["event_type"],
        # The PRD calls this a summary, but no lossy summarization rule exists.
        # Return the normalized evidence object exactly as it was stored.
        "evidence_summary": _json_or(row["evidence_json"], None),
        "status": row["status"],
        "malformed_reason": row["malformed_reason"],
    }


def _serialize_revision(row: dict) -> dict:
    source = row["resolved_by_source"]
    return {
        "revision": int(row["revision"]),
        "resolved_at": timeutil.to_iso(row["resolved_at"]),
        "final_threat_category": row["final_threat_category"],
        "final_confidence_score": float(row["final_confidence_score"]),
        "resolved_by_source": source,
        "chosen_source": source,
        "reasoning": row["reasoning"],
        "rule_trace": _json_or(row["rule_trace_json"], []),
        "considered_event_ids": _json_or(row["considered_event_ids"], []),
        "decision_hash": row["decision_hash"],
    }


def build_decision_audit(conflict_id: str) -> dict:
    """Return the current decision trace and its immutable revision history."""
    with db.connection() as conn:
        row = conn.execute(_AUDIT_DECISION, (conflict_id,)).fetchone()
        if row is None:
            raise ConflictNotFound(conflict_id)
        record = dict(row)
        if (
            record["conflict_resolution_status"] != config.CONFLICT_RESOLVED
            or record["decision_conflict_id"] is None
        ):
            raise ConflictUnresolved(conflict_id)

        evidence = [
            _serialize_evidence(dict(item))
            for item in conn.execute(_AUDIT_EVIDENCE, (conflict_id,)).fetchall()
        ]
        revisions = [
            _serialize_revision(dict(item))
            for item in conn.execute(_REVISION_HISTORY, (conflict_id,)).fetchall()
        ]

    ids = _superseded_ids(record["superseded_conflict_ids"])
    source = record["resolved_by_source"]
    trace = _json_or(record["rule_trace_json"], [])
    decision_trace = {
        "conflict_id": record["conflict_id"],
        "endpoint_id": record["endpoint_id"],
        "threat_category": record["threat_category"],
        "conflict_resolution_status": record["conflict_resolution_status"],
        "window_start": timeutil.to_iso(record["window_start"]),
        "window_end": timeutil.to_iso(record["window_end"]),
        "created_at": timeutil.to_iso(record["created_at"]),
        "updated_at": timeutil.to_iso(record["updated_at"]),
        "resolved_at": timeutil.to_iso(record["resolved_at"]),
        "final_threat_category": record["final_threat_category"],
        "final_confidence_score": float(record["final_confidence_score"]),
        "resolved_by_source": source,
        "chosen_source": source,
        "reasoning": record["reasoning"],
        "revision": int(record["revision"]),
        "decision_hash": record["decision_hash"],
        "considered_event_ids": _json_or(record["considered_event_ids"], []),
        "rule_trace": trace,
        "evidence_list": evidence,
        "superseded_conflict_ids": ids,
        "supersede_note": record["supersede_note"],
    }
    _add_singular_breadcrumb(decision_trace, ids)
    return {"decision_trace": decision_trace, "revision_history": revisions}
