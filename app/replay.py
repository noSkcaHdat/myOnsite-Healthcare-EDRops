"""Batch replay using the live ingestion and reconciliation path.

The HTTP layer validates and normalizes every payload before calling this
module.  Reusing :func:`ingest.process_event` keeps replay behavior identical
to live ingestion, including the database primary-key duplicate check.
"""

from app import audit, db, ingest
from app.validation import NormalizedEvent


_CURRENT_DECISION_FOR_EVENT = """
    SELECT ce.conflict_id
      FROM conflict_events ce
      JOIN decisions d ON d.conflict_id = ce.conflict_id
     WHERE ce.event_id = %s
     ORDER BY ce.conflict_id ASC
     LIMIT 1
"""


def _current_decision_trace(event_id: str) -> dict | None:
    """Return the event's current decision trace, if it has one."""
    with db.connection() as conn:
        row = conn.execute(_CURRENT_DECISION_FOR_EVENT, (event_id,)).fetchone()

    if row is None:
        return None

    try:
        return audit.build_decision_audit(row["conflict_id"])["decision_trace"]
    except (audit.ConflictNotFound, audit.ConflictUnresolved):
        # A concurrent regroup can remove or reopen the conflict between the
        # membership lookup and the audit read.  In that case there is no
        # current decision trace for this replay result.
        return None


def replay_events(events: list[NormalizedEvent]) -> list[dict]:
    """Replay normalized events and return one final-state result per input.

    All events are processed before decision traces are read.  This matters
    when a later item re-anchors a conflict: every result then points at the
    batch's final conflict and decision, not a superseded intermediate row.
    """
    results: list[dict] = []

    for event in events:
        try:
            ingest.process_event(event, ingest_mode="replay")
            status = "processed"
        except ingest.DuplicateEvent:
            status = "already_processed"

        results.append(
            {
                "event_id": event.event_id,
                "status": status,
                "decision_trace": None,
            }
        )

    for result in results:
        result["decision_trace"] = _current_decision_trace(result["event_id"])

    return results
