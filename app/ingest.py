"""Event persistence and the rejection log.

Storage only. Conflict detection (Phase 3) and reconciliation (Phase 4)
hook in after an event lands here.
"""

import json
import logging

import pymysql

from app import config, conflicts, db, reconciler, timeutil
from app.validation import NormalizedEvent

logger = logging.getLogger(__name__)

MYSQL_DUPLICATE_ENTRY = 1062

_INSERT_EVENT = """
    INSERT INTO events (
        event_id, source, event_timestamp, received_at, endpoint_id,
        threat_category, confidence_score, event_type, evidence_json,
        status, malformed_reason, ingest_mode
    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
"""


class DuplicateEvent(Exception):
    """An event with this event_id is already stored -> HTTP 409."""

    def __init__(self, event_id: str):
        super().__init__(f"event_id {event_id!r} already ingested")
        self.event_id = event_id


def store_event(event: NormalizedEvent, ingest_mode: str = "live") -> None:
    """Insert one validated event.

    Duplicates are caught from the primary-key violation rather than a
    preceding SELECT, so two concurrent posts of the same event_id cannot
    both pass a check and race into a double insert.
    """
    try:
        with db.connection() as conn:
            conn.execute(
                _INSERT_EVENT,
                (
                    event.event_id,
                    event.source,
                    timeutil.to_mysql(event.timestamp),
                    timeutil.to_mysql(timeutil.now_utc()),
                    event.endpoint_id,
                    event.threat_category,
                    event.confidence_score,
                    event.event_type,
                    event.evidence_json,
                    event.status,
                    event.malformed_reason,
                    ingest_mode,
                ),
            )
    except pymysql.err.IntegrityError as exc:
        if exc.args and exc.args[0] == MYSQL_DUPLICATE_ENTRY:
            raise DuplicateEvent(event.event_id) from exc
        raise


def process_event(event: NormalizedEvent, ingest_mode: str = "live") -> str | None:
    """Store an event and group it. Returns its conflict_id, or None.

    Both steps share one transaction: db.connection() is re-entrant, so the
    nested calls in store_event and find_or_create_conflict reuse the
    connection opened here. An event is never left stored-but-ungrouped.

    Phase 4 hangs reconciliation off the end of this function.
    """
    with db.connection():
        store_event(event, ingest_mode)
        # Regroup the whole group, not just this event's window: a re-anchor
        # can cascade and reshape sibling windows, and every conflict it
        # touches needs re-resolving.
        grouped = conflicts.regroup(event.endpoint_id, event.threat_category)
        for conflict_id in grouped:
            reconciler.resolve_conflict(conflict_id)
        return next(
            (cid for cid, ids in grouped.items() if event.event_id in ids), None
        )


def get_event(event_id: str) -> dict | None:
    """Read one stored event back, with evidence deserialized."""
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM events WHERE event_id = %s", (event_id,)
        ).fetchone()
    if row is None:
        return None
    record = dict(row)
    raw = record.pop("evidence_json", None)
    record["evidence"] = json.loads(raw) if raw else None
    return record


def log_rejection(payload: object, reason: str, field: str | None = None) -> None:
    """Append a rejected (400) event to the rejection log.

    Rejected events have no safe primary key, so they are logged rather
    than stored. The PRD requires malformed input to be logged without
    crashing, so every failure in here is swallowed -- losing a log line
    must never turn into a failed request.
    """
    record = {
        "rejected_at": timeutil.now_utc().isoformat(),
        "reason": reason,
        "field": field,
        "payload": payload,
    }
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with config.REJECTED_LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")
    except Exception:  # noqa: BLE001 -- logging must not break ingestion
        logger.exception("failed to write rejection log entry")
