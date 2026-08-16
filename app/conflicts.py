"""Conflict detection -- anchored windowing, recomputed from the full event set.

A conflict groups events for the same (endpoint_id, threat_category) whose
own timestamps fall inside one anchored window:

    [anchor.timestamp, anchor.timestamp + WINDOW_MINUTES)

Windows are not built incrementally. On every ingest the group's windows are
re-derived from scratch: take all 'ok' events for that
(endpoint_id, threat_category), sort by timestamp, and greedily anchor a new
window at the earliest event not already covered. The window is half-open, so
an event landing exactly on window_end opens the next window.

Why recompute rather than extend: incremental anchoring depends on arrival
order. If two sources happen to land in a later sub-window before an earlier
event arrives, they form a conflict the earlier event can no longer join, and
the same events submitted in a different order produce a different grouping.
Recomputing makes the grouping a pure function of the event set -- which is
what makes replay reproduce identical conflict_ids in a fresh process, and
what the out-of-order fixture requires. It is the same
recompute-don't-patch rule already applied to resolution, applied to
grouping.

Consequence, accepted deliberately: a late event whose timestamp precedes an
existing window re-anchors that window, so the old conflict_id is superseded
and its row is deleted (cascading to its conflict_events and decisions). The
id is content-addressed, so the superseding id is itself reproducible.

conflict_id = sha256(endpoint_id | threat_category | window_start)[:16].

Threshold: a window becomes a conflict only with >= MIN_DISTINCT_SOURCES
distinct sources among its 'ok' events. A single source never does.

Malformed events never anchor a window and never count toward the threshold,
but if their timestamp lands inside a qualifying window they are attached so
the audit trail shows they were seen and skipped.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app import config, db, timeutil
from app.validation import NormalizedEvent


def window_bounds(anchor_ts: str | datetime) -> tuple[datetime, datetime]:
    """Half-open window [start, end) anchored at the given timestamp."""
    start = timeutil.parse_ts(anchor_ts)
    return start, start + timedelta(minutes=config.WINDOW_MINUTES)


def compute_conflict_id(
    endpoint_id: str, threat_category: str, window_start: str | datetime
) -> str:
    """Content-addressed conflict id.

    window_start is canonicalized through to_iso() so a value read back from
    MySQL (naive datetime) hashes identically to the in-memory tz-aware one
    that produced it.
    """
    key = config.CONFLICT_ID_SEPARATOR.join(
        (endpoint_id, threat_category, timeutil.to_iso(window_start))
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return digest[: config.CONFLICT_ID_LENGTH]


@dataclass
class _Window:
    start: datetime
    end: datetime
    ok_events: list = field(default_factory=list)

    @property
    def sources(self) -> set:
        return {e["source"] for e in self.ok_events}

    @property
    def qualifies(self) -> bool:
        return len(self.sources) >= config.MIN_DISTINCT_SOURCES


# --- queries -------------------------------------------------------------

_GROUP_EVENTS = """
    SELECT event_id, source, event_timestamp, status
      FROM events
     WHERE endpoint_id = %s AND threat_category = %s
     ORDER BY event_timestamp ASC, event_id ASC
"""

_GROUP_CONFLICTS = """
    SELECT conflict_id, window_start, superseded_conflict_ids FROM conflicts
     WHERE endpoint_id = %s AND threat_category = %s
"""

_RECORD_SUPERSEDE = """
    UPDATE conflicts
       SET superseded_conflict_ids = %s, supersede_note = %s
     WHERE conflict_id = %s
"""

# MySQL 8.0.19+ alias form; VALUES() inside ON DUPLICATE KEY UPDATE is deprecated.
# Only updated_at is touched, so an existing conflict keeps its
# conflict_resolution_status and created_at across a regroup.
_UPSERT_CONFLICT = """
    INSERT INTO conflicts (
        conflict_id, endpoint_id, threat_category, window_start, window_end,
        conflict_resolution_status, created_at, updated_at
    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) AS new
    ON DUPLICATE KEY UPDATE updated_at = new.updated_at
"""

_DELETE_CONFLICT = "DELETE FROM conflicts WHERE conflict_id = %s"
_CLEAR_MEMBERS = "DELETE FROM conflict_events WHERE conflict_id = %s"
_ATTACH_EVENT = """
    INSERT INTO conflict_events (conflict_id, event_id, attached_at)
    VALUES (%s, %s, %s)
    ON DUPLICATE KEY UPDATE attached_at = conflict_events.attached_at
"""


def _build_windows(rows: list[dict]) -> list[_Window]:
    """Greedily anchor windows over timestamp-sorted events.

    Only 'ok' events anchor or extend a window. Rows must arrive sorted by
    (event_timestamp, event_id) so the greedy pass is deterministic.
    """
    windows: list[_Window] = []
    for row in rows:
        if row["status"] != config.STATUS_OK:
            continue
        ts = timeutil.parse_ts(row["event_timestamp"])
        if windows and ts < windows[-1].end:
            windows[-1].ok_events.append(row)
        else:
            start, end = window_bounds(ts)
            windows.append(_Window(start, end, [row]))
    return windows


def regroup(endpoint_id: str, threat_category: str) -> dict[str, list[str]]:
    """Re-derive every conflict for one (endpoint_id, threat_category) group.

    Returns {conflict_id: [event_id, ...]} for the conflicts that now exist.
    Conflicts for this group that no longer correspond to a qualifying window
    are deleted; the FK cascade removes their conflict_events and decisions.

    Runs inside the caller's transaction when there is one -- db.connection()
    is re-entrant.
    """
    with db.connection() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                _GROUP_EVENTS, (endpoint_id, threat_category)
            ).fetchall()
        ]
        windows = [w for w in _build_windows(rows) if w.qualifies]

        desired: dict[str, _Window] = {
            compute_conflict_id(endpoint_id, threat_category, w.start): w
            for w in windows
        }

        existing = {
            r["conflict_id"]: dict(r)
            for r in conn.execute(
                _GROUP_CONFLICTS, (endpoint_id, threat_category)
            ).fetchall()
        }

        # A re-anchor can be many-to-many: one new earliest event can cascade
        # and shift several windows at once. Attribute each superseded
        # conflict to the new window containing its old window_start, so the
        # breadcrumb points somewhere meaningful rather than at an arbitrary
        # survivor.
        superseded: dict[str, list[str]] = {}
        for stale_id in sorted(existing.keys() - desired.keys()):
            stale_start = timeutil.parse_ts(existing[stale_id]["window_start"])
            heir = next(
                (
                    cid
                    for cid, w in desired.items()
                    if w.start <= stale_start < w.end
                ),
                None,
            )
            if heir is None and desired:
                heir = min(desired, key=lambda c: desired[c].start)
            if heir is not None:
                # Preserve the whole breadcrumb chain when a conflict that
                # already superseded another is itself re-anchored later.
                ancestry_raw = existing[stale_id].get("superseded_conflict_ids")
                ancestry = json.loads(ancestry_raw) if ancestry_raw else []
                superseded.setdefault(heir, []).extend([stale_id, *ancestry])
            conn.execute(_DELETE_CONFLICT, (stale_id,))

        now = timeutil.to_mysql(timeutil.now_utc())
        result: dict[str, list[str]] = {}

        for conflict_id, window in desired.items():
            conn.execute(
                _UPSERT_CONFLICT,
                (
                    conflict_id,
                    endpoint_id,
                    threat_category,
                    timeutil.to_mysql(window.start),
                    timeutil.to_mysql(window.end),
                    config.CONFLICT_PENDING,
                    now,
                    now,
                ),
            )

            if conflict_id in superseded:
                # Merge with anything this conflict already superseded, so a
                # second re-anchor does not erase the first breadcrumb.
                prior = existing.get(conflict_id, {}).get("superseded_conflict_ids")
                ids = sorted(set(json.loads(prior) if prior else []) |
                             set(superseded[conflict_id]))
                note = (
                    f"re-anchored to window_start "
                    f"{timeutil.to_iso(window.start)}; superseded "
                    f"{len(ids)} conflict(s). Their decisions and "
                    f"decision_revisions were removed by FK cascade and are "
                    f"not recoverable; this conflict's decision is recomputed "
                    f"from the full event set."
                )
                conn.execute(_RECORD_SUPERSEDE, (json.dumps(ids), note, conflict_id))

            # Membership is rebuilt, not diffed, for the same reason the
            # windows are: it must depend only on the current event set.
            members = [e["event_id"] for e in window.ok_events]
            members += [
                r["event_id"]
                for r in rows
                if r["status"] != config.STATUS_OK
                and window.start
                <= timeutil.parse_ts(r["event_timestamp"])
                < window.end
            ]
            conn.execute(_CLEAR_MEMBERS, (conflict_id,))
            for event_id in members:
                conn.execute(_ATTACH_EVENT, (conflict_id, event_id, now))
            result[conflict_id] = members

        return result


def find_or_create_conflict(event: NormalizedEvent) -> str | None:
    """Regroup the event's group and return the conflict holding it, if any."""
    grouped = regroup(event.endpoint_id, event.threat_category)
    for conflict_id, event_ids in grouped.items():
        if event.event_id in event_ids:
            return conflict_id
    return None


def get_conflict(conflict_id: str) -> dict | None:
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM conflicts WHERE conflict_id = %s", (conflict_id,)
        ).fetchone()
    return dict(row) if row else None


def list_conflict_events(conflict_id: str) -> list[dict]:
    """Events attached to a conflict, read at query time.

    Deliberately joined live rather than frozen at resolution time, so a late
    event's evidence appears in the revised audit trail automatically.
    """
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT e.event_id, e.source, e.event_timestamp, e.confidence_score,
                   e.event_type, e.evidence_json, e.status, e.malformed_reason
              FROM conflict_events ce
              JOIN events e ON e.event_id = ce.event_id
             WHERE ce.conflict_id = %s
             ORDER BY e.event_timestamp ASC, e.event_id ASC
            """,
            (conflict_id,),
        ).fetchall()
    return [dict(r) for r in rows]
