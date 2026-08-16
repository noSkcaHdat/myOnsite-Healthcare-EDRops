"""Ingestion validation -- the malformed-vs-rejected rule.

The PRD contradicts itself here: it says both "accept malformed events and
log them without failing" AND "400 on malformed input". CLAUDE.md resolves
it, and this module is the single implementation of that resolution.

REJECTED -> HTTP 400, nothing stored (there is no safe key to store under):
  - a missing, null, blank or non-string identifying field:
    event_id, source, timestamp, endpoint_id, threat_category
  - a timestamp that will not parse
  - a timestamp more than FUTURE_TOLERANCE_MINUTES in the future
  - a value too long for its column (it could not be stored anyway)

MALFORMED -> HTTP 200, stored with status='malformed', and excluded from
BOTH conflict detection and reconciliation:
  - an unknown `source`
  - a missing or invalid `confidence_score`

That malformed list is exhaustive by design. `evidence` and `event_type`
are not identifying and do not gate status: when absent they are stored as
NULL and the event stays 'ok'. This follows CLAUDE.md's enumeration
literally rather than promoting every absent field to malformed.
"""

import json
from dataclasses import dataclass
from datetime import datetime

from app import config, timeutil

# Mirrors the VARCHAR widths in schema.sql. Validated here so an over-long
# value returns a clear 400 instead of a MySQL strict-mode 500.
MAX_LENGTHS = {
    "event_id": 128,
    "source": 64,
    "endpoint_id": 128,
    "threat_category": 128,
    "event_type": 64,
}


class EventRejected(Exception):
    """Input that cannot be stored at all -> HTTP 400."""

    def __init__(self, reason: str, field: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.field = field


@dataclass(frozen=True)
class NormalizedEvent:
    """An event that will be stored. `status` decides whether it counts."""

    event_id: str
    source: str
    timestamp: datetime  # tz-aware UTC
    endpoint_id: str
    threat_category: str
    confidence_score: float | None
    event_type: str | None
    evidence: object | None
    status: str
    malformed_reason: str | None

    @property
    def evidence_json(self) -> str | None:
        """Evidence as canonical JSON text (SQLite/MySQL have no JSON column here).

        Keys are sorted so the stored bytes are stable for identical input --
        replay writes the same row, not merely an equivalent one.
        """
        if self.evidence is None:
            return None
        return json.dumps(self.evidence, sort_keys=True, separators=(",", ":"))


def _identifying(payload: dict, field: str) -> str:
    """Extract a required identifying field, or raise EventRejected."""
    if field not in payload:
        raise EventRejected(f"missing required field '{field}'", field)

    value = payload[field]
    if value is None:
        raise EventRejected(f"required field '{field}' is null", field)
    if not isinstance(value, str):
        raise EventRejected(
            f"required field '{field}' must be a string, "
            f"got {type(value).__name__}",
            field,
        )

    text = value.strip()
    if not text:
        raise EventRejected(f"required field '{field}' is blank", field)

    limit = MAX_LENGTHS.get(field)
    if limit is not None and len(text) > limit:
        raise EventRejected(
            f"field '{field}' is {len(text)} characters, limit is {limit}", field
        )
    return text


def validate_event(payload: object) -> NormalizedEvent:
    """Validate and normalize one event payload.

    Raises EventRejected for anything that must produce a 400. Returns a
    NormalizedEvent otherwise, with `status` set to 'ok' or 'malformed'.
    """
    if not isinstance(payload, dict):
        raise EventRejected(
            f"body must be a JSON object, got {type(payload).__name__}"
        )

    # --- identifying fields: any problem here is a 400 -------------------
    event_id = _identifying(payload, "event_id")
    source_raw = _identifying(payload, "source")
    timestamp_raw = _identifying(payload, "timestamp")
    endpoint_id = _identifying(payload, "endpoint_id")
    threat_category = _identifying(payload, "threat_category")

    try:
        timestamp = timeutil.parse_ts(timestamp_raw)
    except (ValueError, TypeError) as exc:
        raise EventRejected(str(exc), "timestamp") from exc

    if timeutil.is_future(timestamp):
        raise EventRejected(
            f"timestamp is more than {config.FUTURE_TOLERANCE_MINUTES} "
            f"minutes in the future",
            "timestamp",
        )

    # --- past this line the event WILL be stored; only status is open ----
    reasons: list[str] = []

    # `source` is a closed vocabulary, so case/whitespace is normalized.
    # Everything else keeps its original casing: threat_category feeds the
    # conflict grouping key, and silently folding case there would merge
    # groups the caller never asked to merge.
    source = source_raw.lower()
    if source not in config.KNOWN_SOURCES:
        reasons.append(f"unknown source {source_raw!r}")
        source = source_raw  # store what was actually sent, not a guess

    confidence = payload.get("confidence_score")
    if confidence is None:
        reasons.append("missing confidence_score")
    elif isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        # bool is a subclass of int -- exclude it explicitly.
        reasons.append(
            f"confidence_score must be a number, got {type(confidence).__name__}"
        )
        confidence = None
    elif not (config.CONFIDENCE_MIN <= confidence <= config.CONFIDENCE_MAX):
        reasons.append(
            f"confidence_score {confidence} is outside "
            f"[{config.CONFIDENCE_MIN}, {config.CONFIDENCE_MAX}]"
        )
        confidence = None
    else:
        confidence = float(confidence)

    event_type = payload.get("event_type")
    if isinstance(event_type, str):
        event_type = event_type.strip() or None
        if event_type and len(event_type) > MAX_LENGTHS["event_type"]:
            raise EventRejected(
                f"field 'event_type' is {len(event_type)} characters, "
                f"limit is {MAX_LENGTHS['event_type']}",
                "event_type",
            )
    else:
        event_type = None

    return NormalizedEvent(
        event_id=event_id,
        source=source,
        timestamp=timestamp,
        endpoint_id=endpoint_id,
        threat_category=threat_category,
        confidence_score=confidence,
        event_type=event_type,
        evidence=payload.get("evidence"),
        status=config.STATUS_MALFORMED if reasons else config.STATUS_OK,
        malformed_reason="; ".join(reasons) if reasons else None,
    )
