"""Timestamp parsing and normalization.

Invariant: timestamps are tz-aware UTC in memory, naive UTC on disk.
MySQL DATETIME(6) cannot carry an offset, so a value read back from the
database arrives naive and must have UTC re-attached before it is compared
against anything. `parse_ts` is the single place that happens.
"""

from datetime import datetime, timedelta, timezone

from app import config

UTC = timezone.utc


def now_utc() -> datetime:
    """Current time as a tz-aware UTC datetime."""
    return datetime.now(UTC)


def parse_ts(value: str | datetime) -> datetime:
    """Normalize a timestamp to a tz-aware UTC datetime.

    Accepts both the ISO-8601 strings that arrive over the API and the
    datetime objects MySQL hands back when a DATETIME(6) column is read,
    so callers never have to know which side a timestamp came from.

    DESIGN DECISION: a naive timestamp (no UTC offset) is treated as UTC.
    Reading it as server-local would let the same event resolve differently
    depending on which machine replayed it, which breaks determinism;
    rejecting it would make acceptance depend on whether a given EDR
    happens to emit an offset rather than on the event itself.
    """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("timestamp is empty")
        # fromisoformat handles 'Z' on 3.11+, but normalize it anyway so
        # behaviour does not depend on the interpreter version.
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"not a valid ISO-8601 timestamp: {value!r}") from exc
    else:
        raise TypeError(f"unsupported timestamp type: {type(value).__name__}")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)  # naive -> attach UTC (see above)
    return dt.astimezone(UTC)  # aware -> convert to UTC


def to_mysql(value: str | datetime) -> datetime:
    """Naive UTC datetime, ready for a DATETIME(6) column."""
    return parse_ts(value).replace(tzinfo=None)


def to_iso(value: str | datetime) -> str:
    """Canonical ISO-8601 UTC string, always carrying an explicit +00:00."""
    return parse_ts(value).isoformat()


def is_future(value: str | datetime, tolerance_minutes: int | None = None) -> bool:
    """True if the timestamp is further ahead than the allowed tolerance."""
    tolerance = (
        config.FUTURE_TOLERANCE_MINUTES
        if tolerance_minutes is None
        else tolerance_minutes
    )
    return parse_ts(value) > now_utc() + timedelta(minutes=tolerance)
