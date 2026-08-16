"""Locked configuration constants.

Every value here is fixed by CLAUDE.md / prd.md. They live in one module
so the reconciliation rules never hardcode a magic number inline.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load .env from the project root by explicit path. Never rely on
# load_dotenv()'s cwd-walking default -- the process may be launched from
# anywhere (systemd, a test runner, a different drive) and silently picking
# up no .env would leave the DB config half-populated.
load_dotenv(PROJECT_ROOT / ".env")


def _resolve_under_root(raw: str) -> Path:
    """Resolve a configured path to an absolute one anchored at the project root.

    Values like './ca.pem' or 'certs/ca.pem' are relative to the repo, not to
    whatever cwd the process happens to start in. Absolute values pass through.
    """
    candidate = Path(raw.strip())
    if candidate.is_absolute():
        return candidate.resolve()
    return (PROJECT_ROOT / candidate).resolve()


# --- MySQL connection ----------------------------------------------------
# Sourced from .env. DB_PASSWORD is never logged, echoed, or included in any
# error message, repr, or commit -- see safe_summary() below.
DB_HOST = os.environ.get("DB_HOST", "")
DB_PORT = int(os.environ.get("DB_PORT") or 3306)
DB_NAME = os.environ.get("DB_NAME", "")
DB_USER = os.environ.get("DB_USER", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")

# Aiven requires TLS with its CA bundle. Absolute path, cwd-independent.
DB_SSL_CA = _resolve_under_root(os.environ.get("DB_SSL_CA") or "ca.pem")

# schema.sql is the single source of truth for DDL (MySQL syntax).
SCHEMA_SQL_PATH = PROJECT_ROOT / "schema.sql"


def safe_summary() -> dict:
    """Connection settings with the password reduced to a length indicator.

    Use this for any diagnostic output. Never print DB_PASSWORD directly.
    """
    return {
        "DB_HOST": DB_HOST,
        "DB_PORT": DB_PORT,
        "DB_NAME": DB_NAME,
        "DB_USER": DB_USER,
        "DB_PASSWORD": f"<redacted, {len(DB_PASSWORD)} chars>",
        "DB_SSL_CA": str(DB_SSL_CA),
        "DB_SSL_CA_exists": DB_SSL_CA.is_file(),
    }


def missing_settings() -> list[str]:
    """Names of required connection settings that are absent or empty."""
    required = {
        "DB_HOST": DB_HOST,
        "DB_NAME": DB_NAME,
        "DB_USER": DB_USER,
        "DB_PASSWORD": DB_PASSWORD,
    }
    return [name for name, value in required.items() if not value]

# Rejected (HTTP 400) events are logged here rather than stored -- there is
# no safe primary key to store them under.
LOG_DIR = Path(os.environ.get("EDR_LOG_DIR", PROJECT_ROOT / "logs"))
REJECTED_LOG_PATH = LOG_DIR / "rejected_events.log"

# Where dumped decision traces land.
AUDIT_OUTPUT_DIR = Path(os.environ.get("EDR_AUDIT_DIR", PROJECT_ROOT / "audit_output"))

# --- windowing -----------------------------------------------------------
# Anchored window: [first_event.timestamp, first_event.timestamp + 10min)
WINDOW_MINUTES = 10

# A conflict requires >= 2 events from DISTINCT sources. Only status='ok'
# events count toward this threshold.
MIN_DISTINCT_SOURCES = 2

# --- ingestion validation ------------------------------------------------
# Reject timestamps more than this far in the future.
FUTURE_TOLERANCE_MINUTES = 60

# Missing any of these -> HTTP 400, not stored. Nothing else is fatal.
IDENTIFYING_FIELDS = (
    "event_id",
    "source",
    "timestamp",
    "endpoint_id",
    "threat_category",
)

# --- reconciliation ------------------------------------------------------
# Rule 3 tiebreak, highest precedence first. Fires only on an EXACT
# confidence_score tie.
SOURCE_PRECEDENCE = ("defender", "sentinelone", "carbonblack", "crowdstrike")
KNOWN_SOURCES = frozenset(SOURCE_PRECEDENCE)

# Confidence scores must fall in this inclusive range to be usable.
CONFIDENCE_MIN = 0.0
CONFIDENCE_MAX = 1.0

# --- identifiers ---------------------------------------------------------
# conflict_id = sha256(endpoint_id | threat_category | window_start)[:16]
CONFLICT_ID_LENGTH = 16
CONFLICT_ID_SEPARATOR = "|"

# --- event status values -------------------------------------------------
STATUS_OK = "ok"
STATUS_MALFORMED = "malformed"

# --- conflict status values ----------------------------------------------
CONFLICT_PENDING = "pending"
CONFLICT_RESOLVED = "resolved"
