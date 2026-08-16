"""MySQL access layer (PyMySQL over TLS).

Connection settings come from .env via app.config. The password is never
logged; connection errors from PyMySQL carry user/host only.

The public interface is unchanged from the SQLite implementation --
`connection()`, `init_schema()`, `reset_database()` -- so callers keep the
same shape:

    with db.connection() as conn:
        rows = conn.execute("SELECT ... WHERE x = %s", (val,)).fetchall()

Connections are reused per thread. A fresh connect to Aiven costs ~134ms
(TLS handshake dominates), which would put a multi-query ingest near half a
second; reuse takes that to a few milliseconds. See `connection()` for the
liveness and re-entrancy rules.
"""

import threading
import time
from contextlib import contextmanager

import pymysql
from pymysql.cursors import DictCursor

from app import config

# Reuse connections per thread. FastAPI runs sync endpoints in a threadpool,
# and a PyMySQL connection is not safe to share across threads.
_local = threading.local()

# Only ping when the connection has been sitting idle. A ping is a full
# round trip, so doing it on every call would give back much of the win.
PING_AFTER_IDLE_SECONDS = 30.0


def _connect_kwargs(database: str | None = None) -> dict:
    """Build PyMySQL connect kwargs.

    Uses the flat `ssl_ca=` kwarg, NOT `ssl={"ca": ...}`. PyMySQL's
    __init__ does:

        if ssl_ca or ... or ssl_verify_cert or ssl_verify_identity:
            ssl = {"ca": ssl_ca, ...}

    so passing a truthy verify flag replaces any `ssl` dict with one built
    from `ssl_ca`. Supplying the CA only inside the dict silently drops it
    and leaves no trust anchor -- the handshake then fails with
    "self-signed certificate in certificate chain".
    """
    return {
        "host": config.DB_HOST,
        "port": config.DB_PORT,
        "user": config.DB_USER,
        "password": config.DB_PASSWORD,
        "database": database or config.DB_NAME,
        "ssl_ca": str(config.DB_SSL_CA),
        "ssl_verify_cert": True,
        "ssl_verify_identity": True,
        "charset": "utf8mb4",
        "cursorclass": DictCursor,
        "autocommit": False,
        "connect_timeout": 10,
    }


def _split_statements(script: str) -> list[str]:
    """Split a multi-statement SQL script on top-level semicolons.

    PyMySQL executes one statement per call (CLIENT.MULTI_STATEMENTS is
    off), so schema.sql has to be split before it can be run.

    Semicolons inside quoted strings, backtick identifiers, `--` line
    comments and /* */ blocks are not treated as separators. Backslash
    escapes inside string literals are not handled -- the DDL contains
    none, and adding one would be the time to switch to a real parser.
    """
    statements: list[str] = []
    buf: list[str] = []
    in_single = in_double = in_backtick = False
    i, n = 0, len(script)

    while i < n:
        ch = script[i]
        nxt = script[i + 1] if i + 1 < n else ""

        if not (in_single or in_double or in_backtick):
            if ch == "-" and nxt == "-":
                j = script.find("\n", i)
                i = n if j == -1 else j + 1
                continue
            if ch == "/" and nxt == "*":
                j = script.find("*/", i + 2)
                i = n if j == -1 else j + 2
                continue
            if ch == ";":
                stmt = "".join(buf).strip()
                if stmt:
                    statements.append(stmt)
                buf = []
                i += 1
                continue

        if ch == "'" and not (in_double or in_backtick):
            in_single = not in_single
        elif ch == '"' and not (in_single or in_backtick):
            in_double = not in_double
        elif ch == "`" and not (in_single or in_double):
            in_backtick = not in_backtick

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


class Connection:
    """Thin wrapper giving a PyMySQL connection a `.execute()` convenience.

    PyMySQL exposes execution on cursors only. Wrapping it keeps call sites
    identical in shape to the previous sqlite3 code and avoids scattering
    `with conn.cursor() as cur` boilerplate through every query.

    Placeholders are PyMySQL-native `%s`, not sqlite3's `?`.

    Cursors opened by execute() are tracked and released at the end of each
    `connection()` block, not at connection close -- these objects now
    outlive individual requests, so per-close cleanup would leak.
    """

    def __init__(self, raw: pymysql.connections.Connection):
        self._raw = raw
        self._cursors: list = []

    @property
    def raw(self) -> pymysql.connections.Connection:
        return self._raw

    def execute(self, sql: str, params=None):
        cur = self._raw.cursor()
        self._cursors.append(cur)
        cur.execute(sql, params or ())
        return cur

    def executemany(self, sql: str, seq_of_params):
        cur = self._raw.cursor()
        self._cursors.append(cur)
        cur.executemany(sql, seq_of_params)
        return cur

    def executescript(self, script: str) -> int:
        """Run every statement in a multi-statement script. Returns the count."""
        cur = self._raw.cursor()
        self._cursors.append(cur)
        statements = _split_statements(script)
        for stmt in statements:
            cur.execute(stmt)
        return len(statements)

    def release_cursors(self) -> None:
        """Close every cursor opened since the last release."""
        for cur in self._cursors:
            try:
                cur.close()
            except Exception:
                pass
        self._cursors.clear()

    def commit(self) -> None:
        self._raw.commit()

    def rollback(self) -> None:
        self._raw.rollback()

    def close(self) -> None:
        self.release_cursors()
        try:
            self._raw.close()
        except Exception:
            pass


def _cache() -> dict:
    cache = getattr(_local, "conns", None)
    if cache is None:
        cache = _local.conns = {}
    return cache


def _evict(key: str) -> None:
    """Discard a thread's cached connection so the next call reconnects."""
    entry = _cache().pop(key, None)
    if entry is not None:
        entry[0].close()


def _acquire(database: str | None) -> Connection:
    """Return this thread's connection for `database`, reconnecting if stale."""
    key = database or config.DB_NAME
    cache = _cache()
    now = time.monotonic()
    entry = cache.get(key)

    if entry is not None:
        conn, last_used = entry
        if not conn.raw.open:
            # Socket already closed (dropped by the server, or by us on a
            # failed commit). Cheaper to detect than to wait for the ping.
            _evict(key)
            entry = None
        elif now - last_used > PING_AFTER_IDLE_SECONDS:
            try:
                # reconnect=True revives a socket dropped by Aiven's idle timeout
                conn.raw.ping(reconnect=True)
            except Exception:
                _evict(key)
                entry = None
        if entry is not None:
            cache[key] = (conn, now)
            return conn

    conn = Connection(pymysql.connect(**_connect_kwargs(database)))
    cache[key] = (conn, now)
    return conn


@contextmanager
def connection(database: str | None = None):
    """Yield this thread's Connection, committing on success.

    Re-entrant: a nested `connection()` on the same thread yields the same
    object and defers commit/rollback to the outermost block, so an inner
    block cannot commit a partially-written outer transaction.
    """
    key = database or config.DB_NAME
    depth = getattr(_local, "depth", 0)
    conn = _acquire(database)
    _local.depth = depth + 1
    try:
        yield conn
        if depth == 0:
            conn.commit()
    except Exception:
        if depth == 0:
            try:
                conn.rollback()
            except Exception:
                # The socket is gone, so the rollback is moot -- the server
                # discards the transaction anyway. Swallow it rather than let
                # it mask the real error, and drop the dead connection so the
                # next call on this thread reconnects instead of inheriting it.
                _evict(key)
                conn = None
        raise
    finally:
        _local.depth = depth
        if depth == 0 and conn is not None:
            conn.release_cursors()
            _cache()[key] = (conn, time.monotonic())


def close_thread_connections() -> None:
    """Close every connection held by the calling thread."""
    cache = _cache()
    for conn, _ in cache.values():
        conn.close()
    cache.clear()


def init_schema(database: str | None = None) -> int:
    """Create tables/indexes from schema.sql. Safe to call on every startup.

    schema.sql is the single source of truth and is idempotent by
    construction (CREATE TABLE IF NOT EXISTS, no DROP statements), so this
    is a no-op against an already-provisioned database.
    """
    ddl = config.SCHEMA_SQL_PATH.read_text(encoding="utf-8")
    with connection(database) as conn:
        return conn.executescript(ddl)


def reset_database(database: str | None = None) -> None:
    """Drop every table and rebuild from schema.sql. DESTRUCTIVE.

    Deliberately kept out of the startup path -- only tests and
    scripts/reset_db.py call this.
    """
    with connection(database) as conn:
        conn.execute("SET FOREIGN_KEY_CHECKS = 0")
        for table in (
            "decision_revisions",
            "decisions",
            "conflict_events",
            "conflicts",
            "events",
        ):
            conn.execute(f"DROP TABLE IF EXISTS {table}")
        conn.execute("SET FOREIGN_KEY_CHECKS = 1")
    init_schema(database)
