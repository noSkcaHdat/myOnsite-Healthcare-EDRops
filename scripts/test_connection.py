"""Standalone MySQL connectivity check.

Proves, in order, that:
  1. .env resolved into usable settings (password shown only as a length)
  2. the CA bundle is a valid PEM that loads into an SSL context
  3. the Aiven host:port is reachable over TCP
  4. PyMySQL can complete a TLS handshake, authenticate, and SELECT 1

Run:  python scripts/test_connection.py
Exits 0 on success, non-zero on the first failing stage.

The password is never printed, logged, or included in error output.
"""

import socket
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pymysql

from app import config

TIMEOUT = 10


def stage(number: int, title: str) -> None:
    print(f"\n[{number}] {title}")


def main() -> int:
    print("=" * 62)
    print("MySQL connection check")
    print("=" * 62)

    # --- 1. settings -----------------------------------------------------
    stage(1, "Resolved settings")
    for key, value in config.safe_summary().items():
        print(f"      {key:<18} {value}")

    missing = config.missing_settings()
    if missing:
        print(f"\n  FAIL: required setting(s) empty in .env: {', '.join(missing)}")
        print("        Populate them and re-run. Nothing was sent to the server.")
        return 2

    # --- 2. CA bundle ----------------------------------------------------
    stage(2, "CA bundle")
    if not config.DB_SSL_CA.is_file():
        print(f"      FAIL: CA file not found at {config.DB_SSL_CA}")
        return 3
    try:
        ctx = ssl.create_default_context(cafile=str(config.DB_SSL_CA))
        loaded = len(ctx.get_ca_certs())
    except ssl.SSLError as exc:
        print(f"      FAIL: not a valid PEM bundle: {exc}")
        return 3
    print(f"      OK: {config.DB_SSL_CA.name} parsed, {loaded} CA cert(s) loaded")

    # --- 3. TCP reachability --------------------------------------------
    # MySQL negotiates TLS after a plaintext greeting, so this stage is a
    # plain TCP probe; TLS is exercised by PyMySQL in stage 4.
    stage(3, "TCP reachability")
    try:
        with socket.create_connection(
            (config.DB_HOST, config.DB_PORT), timeout=TIMEOUT
        ):
            pass
    except OSError as exc:
        print(f"      FAIL: cannot reach {config.DB_HOST}:{config.DB_PORT} -- {exc}")
        return 4
    print(f"      OK: {config.DB_HOST}:{config.DB_PORT} accepting connections")

    # --- 4. TLS handshake + auth + query ---------------------------------
    stage(4, "TLS handshake, authentication, SELECT 1")
    try:
        # Use the flat ssl_ca= kwarg, never ssl={"ca": ...} alongside the
        # verify flags. PyMySQL's __init__ does:
        #     if ssl_ca or ... or ssl_verify_cert or ssl_verify_identity:
        #         ssl = {"ca": ssl_ca, ...}
        # so passing a truthy verify flag REPLACES an ssl dict with one
        # built from ssl_ca -- silently dropping the CA if it was only
        # supplied inside the dict, leaving no trust anchor.
        conn = pymysql.connect(
            host=config.DB_HOST,
            port=config.DB_PORT,
            user=config.DB_USER,
            password=config.DB_PASSWORD,
            database=config.DB_NAME,
            ssl_ca=str(config.DB_SSL_CA),
            ssl_verify_cert=True,
            ssl_verify_identity=True,
            connect_timeout=TIMEOUT,
        )
    except pymysql.MySQLError as exc:
        # PyMySQL error text carries user/host, never the password.
        print(f"      FAIL: {type(exc).__name__}: {exc}")
        return 5

    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            one = cur.fetchone()[0]
            cur.execute("SELECT VERSION(), DATABASE(), CURRENT_USER()")
            version, database, current_user = cur.fetchone()
            cur.execute("SHOW STATUS LIKE 'Ssl_cipher'")
            cipher = cur.fetchone()[1]
    finally:
        conn.close()

    print(f"      OK: SELECT 1 returned {one}")
    print(f"      server version   {version}")
    print(f"      database         {database}")
    print(f"      connected as     {current_user}")
    print(f"      TLS cipher       {cipher or '(none -- NOT encrypted)'}")

    if not cipher:
        print("\n  FAIL: connection is not encrypted despite ssl config")
        return 6

    print("\n" + "=" * 62)
    print("SUCCESS: authenticated over TLS and query round-tripped")
    print("=" * 62)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
