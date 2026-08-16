"""Destructively drop and rebuild the schema. NOT part of the startup path.

schema.sql is idempotent and contains no DROP statements so that startup
can safely re-run it; this script is where the destructive rebuild lives.

Run:  python scripts/reset_db.py --yes
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config, db


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm the drop. Without it, this script does nothing.",
    )
    args = parser.parse_args()

    target = f"{config.DB_USER}@{config.DB_HOST}:{config.DB_PORT}/{config.DB_NAME}"
    if not args.yes:
        print(f"Would DROP and rebuild all 5 tables in {target}")
        print("Re-run with --yes to actually do it.")
        return 1

    print(f"Dropping and rebuilding all 5 tables in {target} ...")
    db.reset_database()
    with db.connection() as conn:
        rows = conn.execute("SHOW TABLES").fetchall()
    names = sorted(next(iter(r.values())) for r in rows)
    print(f"Done. Tables now present: {names}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
