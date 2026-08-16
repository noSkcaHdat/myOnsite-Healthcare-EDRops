# EDR Threat Reconciliation Engine

A deterministic FastAPI service that ingests normalized telemetry from
CrowdStrike, SentinelOne, Microsoft Defender, and Carbon Black; correlates
events in MySQL; and produces one explainable, replayable assessment for each
multi-source conflict.

## Architecture and decision rules

`POST /events` and `POST /replay` share the same validation,
`process_event()`, conflict grouping, and reconciliation path. Events,
conflicts, memberships, current decisions, and append-only decision revisions
are stored in MySQL. `GET /conflicts/{id}/audit` assembles the current decision
and its evidence into the public audit trace.

- Events group by `(endpoint_id, threat_category)` in a deterministic,
  half-open 10-minute window anchored to the earliest event:
  `[window_start, window_start + 10 minutes)`.
- A conflict needs at least two valid events from distinct EDR sources.
- Resolution records four ordered rules: temporal consistency, highest
  confidence, exact-tie precedence
  (`defender > sentinelone > carbonblack > crowdstrike`), then advisory
  historical context.
- Conflict IDs derive from endpoint, category, and window start. Decision
  hashes derive from the chosen assessment and sorted event IDs. A revision is
  appended only when that hash changes.
- A late earlier event can re-anchor a window. The replacement trace retains
  the old ID in `superseded_conflict_id` (and the lossless
  `superseded_conflict_ids` array).

The detailed locked behavior and resolved specification ambiguities are in
[`CLAUDE.md`](CLAUDE.md).

## Prerequisites and setup

- Python 3.11 or newer
- A reachable MySQL 8 instance (the reference deployment uses Aiven MySQL
  8.4 with TLS)
- The Aiven CA certificate for that service

```bash
git clone https://github.com/noSkcaHdat/myOnsite-Healthcare-EDRops.git
cd myOnsite-Healthcare-EDRops
python -m venv .venv

# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Create a project-root `.env` without committing it:

```dotenv
DB_HOST=<mysql-hostname>
DB_PORT=<mysql-port>
DB_NAME=defaultdb
DB_USER=<mysql-user>
DB_PASSWORD=<mysql-password>
DB_SSL_CA=./ca.pem

# Optional overrides
EDR_LOG_DIR=./logs
EDR_AUDIT_DIR=./audit_output
```

For Aiven, copy the service CA downloaded from the Aiven console to
`./ca.pem`, use the service overview's host, port, database, user, and password,
and keep TLS enabled through `DB_SSL_CA`. Startup connects to MySQL and applies
the idempotent [`schema.sql`](schema.sql); the schema is compatible with
Aiven's `sql_require_primary_key=ON`. Both `.env` and PEM files are ignored by
the supplied `.gitignore` and must never be committed.

Start the API from the repository root:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Check that startup and the database-backed lifespan succeeded:

```bash
curl -s http://127.0.0.1:8000/health
```

## API

| Endpoint | Behavior |
|---|---|
| `POST /events` | Ingest one event; `200` accepted, `400` rejected, `409` duplicate ID |
| `POST /replay` | Replay `{"event_list": [...]}`; returns one `processed` or `already_processed` result per input |
| `GET /conflicts` | Defaults to `status=pending`; accepts `pending`, `resolved`, or `all` |
| `GET /conflicts/{id}/audit` | Return the decision trace and revision history; `404` if no decision exists |

Ingest one event:

```bash
curl -s -X POST http://127.0.0.1:8000/events \
  -H 'Content-Type: application/json' \
  -d '{"event_id":"readme-demo-cs","source":"crowdstrike","timestamp":"2026-08-16T05:00:00Z","endpoint_id":"readme-endpoint","threat_category":"ransomware","confidence_score":0.82,"event_type":"detection","evidence":{"indicator":"demo.exe"}}'
```

Replay a batch through the same ingestion path:

```bash
curl -s -X POST http://127.0.0.1:8000/replay \
  -H 'Content-Type: application/json' \
  -d '{"event_list":[{"event_id":"readme-demo-def","source":"defender","timestamp":"2026-08-16T05:02:00Z","endpoint_id":"readme-endpoint","threat_category":"ransomware","confidence_score":0.82,"event_type":"detection","evidence":{"indicator":"demo.exe"}}]}'
```

List and audit conflicts:

```bash
curl -s 'http://127.0.0.1:8000/conflicts'
curl -s 'http://127.0.0.1:8000/conflicts?status=resolved'
curl -s 'http://127.0.0.1:8000/conflicts?status=all'
curl -s 'http://127.0.0.1:8000/conflicts/<conflict_id>/audit'
```

An audit response contains `decision_trace` and ordered `revision_history`.
The trace includes `rule_trace`, `decision_hash`, `revision`, `reasoning`, the
live `evidence_list`, and any supersession breadcrumb. Canonical audit data
lives in the MySQL `decisions`, `decision_revisions`, and related evidence
tables and is read through the audit endpoint. To retain a portable output
file, redirect that endpoint into the ignored `audit_output/` directory:

```bash
mkdir -p audit_output
curl -s 'http://127.0.0.1:8000/conflicts/<conflict_id>/audit' \
  > audit_output/<conflict_id>.json
```

Rejected input that cannot safely be stored is appended to
`logs/rejected_events.log`. Accepted-but-malformed events stay in MySQL with a
reason and are excluded from conflict resolution.

## Fixtures and verification

The five plain-JSON scenarios in [`fixtures/`](fixtures/) cover a duplicate
ID, an exact-confidence precedence tie, out-of-order arrival, late-event
re-anchoring, and a clean single-source non-conflict. With the server running:

```bash
python scripts/run_fixtures.py
```

The dependency-free runner uses `/events` to verify the duplicate `409`, then
uses `/replay` for batch behavior. It prints `PASS`/`FAIL` per scenario and
exits nonzero if any expectation fails. Point it at another server with
`--base-url` or `EDR_BASE_URL`:

```bash
python scripts/run_fixtures.py --base-url http://127.0.0.1:8000
```

Run it twice to exercise idempotency: first-run replay results are `processed`;
subsequent results are `already_processed`. For a resolved conflict, fetch the
audit before and after the second run and confirm both `decision_hash` and
`revision` are unchanged. Identical event sets reproduce the same conflict ID,
winner, hash, reasoning, and rule trace.

## Known limitations

- A same-hash reconciliation does not change the decision or revision, but it
  refreshes the conflict's status and `updated_at` timestamp.
- If a malformed event attaches after a same-hash no-op, the live
  `evidence_list` can include it while the stored evidence-weighting
  `rule_trace.excluded` detail remains stale until a real decision revision.
- Historical state is deliberately advisory in this MVP and never overrides
  the confidence/precedence winner.

## Constraint compliance

The implementation uses Python, FastAPI, REST, SQL, MySQL, and local JSON
fixtures only. It uses no Kafka, Redis, Elasticsearch, distributed system,
real-time streaming layer, ML/LLM model, or required external integration.
