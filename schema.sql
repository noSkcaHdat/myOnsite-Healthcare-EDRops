-- =====================================================================
-- EDR Threat Reconciliation Engine
-- MySQL schema (PRD deliverable)
-- =====================================================================
-- This is the single source of truth for the schema. The application
-- executes this exact file at startup via db.init_schema(); there is no
-- second dialect to keep in sync.
--
-- IDEMPOTENT BY DESIGN: every statement is CREATE TABLE IF NOT EXISTS,
-- so this file is safe to run on every boot against a populated
-- database. It contains no DROP statements -- destructive rebuild lives
-- in scripts/reset_db.py, deliberately kept out of the startup path.
--
-- No CREATE DATABASE / USE here: the target schema is selected by the
-- connection (DB_NAME in .env), so the same file works against any
-- database name without editing.
--
-- Tables are declared parent-first (events, conflicts, then the tables
-- that reference them) so the foreign keys resolve on a clean create.
--
-- Column naming note: the API field `timestamp` is stored as
-- `event_timestamp` to keep it unambiguous against `received_at`
-- (arrival time). `event_timestamp` is the indexed field the PRD
-- requires; `received_at` is never an input to any decision.
--
-- All DATETIME values are stored normalized to UTC.
-- =====================================================================


-- ---------------------------------------------------------------------
-- events
-- ---------------------------------------------------------------------
-- Every accepted event, normalized into the unified schema.
--
-- status:
--   'ok'        -> fully valid, participates in conflict detection
--                  and reconciliation
--   'malformed' -> unknown `source` or missing/invalid
--                  `confidence_score`. Stored and auditable, but
--                  excluded from BOTH conflict detection and
--                  reconciliation scoring.
--
-- Events missing an identifying field (event_id, source, timestamp,
-- endpoint_id, threat_category) or carrying a bad/future timestamp are
-- rejected with HTTP 400 and never reach this table -- there is no safe
-- key to store them under. They are written to the rejection log
-- instead.
--
-- `source` is VARCHAR, deliberately not ENUM: unknown sources are
-- accepted and stored with status='malformed'.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS events (
  event_id          VARCHAR(128)  NOT NULL,
  source            VARCHAR(64)   NOT NULL,
  event_timestamp   DATETIME(6)   NOT NULL,
  received_at       DATETIME(6)   NOT NULL,
  endpoint_id       VARCHAR(128)  NOT NULL,
  threat_category   VARCHAR(128)  NOT NULL,
  confidence_score  DOUBLE            NULL,
  event_type        VARCHAR(64)       NULL,
  evidence_json     TEXT              NULL,
  status            VARCHAR(16)   NOT NULL DEFAULT 'ok',
  malformed_reason  TEXT              NULL,
  ingest_mode       VARCHAR(16)   NOT NULL DEFAULT 'live',
  PRIMARY KEY (event_id),
  KEY idx_events_timestamp (event_timestamp),
  KEY idx_events_group (endpoint_id, threat_category, event_timestamp),
  KEY idx_events_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- ---------------------------------------------------------------------
-- conflicts
-- ---------------------------------------------------------------------
-- One row per (endpoint_id, threat_category, window_start) group that
-- reached >= 2 distinct 'ok' sources.
--
-- Windowing is ANCHORED, not truly sliding:
--     [window_start, window_start + 10 minutes)
-- where window_start is the event_timestamp of the event that opened
-- the window. An event joins this conflict when its own timestamp falls
-- inside that half-open range -- a pure function of event content, never
-- of arrival order. That is what makes replay reproduce the same
-- grouping.
--
-- conflict_id = sha256(endpoint_id | threat_category | window_start)
--               truncated to 16 hex chars. Content-addressed, not
--               autoincrement, so a fresh process replaying the same
--               events reproduces identical IDs.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS conflicts (
  conflict_id                 CHAR(16)      NOT NULL,
  endpoint_id                 VARCHAR(128)  NOT NULL,
  threat_category             VARCHAR(128)  NOT NULL,
  window_start                DATETIME(6)   NOT NULL,
  window_end                  DATETIME(6)   NOT NULL,
  conflict_resolution_status  VARCHAR(16)   NOT NULL DEFAULT 'pending',
  -- Breadcrumb for a re-anchor. When a late event whose timestamp precedes
  -- an existing window forces a regroup, the superseded conflict row is
  -- deleted and the FK cascade takes its decisions with it. These two
  -- columns record what was replaced so the loss is visible in the audit
  -- trail rather than silent. JSON array of ids; NULL when nothing was
  -- superseded.
  superseded_conflict_ids     TEXT              NULL,
  supersede_note              TEXT              NULL,
  created_at                  DATETIME(6)   NOT NULL,
  updated_at                  DATETIME(6)   NOT NULL,
  PRIMARY KEY (conflict_id),
  KEY idx_conflicts_group (endpoint_id, threat_category, window_start),
  KEY idx_conflicts_status (conflict_resolution_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- ---------------------------------------------------------------------
-- conflict_events
-- ---------------------------------------------------------------------
-- Link table: which events are attached to which conflict.
--
-- Deliberately a pure link table with no denormalized copy of the
-- event's confidence/status. The audit trail's `evidence_list` is built
-- by joining conflict_events -> events AT QUERY TIME, so a late event's
-- evidence shows up in the revised trace automatically instead of being
-- frozen at first-resolution time.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS conflict_events (
  conflict_id  CHAR(16)     NOT NULL,
  event_id     VARCHAR(128) NOT NULL,
  attached_at  DATETIME(6)  NOT NULL,
  PRIMARY KEY (conflict_id, event_id),
  KEY idx_ce_event (event_id),
  CONSTRAINT fk_ce_conflict FOREIGN KEY (conflict_id)
    REFERENCES conflicts (conflict_id) ON DELETE CASCADE,
  CONSTRAINT fk_ce_event FOREIGN KEY (event_id)
    REFERENCES events (event_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- ---------------------------------------------------------------------
-- decisions
-- ---------------------------------------------------------------------
-- The CURRENT threat assessment for a conflict; exactly one row per
-- conflict, replaced in place by an upsert on every re-resolution.
--
-- Resolution is recompute-don't-patch: each pass re-derives the verdict
-- from the full current event set, never as a diff against the previous
-- decision. A late event simply triggers another pass, bumping
-- `revision` and producing a new `decision_hash`.
--
-- decision_hash = sha256 over canonical JSON of
--   (conflict_id, final_threat_category, final_confidence_score,
--    resolved_by_source, sorted event_ids)
-- Wall-clock fields (resolved_at, received_at) are deliberately NOT in
-- the hash -- it must be stable across runs. This is the determinism
-- proof: replay everything into a fresh database and diff the hashes.
--
-- considered_event_ids is the sorted JSON array that fed the hash,
-- stored so the hash can be re-derived and challenged offline.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decisions (
  conflict_id             CHAR(16)      NOT NULL,
  revision                INT           NOT NULL DEFAULT 1,
  final_threat_category   VARCHAR(128)  NOT NULL,
  final_confidence_score  DOUBLE        NOT NULL,
  resolved_by_source      VARCHAR(64)   NOT NULL,
  reasoning               TEXT          NOT NULL,
  rule_trace_json         TEXT          NOT NULL,
  considered_event_ids    TEXT          NOT NULL,
  decision_hash           CHAR(64)      NOT NULL,
  resolved_at             DATETIME(6)   NOT NULL,
  PRIMARY KEY (conflict_id),
  KEY idx_decisions_hash (decision_hash),
  CONSTRAINT fk_d_conflict FOREIGN KEY (conflict_id)
    REFERENCES conflicts (conflict_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- ---------------------------------------------------------------------
-- decision_revisions
-- ---------------------------------------------------------------------
-- Append-only history of every decision pass, including superseded
-- ones. `decisions` holds revision N; this holds 1..N.
--
-- Supports the auditability requirement: shows that a late event flipped
-- an earlier verdict, and preserves the exact rule_trace that produced
-- each superseded decision.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decision_revisions (
  conflict_id             CHAR(16)      NOT NULL,
  revision                INT           NOT NULL,
  final_threat_category   VARCHAR(128)  NOT NULL,
  final_confidence_score  DOUBLE        NOT NULL,
  resolved_by_source      VARCHAR(64)   NOT NULL,
  reasoning               TEXT          NOT NULL,
  rule_trace_json         TEXT          NOT NULL,
  considered_event_ids    TEXT          NOT NULL,
  decision_hash           CHAR(64)      NOT NULL,
  resolved_at             DATETIME(6)   NOT NULL,
  PRIMARY KEY (conflict_id, revision),
  KEY idx_dr_hash (decision_hash),
  CONSTRAINT fk_dr_conflict FOREIGN KEY (conflict_id)
    REFERENCES conflicts (conflict_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
