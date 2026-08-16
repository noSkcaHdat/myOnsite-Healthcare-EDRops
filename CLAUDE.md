# EDR Threat Reconciliation Engine — build context

4-hour onsite hackathon build. Constraints: Python, FastAPI/Flask, MySQL,
JS, Bash, GCP only. No Kafka/Redis/Elasticsearch, no ML/LLM, no real
streaming. Full spec is in prd.md.

## Locked design decisions — do not re-derive these, just implement them

**DB**: Run against the provisioned Aiven MySQL 8.4 instance. Connection
settings come from the gitignored project-root `.env`; TLS uses the gitignored
`ca.pem`. `app/config.py` resolves the configured CA path relative to the
project root so launching from another cwd cannot break certificate loading.
`schema.sql` is both the MySQL deliverable and the idempotent DDL executed at
application startup. This supersedes the earlier SQLite-first plan.

**Windowing**: PRD says "10-minute sliding window," which is ambiguous
and not replay-safe if implemented as a true re-centering window. Anchor
each conflict's window to the timestamp of the event that opens it:
`[first_event.timestamp, first_event.timestamp + 10min)`. Any later event
for the same `(endpoint_id, threat_category)` whose own timestamp falls
in that range joins the same conflict — a function of event content, not
arrival order.

Windows are **recomputed from the full event set** on every ingest, not
extended incrementally: sort the group's `ok` events by timestamp and
greedily anchor from the earliest not-yet-covered one. Incremental
anchoring is arrival-order dependent — if two sources land in a later
sub-window before an earlier event arrives, they form a conflict the
earlier event can no longer join, so the same events submitted in a
different order group differently (verified: fully-reversed arrival
split one conflict into two). Recomputing is the same
recompute-don't-patch rule already used for resolution, applied to
grouping. Accepted consequence: a late event whose timestamp precedes
an existing window re-anchors it, so the superseded `conflict_id` is
deleted and replaced. Both ids are content-addressed, so both are
reproducible.

**Superseded-conflict audit loss** (accepted tradeoff, not an oversight):
deleting a superseded conflict cascades through the FKs and removes its
`decisions` and `decision_revisions` rows. Full audit retention
(`status='superseded'` + `superseded_by` pointer + migrating decision
history) was judged disproportionate for a rare edge case. Instead the
loss is made *visible* rather than silent: the surviving conflict records
`superseded_conflict_ids` (JSON array) and a `supersede_note` saying what
was replaced and that its decision history is unrecoverable. A re-anchor
can be many-to-many — one new earliest event can cascade and shift
several windows — so each superseded conflict is attributed to the new
window containing its old `window_start`. Defensible line for the demo:
nothing unrecoverable is lost in substance, because the new decision is
recomputed from the full event set and its id is reproducible; what is
lost is the prior *chain*, and the trail says so explicitly.

**Conflict IDs**: `sha256(endpoint_id | threat_category | window_start)`,
not autoincrement. Same events in any order/process → same conflict_id.
This is what makes replay reproduce identical IDs, not just similar
decisions.

**Resolution order** (apply in this sequence, log each step to a
structured `rule_trace`, not just a prose reasoning string):
1. Temporal consistency — sort events by their own timestamp
2. Evidence weighting — highest `confidence_score` wins
3. Source precedence tiebreak (exact ties only): defender > sentinelone
   > carbonblack > crowdstrike
4. Historical state — look up endpoint's last resolved decision, record
   escalation context in the trace. MVP: advisory only, does not
   override the confidence/precedence winner.

**Recompute, don't patch**: every resolution re-derives the decision
from the FULL current event set attached to the conflict. A late event
just triggers a re-run (bump `revision`, new `decision_hash`) — this is
what makes "late event resolves an earlier conflict" safe without
special-casing it.

**Malformed vs. rejected** (PRD is self-contradictory here — this is the
resolution): missing identifying fields (event_id, source, timestamp,
endpoint_id, threat_category) or bad/future timestamp → 400, don't
store. Unknown source or missing/invalid confidence_score → accept,
store with status=malformed, exclude from reconciliation. Missing
`evidence` or `event_type` → accept, store as NULL, status stays `ok`
and the event still takes part in reconciliation: neither field is a
reconciliation input (weighting reads `confidence_score`, precedence
reads `source`), so excluding an event for thin evidence would let EDR
verbosity decide outcomes instead of EDR confidence.

**Naive timestamps = UTC**: an event timestamp carrying no UTC offset is
interpreted as UTC — not server-local, and not rejected. Server-local
would let the same event resolve differently depending on which machine
replayed it, which breaks determinism. Rejecting it would make
acceptance depend on whether a given EDR happens to emit an offset
rather than on the event itself. Consequence to state out loud: MySQL
`DATETIME(6)` stores no offset, so every timestamp read back from the DB
is naive and gets UTC re-attached by the same rule. Single
implementation: `app/timeutil.parse_ts`, which takes both ISO strings
and datetime objects.

**Decision hash**: sha256 over canonical JSON of
(conflict_id, final_threat_category, final_confidence_score,
resolved_by_source, sorted event_ids). Store it on every decision. Used
to prove determinism: replay everything, diff hashes, they must match.

**Known limitation — hash-match timestamp**: same-hash recomputation leaves
the decision, hash, revision, and `decision_revisions` unchanged but refreshes
the conflict status and `updated_at` timestamp.

## Phase 5 API/audit decisions

**Conflict listing**: `GET /conflicts` defaults to `status=pending`, matching
the PRD's unresolved-conflicts wording. It accepts only
`pending|resolved|all`. Results are deterministically ordered by descending
window start then conflict id. Every MySQL datetime is emitted as explicit
UTC, and stored breadcrumb JSON is emitted as an array rather than a JSON
string.

**Audit response**: `GET /conflicts/{id}/audit` returns
`{"decision_trace": ..., "revision_history": [...]}`. The current trace
contains conflict/window metadata, revision, decision hash, both
`resolved_by_source` (the implementation term) and `chosen_source` (the PRD
term), reasoning, all four rule steps, considered event ids, and a live
`evidence_list`. Each evidence item's `evidence_summary` is the decoded stored
JSON object; there is no invented or lossy summarization rule. Revision
history is ordered oldest-first and retains each revision's stored trace.
Unknown and known-but-unresolved conflicts both return 404, with distinct
messages.

**Supersession breadcrumb shape**: the lossless canonical API field is
`superseded_conflict_ids` because regrouping can supersede more than one
conflict. For literal compatibility with the handoff's singular spelling,
`superseded_conflict_id` is also emitted when and only when the list contains
exactly one id. When an already-superseding conflict is re-anchored again, its
full prior breadcrumb chain is carried into the new conflict.

**Known limitation — late malformed audit attachment**: after a same-hash
no-op, live `evidence_list` can include a newly attached malformed event while
the stored `rule_trace.evidence_weighting.excluded` list remains stale.

## Priority order if time runs short

Never cut: rule_trace / audit trail (graded hardest — called out twice
in the PRD). Cut in this order if behind: (1) GET /conflicts listing,
(2) formal pytest suite in favor of a CLI runner over the 5 fixtures,
(3) the historical-state rule's escalation detail.

## Required fixtures (5)

Duplicate event_id · conflicting alerts w/ precedence tiebreak ·
out-of-order arrival · late event revising an already-resolved conflict
(two-phase: resolve, then submit one more event with an earlier
timestamp and higher confidence) · single-source event that should NOT
open a conflict.
