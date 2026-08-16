# Real-Time Endpoint Threat Reconciliation Engine with Temporal Evidence Resolution

# Real-Time Endpoint Threat Reconciliation Engine with Temporal Evidence Resolution

Title:
Real-Time Endpoint Threat Reconciliation Engine with Temporal Evidence Resolution

Background:
Enterprise environments use multiple EDR platforms (CrowdStrike, SentinelOne, Microsoft Defender, and Carbon Black) to monitor endpoint behavior and detect threats. Each platform generates independent telemetry streams with varying schema formats, event timestamps, and confidence levels. Due to differences in detection logic, sensor placement, and data processing pipelines, conflicting threat alerts may arise for the same malicious activity across platforms. For example, one EDR may flag a suspicious process execution while another detects the same process as benign due to differing behavioral baselines or delayed correlation. These discrepancies create confusion for incident responders and risk delayed remediation.  

Your candidate has deep experience managing multi-EDR environments and building AI-powered tools for threat detection and data analysis. They have also developed systems that reconstruct endpoint state from telemetry and built tools to trace financial fraud through data trails. This problem requires combining those skills to build a real-time reconciliation engine that resolves conflicting EDR alerts using evidence from multiple sources, temporal reasoning, and deterministic decision-making.

Problem Statement:
Build a real-time endpoint threat reconciliation engine that ingests event streams from four enterprise EDR platforms, correlates conflicting alerts about the same endpoint activity, and produces a single, auditable, and explainable threat assessment per incident. The system must resolve conflicts deterministically based on evidence quality, event ordering, and historical context, while maintaining idempotency and replayability.

Scope:
The system must process real-time and historical EDR events from four platforms, detect conflicts in threat assessments, and produce a unified decision with an audit trail. It must support replay of events to reproduce decisions and handle edge cases like duplicate, out-of-order, or conflicting evidence. The output must be a deterministic, explainable threat assessment per incident.

MVP Scope:
The MVP must include the following components:  
1. **Event Ingestion & Normalization Layer** — Accept event payloads from four EDRs via a REST API, normalize them into a unified schema, and store them in a MySQL database with timestamps, source, and confidence.  
2. **Temporal Conflict Resolver** — Detect and resolve conflicts between threat alerts for the same endpoint activity based on:  
   - Event ordering and timestamp consistency (including timezone handling)  
   - Evidence reliability (e.g., source confidence scores, detection method)  
   - Historical state (e.g., whether the endpoint was previously flagged)  
3. **Reconciliation Engine** — Apply a deterministic resolution strategy to produce a single threat assessment per incident, including:  
   - Deterministic tie-breaking (e.g., prefer Microsoft Defender over CrowdStrike if confidence scores are equal)  
   - Handling of conflicting evidence (e.g., one EDR flags malware, another flags benign)  
   - Outputting an audit trail of all evidence considered  
4. **Replay & Idempotency Support** — Support replay of events to reproduce decisions and ensure identical inputs produce identical outputs.

Advanced/Bonus Scope:
No additional advanced or bonus scope is required for the MVP.

Functional Requirements:
- **Event Ingestion**: Accept POST /events with JSON body containing:  
  - `event_id` (string)  
  - `source` (enum: crowdstrike, sentinelone, defender, carbonblack)  
  - `timestamp` (ISO 8601 format)  
  - `endpoint_id` (string)  
  - `threat_category` (string)  
  - `confidence_score` (float, 0.0–1.0)  
  - `evidence` (JSON object with fields like `process_name`, `command_line`, `parent_process`, `hash`)  
  - `event_type` (enum: process_start, file_write, network_connect, etc.)  
  - Accept malformed events (e.g., missing fields) and log them without failing.  
  - Reject events with invalid timestamps (e.g., future dates > 1 hour from now).  
  - Store all events in MySQL with `event_id` as primary key and `timestamp` as indexed field.  

- **Conflict Detection**:  
  - Group events by `endpoint_id` and `threat_category` within a 10-minute sliding window.  
  - Detect conflicts when ≥2 events from different sources exist for the same `endpoint_id` and `threat_category` within the same window.  
  - Flag conflicts with a `conflict_id` and `conflict_resolution_status` (pending, resolved).  

- **Reconciliation Logic**:  
  - For each conflict, evaluate:  
    1. **Temporal Consistency**: Ensure events are in order; reject or flag out-of-order events.  
    2. **Evidence Weighting**: Use `confidence_score` as primary factor.  
    3. **Source Precedence**: Define a fixed precedence order: defender > sentinelone > carbonblack > crowdstrike.  
    4. **Historical State**: Check if endpoint was previously flagged; prefer new or escalated alerts.  
  - Output a single `threat_assessment` per conflict with:  
    - `final_threat_category`  
    - `final_confidence_score`  
    - `resolved_by_source`  
    - `reasoning` (text explaining why this source was chosen)  

- **Audit Trail**:  
  - Store all evidence considered in `conflict_id` → `evidence_list` table with:  
    - `event_id`  
    - `source`  
    - `confidence_score`  
    - `evidence_summary`  
  - Generate a `decision_trace` JSON output for each conflict with:  
    - `conflict_id`  
    - `resolved_at`  
    - `final_threat_category`  
    - `final_confidence_score`  
    - `chosen_source`  
    - `reasoning`  
    - `evidence_list`  

- **Replay & Idempotency**:  
  - Support POST /replay with JSON body:  
    - `event_list` (array of event objects)  
  - Re-process events and output same decision as if ingested live.  
  - If event already processed, return 200 with `status: already_processed` and `decision_trace`.  

- **API**:  
  - POST /events → 200 on success, 400 on malformed input, 409 on duplicate `event_id`  
  - POST /replay → 200 on replay success, 400 on malformed input  
  - GET /conflicts → list all unresolved conflicts  
  - GET /conflicts/{conflict_id}/audit → get decision trace

Non-Functional Requirements:
- **Determinism**: Identical input → identical output (same decision, same audit trace).  
- **Idempotency**: Replaying the same event twice must not create duplicate decisions.  
- **Auditability**: All decisions must include a trace of evidence and reasoning.  
- **Performance**: Process 1000 events/sec on a single-threaded Python FastAPI server with 16GB RAM.  
- **Replayability**: Support replay of events from any time in the past.  
- **Error Handling**: Log malformed events without crashing.

Constraints:
- Use only Python, FastAPI, Flask, REST API, Google Cloud Platform, SQL (MySQL), JavaScript, Bash.  
- Do not use Kafka, Redis, Elasticsearch, or distributed systems.  
- Do not use ML/LLM models.  
- Do not require external integrations beyond local file handling.  
- Use local files or fixtures for test data.  
- Do not use real-time streaming (e.g., Kafka).

Deliverables:
1. Submission — Public GitHub repository URL (required).  
2. Repository contents —  
   - Backend code (FastAPI or Flask) handling /events and /replay  
   - Sample fixture files (JSON) with ≥5 interacting edge cases  
   - MySQL schema (SQL file)  
   - Audit/decision-trace output files  
   - CLI script to replay events  
3. Test Suite — Automated tests covering:  
   - Duplicate events (same event_id)  
   - Conflicting alerts from multiple sources  
   - Out-of-order events  
   - Historical replay of resolved conflicts  
   - Late events resolving earlier conflicts  
4. Documentation — README with clone → setup → run → test instructions, including how to run fixtures and replay, where audit outputs live, and how to verify deterministic behavior.
