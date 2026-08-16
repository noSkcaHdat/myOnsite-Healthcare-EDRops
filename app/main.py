"""FastAPI application: EDR Threat Reconciliation Engine.

Endpoints (see hackathon-playbook.md section 5 for the locked contract):
    POST /events                    ingest one event
    POST /replay                    re-process a batch idempotently
    GET  /conflicts                 list conflicts
    GET  /conflicts/{id}/audit      full decision trace

Implemented so far: POST /events and the Phase 5 conflict/audit reads.
"""

import json
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app import audit, config, db, ingest, replay, timeutil, validation


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_schema()
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    yield
    db.close_thread_connections()


app = FastAPI(
    title="EDR Threat Reconciliation Engine",
    version="0.1.0",
    description=(
        "Deterministic, replayable arbiter for conflicting threat telemetry "
        "from CrowdStrike, SentinelOne, Microsoft Defender and Carbon Black."
    ),
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": app.version}


@app.post("/events")
async def ingest_event(request: Request):
    """Ingest one EDR event.

    200 accepted (status 'ok' or 'malformed') | 400 rejected | 409 duplicate.

    The body is parsed by hand rather than through a Pydantic model so the
    contract's 400 is returned directly; a declared model would surface
    FastAPI's own 422 instead.
    """
    body = await request.body()
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        reason = f"body is not valid JSON: {exc}"
        ingest.log_rejection(body[:2000].decode("utf-8", "replace"), reason)
        return JSONResponse(
            status_code=400, content={"status": "rejected", "error": reason, "field": None}
        )

    try:
        event = validation.validate_event(payload)
    except validation.EventRejected as exc:
        ingest.log_rejection(payload, exc.reason, exc.field)
        return JSONResponse(
            status_code=400,
            content={"status": "rejected", "error": exc.reason, "field": exc.field},
        )

    try:
        conflict_id = await run_in_threadpool(ingest.process_event, event)
    except ingest.DuplicateEvent as exc:
        return JSONResponse(
            status_code=409,
            content={
                "status": "duplicate",
                "event_id": exc.event_id,
                "error": str(exc),
            },
        )

    return {
        "status": "accepted",
        "event_id": event.event_id,
        "event_status": event.status,
        "malformed_reason": event.malformed_reason,
        "normalized_timestamp": timeutil.to_iso(event.timestamp),
        "conflict_id": conflict_id,
    }


@app.post("/replay")
async def replay_events(request: Request):
    """Replay an event batch through the ordinary ingestion path."""
    body = await request.body()
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        reason = f"body is not valid JSON: {exc}"
        ingest.log_rejection(body[:2000].decode("utf-8", "replace"), reason)
        return JSONResponse(
            status_code=400,
            content={"status": "rejected", "error": reason, "field": None},
        )

    if not isinstance(payload, dict) or not isinstance(payload.get("event_list"), list):
        reason = "body must be an object containing an event_list array"
        ingest.log_rejection(payload, reason, "event_list")
        return JSONResponse(
            status_code=400,
            content={"status": "rejected", "error": reason, "field": "event_list"},
        )

    normalized = []
    for index, item in enumerate(payload["event_list"]):
        try:
            normalized.append(validation.validate_event(item))
        except validation.EventRejected as exc:
            ingest.log_rejection(item, exc.reason, exc.field)
            return JSONResponse(
                status_code=400,
                content={
                    "status": "rejected",
                    "error": exc.reason,
                    "field": exc.field,
                    "event_index": index,
                },
            )

    results = await run_in_threadpool(replay.replay_events, normalized)
    return {"results": results}


@app.get("/conflicts")
def list_conflicts(
    status: str = Query(
        default="pending",
        pattern="^(all|pending|resolved)$",
        description="Filter by conflict_resolution_status.",
    ),
) -> dict:
    """List conflicts, newest window first.

    The locked API contract defaults to unresolved (`pending`) conflicts;
    callers can explicitly request resolved conflicts or both states.
    """
    return {"conflicts": audit.list_conflicts(status)}


@app.get("/conflicts/{conflict_id}/audit")
def get_conflict_audit(conflict_id: str) -> dict:
    """Return the current full decision trace plus ordered revision history."""
    try:
        return audit.build_decision_audit(conflict_id)
    except audit.ConflictNotFound as exc:
        raise HTTPException(status_code=404, detail="conflict not found") from exc
    except audit.ConflictUnresolved as exc:
        raise HTTPException(
            status_code=404,
            detail="conflict is unresolved; no decision trace exists",
        ) from exc
