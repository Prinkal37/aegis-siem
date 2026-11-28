import csv
import io
import json
import secrets
import statistics
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import redis.asyncio as aioredis
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import RedirectResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from psycopg_pool import AsyncConnectionPool

from app.config import settings
from app.schemas import RemediationReport, RuleUpdate, SecurityEvent
from rules.hash_chain import EVENTS_SQL_ORDER, SEALED_COLUMNS, verify_blocks
from workers.tasks import ALERTS_CHANNEL, process_event, seal_events

# SCAL-4: one shared pool of async Postgres connections for the API (opened at startup, closed at shutdown)
pool = AsyncConnectionPool(settings.database_url, open=False, min_size=1, max_size=10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await pool.open()
    app.state.redis = aioredis.from_url(settings.redis_url)   # for the live alert feed (REQ-6.1)
    yield
    await app.state.redis.aclose()
    await pool.close()


app = FastAPI(lifespan=lifespan)
bearer_scheme = HTTPBearer(auto_error=False)

def token_ok(token: str) -> bool:
    # compare bytes so any input (even non-ASCII) is compared in constant time instead of raising
    return secrets.compare_digest(settings.ingest_token.encode(), token.encode())


def verify_token(auth: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    if auth is None:
        raise HTTPException(status_code=401,detail="Missing token", headers={"WWW-Authenticate": "Bearer"})
    
    if not token_ok(auth.credentials):
        raise HTTPException(status_code=401, detail="Invalid token", headers={"WWW-Authenticate": "Bearer"})


# PERF-1: measure how long the API takes to answer each ingest request (server side), keep the last 10,000.
# Each uvicorn worker process keeps its own numbers; GET /api/v1/metrics reports this process's.
INGEST_MS: deque = deque(maxlen=10_000)


@app.middleware("http")
async def time_requests(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    ms = (time.perf_counter() - start) * 1000
    if request.url.path == "/api/v1/ingest" and request.method == "POST":
        INGEST_MS.append(ms)
    response.headers["X-Process-Time-ms"] = f"{ms:.2f}"
    return response

@app.get("/health")
async def health_check():
    return {"status":"ok"}

# this route will be available to all the agents that will collect the logs and it will be sent over to this fastapi route in return it will validate and normalize the data it got and it fails by having the required data empty or bad data 
@app.post("/api/v1/ingest", status_code=202, dependencies=[Depends(verify_token)])
async def log_ingestion(event: SecurityEvent):
    event_id = uuid.uuid4()         # ← create it here
    process_event.delay(str(event_id), event.model_dump(mode="json"))
    return {"status": "accepted", "event_id": str(event_id)}


# Read-only view of incidents for the dashboard, newest first, with their GRC controls and event count.
@app.get("/api/v1/alerts", dependencies=[Depends(verify_token)])
async def list_alerts(limit: int = Query(50, ge=1, le=500)):
    async with pool.connection() as conn:
        cur = await conn.execute(
            """SELECT i.incident_id, i.source_key, i.status, i.created_at, r.threat_id,
                      COALESCE(array_agg(DISTINCT c.framework || ' ' || c.control_code)
                               FILTER (WHERE c.control_id IS NOT NULL), '{}') AS controls,
                      (SELECT count(*) FROM incident_event ie WHERE ie.incident_id = i.incident_id) AS event_count,
                      (SELECT ra.result FROM remediation_action ra WHERE ra.incident_id = i.incident_id
                       ORDER BY ra.action_id DESC LIMIT 1) AS remediation
               FROM incident i
               JOIN detection_rule r ON r.rule_id = i.rule_id
               LEFT JOIN rule_control_map m ON m.rule_id = i.rule_id
               LEFT JOIN control c ON c.control_id = m.control_id
               GROUP BY i.incident_id, r.threat_id
               ORDER BY i.created_at DESC
               LIMIT %s;""",
            (limit,),
        )
        rows = await cur.fetchall()
    return [
        {"incident_id": iid, "source_ip": ip, "status": status, "created_at": created,
         "threat_id": threat, "controls": controls, "event_count": n, "remediation": remediation}
        for iid, ip, status, created, threat, controls, n, remediation in rows
    ]


# The Action Agent reports what it did. This route writes to Postgres directly (unlike ingest): reports
# are rare (one per incident), and the status must be on record before the dashboard shows it.
@app.post("/api/v1/remediation", status_code=201, dependencies=[Depends(verify_token)])
async def record_remediation(report: RemediationReport):
    async with pool.connection() as conn:
        async with conn.transaction():
            cur = await conn.execute(
                """INSERT INTO remediation_action (incident_id, target_ip, result, detected_at, acted_at)
                   VALUES (%s, %s, %s, %s, %s) RETURNING action_id;""",
                (report.incident_id, str(report.target_ip), report.result,
                 report.detected_at, report.acted_at),
            )
            action_id = (await cur.fetchone())[0]
            if report.result == "blocked":
                await conn.execute(
                    "UPDATE incident SET status = 'remediated' WHERE incident_id = %s;",
                    (report.incident_id,),
                )
    block_ms = (report.acted_at - report.detected_at).total_seconds() * 1000
    redis_client = getattr(app.state, "redis", None)
    if redis_client is not None:
        await redis_client.publish(ALERTS_CHANNEL, json.dumps({
            "type": "remediation", "incident_id": report.incident_id,
            "result": report.result, "block_ms": round(block_ms, 1),
        }))
    return {"action_id": action_id, "result": report.result, "block_ms": round(block_ms, 1)}


# ---------------------------------------------------------------------------------------------
# Hash chain (REQ-5.2, REQ-5.3, DATA-2)

# Seal unsealed events now instead of waiting for the 5-minute schedule (used in the demo).
@app.post("/api/v1/seal", status_code=202, dependencies=[Depends(verify_token)])
async def seal_now():
    task = seal_events.delay()
    return {"status": "queued", "task_id": task.id}


async def check_chain(conn) -> dict:
    """Recompute every sealed block and report the first broken one."""
    cur = await conn.execute(
        "SELECT block_id, prev_hash, block_hash, row_count FROM hash_block ORDER BY block_id;"
    )
    blocks = await cur.fetchall()
    if not blocks:
        return {"ok": True, "blocks_checked": 0, "first_broken_block": None,
                "reason": "no sealed blocks yet", "anchor_hash": None}
    cur = await conn.execute(
        f"SELECT block_id, {', '.join(SEALED_COLUMNS)} FROM event WHERE block_id IS NOT NULL "
        f"ORDER BY block_id, {EVENTS_SQL_ORDER.removeprefix('ORDER BY ')};"
    )
    events_by_block: dict = {}
    for row in await cur.fetchall():
        events_by_block.setdefault(row[0], []).append(row[1:])
    ok, broken, reason = verify_blocks(blocks, events_by_block)
    return {"ok": ok, "blocks_checked": len(blocks), "first_broken_block": broken,
            "reason": reason, "anchor_hash": blocks[-1][2]}


@app.get("/api/v1/verify", dependencies=[Depends(verify_token)])
async def verify_chain():
    async with pool.connection() as conn:
        return await check_chain(conn)


# ---------------------------------------------------------------------------------------------
# Threshold editor (DFD 7.0 -> D6). Workers pick up a change within RULE_TTL (30 s).

@app.get("/api/v1/rules", dependencies=[Depends(verify_token)])
async def list_rules():
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT rule_id, name, threat_id, max_count, window_secs, enabled, updated_at "
            "FROM detection_rule ORDER BY rule_id;"
        )
        rows = await cur.fetchall()
    return [
        {"rule_id": rid, "name": name, "threat_id": threat, "max_count": mc,
         "window_secs": ws, "enabled": en, "updated_at": upd}
        for rid, name, threat, mc, ws, en, upd in rows
    ]


@app.put("/api/v1/rules/{rule_id}", dependencies=[Depends(verify_token)])
async def update_rule(rule_id: int, change: RuleUpdate):
    async with pool.connection() as conn:
        cur = await conn.execute(
            """UPDATE detection_rule SET max_count = %s, window_secs = %s, updated_at = now()
               WHERE rule_id = %s RETURNING rule_id, max_count, window_secs;""",
            (change.max_count, change.window_secs, rule_id),
        )
        row = await cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such rule")
    return {"rule_id": row[0], "max_count": row[1], "window_secs": row[2],
            "note": "workers apply this within 30 seconds"}


# ---------------------------------------------------------------------------------------------
# Evidence export (REQ-6.2): verify the chain FIRST, then CSV grouped by framework control.

@app.get("/api/v1/export.csv", dependencies=[Depends(verify_token)])
async def export_evidence(start: datetime | None = None, end: datetime | None = None):
    async with pool.connection() as conn:
        chain = await check_chain(conn)
        if not chain["ok"]:
            # Refuse: evidence from a tampered store is worthless to an auditor.
            raise HTTPException(status_code=409, detail={"message": "hash chain broken, export refused", **chain})
        cur = await conn.execute(
            """SELECT c.framework, c.control_code, c.title, i.incident_id, i.source_key, r.threat_id,
                      i.status, i.created_at,
                      (SELECT count(*) FROM incident_event ie WHERE ie.incident_id = i.incident_id),
                      (SELECT ra.result FROM remediation_action ra WHERE ra.incident_id = i.incident_id
                       ORDER BY ra.action_id DESC LIMIT 1)
               FROM incident i
               JOIN detection_rule r ON r.rule_id = i.rule_id
               JOIN rule_control_map m ON m.rule_id = i.rule_id
               JOIN control c ON c.control_id = m.control_id
               WHERE (%(start)s::timestamptz IS NULL OR i.created_at >= %(start)s)
                 AND (%(end)s::timestamptz IS NULL OR i.created_at <= %(end)s)
               ORDER BY c.framework, c.control_code, i.created_at;""",
            {"start": start, "end": end},
        )
        rows = await cur.fetchall()
        range_start = start or datetime(1970, 1, 1, tzinfo=timezone.utc)
        range_end = end or datetime.now(timezone.utc)
        await conn.execute(
            """INSERT INTO report_export (range_start, range_end, anchor_hash, chain_verified)
               VALUES (%s, %s, %s, %s);""",
            (range_start, range_end, chain["anchor_hash"], chain["ok"]),
        )

    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["# Aegis-SIEM evidence export"])
    w.writerow(["# generated_at", datetime.now(timezone.utc).isoformat()])
    w.writerow(["# range", range_start.isoformat(), range_end.isoformat()])
    w.writerow(["# hash_chain", "verified", f"{chain['blocks_checked']} blocks", f"anchor {chain['anchor_hash']}"])
    w.writerow([])
    w.writerow(["framework", "control", "control_title", "incident_id", "source_ip", "threat_id",
                "status", "created_at", "event_count", "remediation"])
    for fw, code, title, iid, ip, threat, status, created, n, rem in rows:
        w.writerow([fw, code, title, iid, ip, threat, status, created.isoformat(), n, rem or ""])
    name = f"aegis-evidence-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.csv"
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------------------------------------------------------------------------------------------
# Live feed (REQ-6.1): the worker publishes on Redis 'alerts'; this forwards each message to the browser.
# Browsers can't put an Authorization header on a WebSocket, so the token comes as ?token=... (see KNOWN_GAPS).

@app.websocket("/ws/alerts")
async def alerts_feed(ws: WebSocket, token: str = ""):
    if not token_ok(token):
        await ws.close(code=1008)          # 1008 = policy violation
        return
    await ws.accept()
    pubsub = app.state.redis.pubsub()
    await pubsub.subscribe(ALERTS_CHANNEL)
    try:
        async for message in pubsub.listen():
            if message["type"] == "message":
                await ws.send_text(message["data"].decode())
    except WebSocketDisconnect:
        pass
    finally:
        await pubsub.unsubscribe(ALERTS_CHANNEL)
        await pubsub.aclose()


# ---------------------------------------------------------------------------------------------
# Measurements (PERF-1) and the dashboard page

@app.get("/api/v1/metrics", dependencies=[Depends(verify_token)])
async def metrics():
    data = sorted(INGEST_MS)
    if not data:
        return {"ingest_requests": 0}
    p95 = data[min(len(data) - 1, int(len(data) * 0.95))]
    return {"ingest_requests": len(data), "ingest_p50_ms": round(statistics.median(data), 2),
            "ingest_p95_ms": round(p95, 2), "target_ms": 15}


# The dashboard is a Next.js (React) app in frontend/, exported as static files into app/static/dashboard
# by `npm run export`. The pages hold no data: every data call needs the token.
DASHBOARD_DIR = Path(__file__).parent / "static" / "dashboard"


@app.get("/dashboard", include_in_schema=False)
async def dashboard_root():
    return RedirectResponse("/dashboard/")


if DASHBOARD_DIR.is_dir():                 # skipped in CI/tests if the export was never built
    app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")
