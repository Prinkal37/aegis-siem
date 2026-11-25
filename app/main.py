import secrets
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, Query
from psycopg_pool import AsyncConnectionPool
from app.schemas import RemediationReport, SecurityEvent
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings
from workers.tasks import process_event

# SCAL-4: one shared pool of async Postgres connections for the API (opened at startup, closed at shutdown)
pool = AsyncConnectionPool(settings.database_url, open=False, min_size=1, max_size=10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await pool.open()
    yield
    await pool.close()


app = FastAPI(lifespan=lifespan)
bearer_scheme = HTTPBearer(auto_error=False)

def verify_token(auth: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    if auth is None:
        raise HTTPException(status_code=401,detail="Missing token", headers={"WWW-Authenticate": "Bearer"})
    
    if not secrets.compare_digest(settings.ingest_token, auth.credentials):
        raise HTTPException(status_code=401, detail="Invalid token", headers={"WWW-Authenticate": "Bearer"})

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
                      (SELECT count(*) FROM incident_event ie WHERE ie.incident_id = i.incident_id) AS event_count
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
         "threat_id": threat, "controls": controls, "event_count": n}
        for iid, ip, status, created, threat, controls, n in rows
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
    return {"action_id": action_id, "result": report.result, "block_ms": round(block_ms, 1)}
