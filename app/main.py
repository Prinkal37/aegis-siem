import secrets
import uuid
from fastapi import FastAPI, Depends, HTTPException
from app.schemas import SecurityEvent
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings

app = FastAPI()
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
    return {
        "status": "accepted",
        "event_id": event_id,    # ← and send it back here
        "event": event,
    }