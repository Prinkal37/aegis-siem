from fastapi import FastAPI
from app.schemas import SecurityEvent

app = FastAPI()

@app.get("/health")
async def health_check():
    return {"status":"ok"}

# this route will be available to all the agents that will collect the logs and it will be sent over to this fastapi route in return it will validate and normalize the data it got and it fails by having the required data empty or bad data 
@app.post("/api/v1/ingest",status_code=202)
async def log_ingestion(event:SecurityEvent):
    return {
                "status": "Accepted",
                "event": event
            }
