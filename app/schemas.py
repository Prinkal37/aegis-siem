'''
    This schema.py file is a ideal body that the model checks the input data from the logs against.
    and it formats the incoming data into one common format for example time input comming from different time zone would be converted to a single UTC timezone
    ydantic raises a ValidationError and FastAPI returns the 422 for missing or bad values
    its basically a check for the incoming data before moving forward 
'''

from pydantic import BaseModel, IPvAnyAddress, Field, field_validator, AwareDatetime
from datetime import datetime, timezone

class SecurityEvent(BaseModel):

    timestamp: AwareDatetime               # Must become UTC (piece 3 handles this)
    source: str = Field(min_length=1)      # e.g. "auth_log", "ebpf"
    host: str = Field(min_length=1)        # Which machine sent it
    user: str|None = None                  # Optional
    source_ip: IPvAnyAddress | None = None # Pydantic rejects a malformed IP at ingest, so a payload like 1.1.1.1; rm -rf / never gets anywhere near the block command. That’s defense in depth on top of SEC-2.
    event_type: str = Field(min_length=1)  # e.g. "ssh_login"
    outcome: str = Field(min_length=1)     # e.g. "failure", "success"
    raw: dict                              # The original record, kept for evidence
    
    @field_validator('timestamp', mode='after')
    @classmethod
    def convert_to_utc(cls,v:datetime) -> datetime:
        return v.astimezone(timezone.utc)
                        

