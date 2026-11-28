'''
    This schema.py file is a ideal body that the model checks the input data from the logs against.
    and it formats the incoming data into one common format for example time input comming from different time zone would be converted to a single UTC timezone
    ydantic raises a ValidationError and FastAPI returns the 422 for missing or bad values
    its basically a check for the incoming data before moving forward 
'''

from typing import Literal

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


class RemediationReport(BaseModel):
    """What the Action Agent reports back after acting on a block command (stored in remediation_action)."""
    incident_id: int = Field(gt=0)
    target_ip: IPvAnyAddress
    result: Literal["blocked", "skipped", "failed"]   # same three values the database CHECK allows
    detail: str = ""                                  # e.g. "whitelisted", "dry run", or ufw's error text
    detected_at: AwareDatetime                        # when the worker raised the incident
    acted_at: AwareDatetime                           # when the agent finished acting


class RuleUpdate(BaseModel):
    """Threshold editor input. Bounds stop nonsense values (0 or a window of a year) from disabling detection."""
    max_count: int = Field(gt=0, le=1000)
    window_secs: int = Field(gt=0, le=86_400)
