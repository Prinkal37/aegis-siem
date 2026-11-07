'''
    This schema.py file is a ideal body that the model checks the input data from the logs against.
    and it formats the incoming data into one common format for example time input comming from different time zone would be converted to a single UTC timezone
    pydantic raises a value error 422 for missing value or bad data input values 
    its basically a check for the incoming data before moving forward 
'''

from pydantic import BaseModel, IPvAnyAddress
from datetime import datetime

class SecurityEvent(BaseModel):

    timestamp: datetime                    # Must become UTC (piece 3 handles this)
    source: str                            # e.g. "auth_log", "ebpf"
    host: str                              # Which machine sent it
    user: str|None = None                  # Optional
    source_ip: IPvAnyAddress | None = None # Pydantic rejects a malformed IP at ingest, so a payload like 1.1.1.1; rm -rf / never gets anywhere near the block command. That’s defense in depth on top of SEC-2.
    event_type: str                        # e.g. "ssh_login"
    outcome: str                           # e.g. "failure", "success"
    raw: dict                              # The original record, kept for evidence

