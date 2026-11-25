"""SOAR Action Agent (DFD 5.0): runs on the edge machine and blocks attackers at its firewall.

Listens on the Redis channel 'soar_commands'. For each block command it:
  1. validates the target is a real IP address          (defense in depth against injection)
  2. checks it against a HARDCODED whitelist             (SEC-3: never lock out our own admins)
  3. blocks it with ufw, passing an argument LIST        (SEC-2 / REQ-3.2: no shell, no injection)
  4. reports blocked / skipped / failed to the API       (stored in remediation_action)

Starts in DRY-RUN mode: it logs the exact command it would run instead of running it.
Run from the project root (in the venv):   python -m agents.action_agent
Real blocking:                             AEGIS_DRY_RUN=0 python -m agents.action_agent
  (needs a sudoers rule letting this user run ufw without a password; see the README / KNOWN_GAPS)
"""
import ipaddress
import json
import os
import subprocess
from datetime import datetime, timezone

import redis

from agents.sender import load_token, send_event

REDIS_URL = os.environ.get("AEGIS_REDIS_URL", "redis://127.0.0.1:6379/0")
REPORT_URL = "http://127.0.0.1:8000/api/v1/remediation"
CHANNEL = "soar_commands"
DRY_RUN = os.environ.get("AEGIS_DRY_RUN", "1") != "0"

# SEC-3: hardcoded on purpose. If this list lived in the database or Redis, an attacker who reached
# either one could whitelist themselves, or remove the admins and make the SIEM block its own team.
WHITELIST = [
    ipaddress.ip_network("127.0.0.0/8"),     # this machine (loopback)
    ipaddress.ip_network("::1/128"),         # this machine (IPv6 loopback)
    # add the admin workstation / VM host IPs here BEFORE turning dry-run off
]


def is_whitelisted(ip) -> bool:
    return any(ip in net for net in WHITELIST)


def block_command(ip) -> list[str]:
    # Each piece is a separate list item. subprocess passes them straight to ufw as separate
    # arguments; no shell ever sees them, so ';', '&&' or '$(...)' are just characters, never commands.
    return ["sudo", "-n", "ufw", "insert", "1", "deny", "from", str(ip)]


def act(target: str, dry_run: bool = DRY_RUN) -> tuple[str, str]:
    """Decide and act on one target. Returns (result, detail); result is blocked / skipped / failed."""
    try:
        ip = ipaddress.ip_address(target)               # "1.1.1.1; rm -rf /" raises ValueError here
    except ValueError:
        return "failed", "invalid IP, refused"
    if is_whitelisted(ip):
        return "skipped", "whitelisted"
    cmd = block_command(ip)
    if dry_run:
        return "skipped", "dry run: would run " + " ".join(cmd)
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10)   # never shell=True
    except (OSError, subprocess.TimeoutExpired) as e:
        return "failed", f"could not run ufw: {e}"
    if done.returncode != 0:
        return "failed", (done.stderr or done.stdout).strip()[:200]
    return "blocked", (done.stdout or "ok").strip()[:200]


def handle(message: dict, token: str) -> None:
    target = str(message.get("target_ip", ""))
    result, detail = act(target)
    acted_at = datetime.now(timezone.utc)
    print(f"incident {message.get('incident_id')} target={target!r} -> {result} ({detail})", flush=True)
    if detail == "invalid IP, refused":
        return                                           # can't be stored in an INET column; logged above
    report = {
        "incident_id": message["incident_id"],
        "target_ip": target,
        "result": result,
        "detail": detail,
        "detected_at": message["detected_at"],
        "acted_at": acted_at.isoformat(),
    }
    send_event(report, token, url=REPORT_URL)


def main():
    token = load_token()
    r = redis.Redis.from_url(REDIS_URL)
    sub = r.pubsub()
    sub.subscribe(CHANNEL)
    mode = "DRY RUN (logs only)" if DRY_RUN else "LIVE (will run ufw)"
    print(f"Aegis Action Agent listening on '{CHANNEL}' - {mode}. Ctrl-C to stop.", flush=True)
    try:
        for msg in sub.listen():
            if msg["type"] != "message":                 # skip the 'subscribe' confirmation
                continue
            try:
                handle(json.loads(msg["data"]), token)
            except (ValueError, KeyError) as e:          # bad JSON or missing fields: log, keep running
                print(f"bad command ignored: {e}", flush=True)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
