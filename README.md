# Aegis-SIEM

An active-defense SIEM with a built-in compliance engine, built as an MCA minor project at Tezpur University.

It collects security events from Linux machines (an eBPF exec probe and an SSH auth-log tailer), detects brute-force attacks with a Redis sliding window, maps each incident to its compliance control (MITRE T1110 → NIST SP 800-53 AC-7), automatically blocks the attacker at the firewall after a whitelist check, seals all events into a SHA-256 hash chain so tampering can be proven, and shows everything on a live dashboard with a verified evidence export.

```
edge agents                 API (FastAPI)                 background                       storage
───────────                 ─────────────                 ──────────                       ───────
eBPF exec probe ─┐          token check (401)
auth-log tailer ─┼─ JSON ─► validate + UTC (422) ─► Redis queue ─► Celery worker ──────────► PostgreSQL
                 │          event_id, reply 202                     │ store (repeat-safe)    events, incidents,
                 │                                                  │ sliding window (Redis) hash blocks
                 │                                                  │ debounce → incident
                 │                                                  │ GRC map T1110 → AC-7
Action Agent ◄───┼──────────── soar_commands (Pub/Sub) ◄───────────┘
 whitelist, ufw  │                                                  Celery beat: seal events
 report ─────────┴─► /remediation                                   into a hash block every 5 min
Dashboard ◄─ WebSocket /ws/alerts ◄─ Redis 'alerts'
```

## Requirements covered (SRS v1.1)

| Area | IDs | How |
|---|---|---|
| Ingestion | REQ-1.1, REQ-1.2, REQ-1.3, SEC-1, DATA-1, SCAL-3 | eBPF probe on `sched:sched_process_exec` (BCC), auth-log tailer, bearer-token API, every timestamp normalized to UTC |
| Correlation | REQ-2.1, REQ-2.2, SCAL-2, PERF-2 | Redis sorted-set sliding window in one pipeline, TTL on every key, `SET NX EX` cooldown |
| Response (SOAR) | REQ-3.1, REQ-3.2, REQ-3.3, SEC-2, SEC-3, PERF-3 | `soar_commands` Pub/Sub, Action Agent with hardcoded whitelist, `ufw` via an argument list (no shell) |
| Compliance | REQ-4.1 | `rule_control_map`: T1110 → NIST SP 800-53 AC-7 |
| Evidence | REQ-5.1, REQ-5.2, REQ-5.3, DATA-2, SCAL-4 | Crash-safe Celery storage (`acks_late`), 5-minute batch hash chain, `/verify`, async connection pool |
| Dashboard | REQ-6.1, REQ-6.2 | Next.js (React) app: live WebSocket feed, risk heat map, threshold editor, CSV export grouped by control (chain verified first) |
| Performance | PERF-1, SCAL-1 | Timing middleware (`/api/v1/metrics`) and a Locust load test |

Known limitations are listed honestly in `KNOWN_GAPS.md`.

## Run it (Ubuntu 26.04, Python 3.14, Docker)

```bash
git clone git@github.com:Prinkal37/aegis-siem.git && cd aegis-siem
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env                     # then set real values:
#   POSTGRES_PASSWORD=$(openssl rand -hex 24)   INGEST_TOKEN=$(openssl rand -hex 32)

docker compose up -d --wait              # PostgreSQL 17 + Redis 7, bound to 127.0.0.1
export PGPASSWORD=$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2)
psql -h 127.0.0.1 -U aegis -d aegis -f db/schema.sql

# token file the edge agents read
sudo mkdir -p /etc/aegis && grep '^INGEST_TOKEN=' .env | cut -d= -f2 | sudo tee /etc/aegis/agent.token >/dev/null
sudo chown root:adm /etc/aegis/agent.token && sudo chmod 640 /etc/aegis/agent.token
```

Then one terminal each (all in the venv, from the project root):

| Process | Command |
|---|---|
| Worker | `celery -A workers.celery_app worker --loglevel=info` |
| Sealing schedule | `celery -A workers.celery_app beat --loglevel=info` |
| API | `fastapi dev app/main.py` |
| Action Agent (dry-run) | `python -m agents.action_agent` |
| Auth-log tailer | `python -m agents.auth_tailer` |
| eBPF probe | `sudo /usr/bin/python3 -m agents.ebpf_probe` |

Dashboard: open `http://127.0.0.1:8000/dashboard` and enter the token.

The dashboard is a Next.js (React) app in `frontend/`. Its static export is already committed in
`app/static/dashboard/`, so running it needs no Node.js. To change the UI (Node 20+):
```bash
cd frontend && npm install && npm run export    # rebuilds app/static/dashboard
```

## Demo

**Brute force → incident → response.** With `openssh-server` and `sshpass` installed:
```bash
for i in $(seq 1 5); do sshpass -p wrong ssh -o StrictHostKeyChecking=no -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 fakeuser@127.0.0.1 true 2>/dev/null; done
```
The dashboard shows a T1110 / AC-7 incident live; the Action Agent records `skipped (whitelisted)`, because 127.0.0.1 is on its whitelist. An outside IP gets a dry-run block (`would run sudo -n ufw insert 1 deny from <ip>`).

**Tamper evidence.** Click *Seal now*, then edit a sealed row by hand:
```bash
psql -h 127.0.0.1 -U aegis -d aegis -c "UPDATE event SET outcome='success' WHERE event_id=(SELECT event_id FROM event WHERE block_id IS NOT NULL LIMIT 1);"
```
*Verify chain* now names the broken block, and *Export evidence* is refused (HTTP 409).

## Tests and measurements

```bash
python -m pytest -v                       # unit tests (also run by GitHub Actions on every push)
python -m scripts.bench_window            # PERF-2: sliding-window check latency
bash scripts/ebpf_selftest.sh             # eBPF probe end to end
pip install locust && AEGIS_TOKEN=$(grep '^INGEST_TOKEN=' .env | cut -d= -f2) \
  locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 --headless -u 200 -r 50 -t 2m   # SCAL-1
```

## Project layout

| Path | What it is |
|---|---|
| `app/` | FastAPI: ingest, alerts, remediation, verify, seal, rules, export, WebSocket feed; serves the dashboard |
| `frontend/` | Next.js (React) dashboard source: `app/page.jsx`, `components/`, `lib/` (API calls, live-feed hook) |
| `workers/` | Celery app and tasks: storage, correlation, incidents, SOAR publish, hash-chain sealing |
| `rules/` | Pure logic: sliding window, hash chain |
| `agents/` | Edge agents: eBPF probe, auth-log tailer, Action Agent, shared sender and parser |
| `db/schema.sql` | 11 tables from the ER diagram, plus the GRC seed |
| `tests/`, `loadtest/`, `scripts/` | pytest suites, Locust load test, benchmarks and self-tests |
