import json
import logging
import time
from datetime import datetime, timezone

import psycopg
import redis
from psycopg.types.json import Jsonb

from app.config import settings
from rules.hash_chain import EVENTS_SQL_ORDER, SEALED_COLUMNS, compute_block_hash, serialize_batch
from rules.sliding_window import check_window
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)

_conn = None
_redis = None
_rule = None
_rule_loaded_at = 0.0
RULE_TTL = 30          # seconds before the cached rule is re-read from Postgres
SOAR_CHANNEL = "soar_commands"   # REQ-3.1: Redis Pub/Sub channel the Action Agent listens on
ALERTS_CHANNEL = "alerts"        # REQ-6.1: the API forwards messages on this channel to the dashboard's WebSocket
SEAL_LOCK_ID = 5201              # Postgres advisory lock: only one sealing job may run at a time
COOLDOWN_SECS = 300    # REQ-2.2: after an incident, ignore further breaches from that IP for 5 minutes


def get_conn():
    global _conn
    if _conn is None or _conn.closed or _conn.broken:
        _conn = psycopg.connect(settings.database_url, autocommit=True)
    return _conn


def get_redis():                                   # one client per worker process, reused
    global _redis
    if _redis is None:
        _redis = redis.Redis.from_url(settings.redis_url)
    return _redis


def get_rule(conn):                                # in-memory cache, refreshed every RULE_TTL seconds
    global _rule, _rule_loaded_at
    now = time.monotonic()
    if _rule is None or now - _rule_loaded_at > RULE_TTL:
        row = conn.execute(
            '''SELECT rule_id, threat_id, max_count, window_secs
               FROM detection_rule
               WHERE name = 'SSH brute force' AND enabled;'''
        ).fetchone()
        if row is None:
            return None
        rule_id, threat_id, max_count, window_secs = row
        _rule = {"rule_id": rule_id, "threat_id": threat_id,
                 "max_count": max_count, "window_secs": window_secs}
        _rule_loaded_at = now
    return _rule


def create_incident(conn, r, rule, ip, window_key):
    """Write one incident, link it to the events in the window, and return (incident_id, controls)."""
    window_ids = [m.decode() for m in r.zrange(window_key, 0, -1)]   # the event_ids that caused the breach
    with conn.transaction():
        incident_id = conn.execute(
            """INSERT INTO incident (rule_id, source_key) VALUES (%s, %s) RETURNING incident_id;""",
            (rule["rule_id"], ip),
        ).fetchone()[0]
        # Link only events that are already committed (another worker may still be storing one).
        conn.execute(
            """INSERT INTO incident_event (incident_id, event_id)
               SELECT %s, e.event_id FROM event e WHERE e.event_id = ANY(%s::uuid[])
               ON CONFLICT DO NOTHING;""",
            (incident_id, window_ids),
        )
    # REQ-4.1: the GRC matrix maps this rule to framework controls (T1110 -> NIST AC-7)
    controls = [f"{fw} {code}" for fw, code in conn.execute(
        """SELECT c.framework, c.control_code
           FROM rule_control_map m JOIN control c ON c.control_id = m.control_id
           WHERE m.rule_id = %s;""",
        (rule["rule_id"],),
    ).fetchall()]
    return incident_id, controls


@celery_app.task(autoretry_for=(psycopg.OperationalError, redis.exceptions.ConnectionError),
                 retry_backoff=True, max_retries=5)
def process_event(event_id: str, event: dict):
    conn = get_conn()
    with conn.transaction():
        source_id = conn.execute(
            '''INSERT INTO log_source (hostname, agent_type)
                VALUES (%s, %s)
                ON CONFLICT (hostname, agent_type) DO UPDATE SET hostname = EXCLUDED.hostname
                RETURNING source_id;''',
            (event["host"], event["source"]),
        ).fetchone()[0]

        conn.execute(
            '''INSERT INTO event (event_id, source_id, event_time, event_type, outcome, username, source_ip, raw)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (event_id) DO NOTHING;''',
            (event_id, source_id, event["timestamp"], event["event_type"],
             event["outcome"], event["user"], event["source_ip"], Jsonb(event["raw"])),
        )
    logger.info("stored event %s from host %s", event_id, event["host"])

    #Correlation: only failed SSH logins that have a source IP go into the window
    if event["event_type"] == "ssh_login" and event["outcome"] == "failure" and event["source_ip"]:
        rule = get_rule(conn)
        if rule is not None:
            score = datetime.fromisoformat(event["timestamp"]).timestamp()   #ISO string -> Unix seconds
            key = f"bf:{event['source_ip']}"
            breached, count = check_window(get_redis(), key, event_id, score,
                                           rule["window_secs"], rule["max_count"])
            if breached:
                ip = event["source_ip"]
                r = get_redis()
                # Debounce: SET ... NX EX only succeeds if the key does not exist yet, atomically.
                # So exactly one breach per IP per cooldown creates an incident; the rest are suppressed.
                if r.set(f"cd:bf:{ip}", event_id, nx=True, ex=COOLDOWN_SECS):
                    incident_id, controls = create_incident(conn, r, rule, ip, key)
                    logger.warning("INCIDENT %s %s ip=%s count=%s controls=%s",
                                   incident_id, rule["threat_id"], ip, count, controls)
                    # REQ-6.1: push the new incident to any open dashboard (through the API's WebSocket)
                    r.publish(ALERTS_CHANNEL, json.dumps({
                        "type": "incident",
                        "incident_id": incident_id,
                        "source_ip": ip,
                        "threat_id": rule["threat_id"],
                        "controls": controls,
                        "count": count,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }))
                    # REQ-3.1: tell the edge Action Agent to block this IP. detected_at lets the agent
                    # report how long detection -> block took (PERF-3, target < 500 ms).
                    r.publish(SOAR_CHANNEL, json.dumps({
                        "incident_id": incident_id,
                        "target_ip": ip,
                        "action": "block",
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                    }))
                else:
                    logger.info("breach suppressed (cooldown) ip=%s count=%s", ip, count)


# ---------------------------------------------------------------------------------------------
# REQ-5.2 / REQ-5.3 / DATA-2: batch hash chain. Runs on a schedule (Celery beat, every 5 minutes)
# in the background, so live ingestion never waits for hashing.
@celery_app.task(autoretry_for=(psycopg.OperationalError,), retry_backoff=True, max_retries=5)
def seal_events():
    conn = get_conn()
    with conn.transaction():
        # Only one sealer at a time: two blocks built at once could both claim the same "previous block".
        conn.execute("SELECT pg_advisory_xact_lock(%s);", (SEAL_LOCK_ID,))
        prev = conn.execute(
            "SELECT block_id, block_hash FROM hash_block ORDER BY block_id DESC LIMIT 1;"
        ).fetchone()
        prev_block_id, prev_hash = prev if prev else (None, None)

        rows = conn.execute(
            f"SELECT {', '.join(SEALED_COLUMNS)} FROM event WHERE block_id IS NULL "
            f"{EVENTS_SQL_ORDER} FOR UPDATE;"
        ).fetchall()
        if not rows:
            logger.info("seal: nothing new to seal")
            return None

        block_hash = compute_block_hash(prev_hash, serialize_batch(rows))
        block_id = conn.execute(
            """INSERT INTO hash_block (prev_block_id, prev_hash, block_hash, row_count)
               VALUES (%s, %s, %s, %s) RETURNING block_id;""",
            (prev_block_id, prev_hash, block_hash, len(rows)),
        ).fetchone()[0]
        conn.execute(
            "UPDATE event SET block_id = %s WHERE event_id = ANY(%s);",
            (block_id, [row[0] for row in rows]),
        )
    logger.warning("SEALED block %s: %s events, hash %s", block_id, len(rows), block_hash[:16])
    return block_id
