import logging
import time
from datetime import datetime

import psycopg
import redis
from psycopg.types.json import Jsonb

from app.config import settings
from rules.sliding_window import check_window
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)

_conn = None
_redis = None
_rule = None
_rule_loaded_at = 0.0
RULE_TTL = 30          # seconds before the cached rule is re-read from Postgres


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
                logger.warning("BREACH %s ip=%s count=%s", rule["threat_id"], event["source_ip"], count)