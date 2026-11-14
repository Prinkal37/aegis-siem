import logging
import psycopg
from psycopg.types.json import Jsonb
from app.config import settings
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)

_conn = None

def get_conn():
    global _conn
    if _conn is None or _conn.closed or _conn.broken:
        _conn = psycopg.connect(settings.database_url)
    return _conn

@celery_app.task(autoretry_for=(psycopg.OperationalError,), retry_backoff=True, max_retries=5)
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