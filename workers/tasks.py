import logging
from workers.celery_app import celery_app

logger = logging.getLogger(__name__)

@celery_app.task
def process_event(event_id: str, event: dict):
    logger.info("received event %s from host %s", event_id, event["host"])