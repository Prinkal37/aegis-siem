from celery import Celery
from app.config import settings

celery_app = Celery("aegis", broker= settings.redis_url, include=["workers.tasks"])
celery_app.conf.update(
    task_acks_late=True,                 # acknowledge a job only AFTER the task finishes, so a crash mid-task leaves it unacknowledged
    task_reject_on_worker_lost=True,     # if the worker process is killed, put the job back instead of acknowledging it anyway
    worker_prefetch_multiplier=1,        # each worker process holds only one waiting job, so a crash strands as little as possible
    broker_transport_options={"visibility_timeout": 30},  # Redis re-delivers an unacknowledged job after 30 s (default is 1 hour)
)

# DATA-2: Celery beat runs the hash-chain job on a schedule, separate from ingestion.
# Start it with:  celery -A workers.celery_app beat --loglevel=info   (in its own terminal)
celery_app.conf.beat_schedule = {
    "seal-events-every-5-minutes": {
        "task": "workers.tasks.seal_events",
        "schedule": 300.0,
    },
}
