from celery import Celery
from app.config import settings

celery_app = Celery("aegis", broker= settings.redis_url, include=["workers.tasks"])