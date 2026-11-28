"""SCAL-1 / PERF-1 load test: many simulated agents posting events to /api/v1/ingest.

Install once (not part of requirements.txt):   pip install locust
Run (API, worker, Redis and Postgres up), from the project root:
    source scripts/test_env.sh
    AEGIS_TOKEN=$TOKEN locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 \
        --headless -u 200 -r 50 -t 2m --csv loadtest/results
Then compare:  events sent (Locust 'Request Count' with 202)  vs  rows stored in Postgres.
"""
import os
import random
from datetime import datetime, timezone

from locust import FastHttpUser, constant, task

TOKEN = os.environ["AEGIS_TOKEN"]


class Agent(FastHttpUser):
    wait_time = constant(0.2)          # each simulated agent sends ~5 events/s; 200 users ~ 1,000 events/s

    @task
    def send_event(self):
        ip = f"203.0.113.{random.randint(1, 254)}"
        self.client.post(
            "/api/v1/ingest",
            json={
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "loadtest",
                "host": "locust",
                "user": "admin",
                "source_ip": ip,
                "event_type": "ssh_login",
                "outcome": "failure",
                "raw": {"load": True},
            },
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
