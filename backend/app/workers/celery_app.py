from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

s = get_settings()
celery = Celery("dmz", broker=s.redis_url, backend=s.redis_url, include=["app.workers.tasks"])
celery.conf.update(
    task_always_eager=s.tasks_eager,
    task_eager_propagates=False,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_track_started=True,
    task_routes={
        "app.workers.tasks.run_assessment": {"queue": "scanner"},
        "app.workers.tasks.validate_connectivity": {"queue": "scanner"},
        "app.workers.tasks.collect_firewall": {"queue": "scanner"},
    },
    beat_schedule={
        "firewall-collect-daily": {"task": "app.workers.tasks.collect_all_firewalls", "schedule": crontab(hour=2, minute=30)},
        "intel-sync-daily": {"task": "app.workers.tasks.sync_intelligence", "schedule": crontab(hour=3, minute=15)},
        "reanalyze-hourly": {"task": "app.workers.tasks.reanalyze_all", "schedule": crontab(minute=5)},
    },
)
