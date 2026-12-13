#!/bin/sh
# Roles: api | worker | scanner-worker | beat | migrate | <any command>
set -e
case "$1" in
  api)
    alembic upgrade head
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'
    ;;
  migrate)
    exec alembic upgrade head
    ;;
  worker)
    exec celery -A app.workers.celery_app worker --loglevel=INFO --queues=celery --concurrency="${DMZ_WORKER_CONCURRENCY:-4}"
    ;;
  scanner-worker)
    exec celery -A app.workers.celery_app worker --loglevel=INFO --queues=scanner --concurrency="${DMZ_SCANNER_CONCURRENCY:-2}"
    ;;
  beat)
    exec celery -A app.workers.celery_app beat --loglevel=INFO --schedule=/tmp/celerybeat-schedule
    ;;
  *)
    exec "$@"
    ;;
esac
