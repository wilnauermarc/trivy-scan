#!/bin/sh

TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:latest}"
export TRIVY_IMAGE

if [ -S /var/run/docker.sock ]; then
  python /app/scripts/warmup_trivy.py >/tmp/trivy-warmup.log 2>&1 &
else
  echo "WARNING: /var/run/docker.sock not mounted – Trivy scans will not work."
fi

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
