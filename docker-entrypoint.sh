#!/bin/sh
set -e

python <<'PYEOF'
import os
import sys
import time

import psycopg

host = os.environ.get("DATABASE_HOST", "db")
port = os.environ.get("DATABASE_PORT", "5432")
user = os.environ.get("DATABASE_USER", "")
password = os.environ.get("DATABASE_PASSWORD", "")
name = os.environ.get("DATABASE_NAME", "")

for attempt in range(30):
    try:
        psycopg.connect(
            host=host, port=port, user=user, password=password,
            dbname=name, connect_timeout=3,
        ).close()
        break
    except psycopg.OperationalError as exc:
        print(f"Waiting for database ({attempt + 1}/30): {exc}", file=sys.stderr)
        time.sleep(2)
else:
    print("Database never became available", file=sys.stderr)
    sys.exit(1)
PYEOF

python manage.py migrate --noinput
python manage.py collectstatic --noinput

# Until Task 3 moves OTP/lockout state into Redis, more than one worker
# means that state lives in a different process's in-memory cache than
# the one that set it -- see PHASE2_PRODUCTION_STACK.md Task 3.
exec gunicorn secure_system.wsgi:application \
    --bind 0.0.0.0:8000 \
    --workers "${GUNICORN_WORKERS:-1}"
