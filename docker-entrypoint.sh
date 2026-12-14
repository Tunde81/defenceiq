#!/bin/sh
# DefenceIQ container entrypoint: apply the idempotent schema migration once, then start gunicorn.
# If the migration fails the container exits instead of serving against a half-migrated schema.
set -e
python -I /var/www/defenceiq/migrate.py
exec "$@"
