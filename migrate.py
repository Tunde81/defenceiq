#!/usr/bin/env python3
"""DefenceIQ schema migration: idempotent, runs ONCE at container start, before gunicorn.

  1. db.create_all()   - creates tables that do not exist yet (fresh installs); never alters existing ones
  2. STATEMENTS        - extra tables the code expects beyond the models

Every statement is idempotent and runs in its own transaction (retried on lock timeout).
Exit code 0 = schema ready; non-zero = do not start the app.
"""
import logging
import os
import sys
import time

APP_DIR = "/var/www/defenceiq"
sys.path.insert(0, APP_DIR)

logging.basicConfig(level=logging.INFO, format="%(asctime)s migrate %(levelname)s %(message)s")
log = logging.getLogger("migrate")

STATEMENTS = [
    # per-IP / per-address cap on verification emails (anti-abuse, see send_otp_email)
    ("table verification_email_log", """
        CREATE TABLE IF NOT EXISTS verification_email_log (
            id BIGSERIAL PRIMARY KEY,
            ip VARCHAR(64) NOT NULL,
            email_hash CHAR(64) NOT NULL,
            sent BOOLEAN NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT NOW()
        )"""),
    ("index verification_email_log(ip, created_at)",
     "CREATE INDEX IF NOT EXISTS ix_verification_email_log_ip_time ON verification_email_log (ip, created_at)"),
    ("index verification_email_log(email_hash, created_at)",
     "CREATE INDEX IF NOT EXISTS ix_verification_email_log_email_time ON verification_email_log (email_hash, created_at)"),
]


def main():
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import OperationalError
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise SystemExit("DATABASE_URL not set")
    engine = create_engine(url, pool_pre_ping=True)
    for i in range(1, 31):
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            break
        except Exception as e:
            log.info("database not ready (%s/30): %s", i, type(e).__name__)
            time.sleep(2)
    else:
        raise SystemExit("database never became reachable")

    t0 = time.time()
    import app as dq                                    # models only; no import-time DB work
    with dq.app.app_context():
        dq.db.create_all()
        dq.seed_training_modules()           # idempotent: only seeds when the table is empty
    log.info("create_all + training-module seed: OK")

    for label, sql in STATEMENTS:
        for attempt in range(1, 6):
            try:
                with engine.begin() as c:
                    c.execute(text(sql))
                break
            except OperationalError as e:
                if "lock timeout" in str(e).lower() and attempt < 5:
                    log.warning("%s: lock timeout, retry %s/4", label, attempt)
                    time.sleep(2 * attempt)
                    continue
                raise
    log.info("%s statements: OK", len(STATEMENTS))
    log.info("schema ready in %.1fs", time.time() - t0)


if __name__ == "__main__":
    main()
