# DefenceIQ: Flask + gunicorn. No scheduler or background threads.
# The code hard-codes /var/www/defenceiq (generated PDF reports under static/reports),
# so the app lives at exactly that path inside the image.
FROM python:3.13.18-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10002 --user-group --home-dir /var/www/defenceiq --no-create-home defenceiq

WORKDIR /var/www/defenceiq

# Exact pins for every package (generated from requirements.in). Never install unpinned here.
COPY requirements.lock .
RUN pip install --no-deps -r requirements.lock && pip check

COPY --chown=defenceiq:defenceiq . .

# Generated PDF reports: private, outside static/ (persisted via a volume in compose)
RUN mkdir -p /var/lib/defenceiq/reports \
 && chown -R defenceiq:defenceiq /var/lib/defenceiq \
 && chmod 700 /var/lib/defenceiq/reports \
 && chmod 755 /var/www/defenceiq/docker-entrypoint.sh

USER defenceiq
EXPOSE 5002

# Schema migration (migrate.py) runs once here, before any worker starts.
ENTRYPOINT ["/var/www/defenceiq/docker-entrypoint.sh"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD curl -fsS -o /dev/null http://127.0.0.1:5002/health || exit 1

# Proxy trust: gunicorn reads FORWARDED_ALLOW_IPS from the environment (set it to the reverse proxy's IP,
# e.g. 172.18.0.250 for Caddy on fa3net; default 127.0.0.1,::1). Never "*". Client IP itself comes from ProxyFix.
CMD ["gunicorn", "--workers", "2", "--bind", "0.0.0.0:5002", "--timeout", "120", \
     "--control-socket", "/tmp/gunicorn.ctl", "--access-logfile", "-", "app:app"]
