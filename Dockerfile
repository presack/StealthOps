FROM python:3.12-slim

WORKDIR /app

# gcc is needed to compile some pip packages on certain architectures
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    tor \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

COPY . .

# The entrypoint refuses to start unless TRAINING_MODE or SERVER_MODE is set (.env).
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
# Cache lives in the mounted volume so it survives restarts.
ENV CACHE_PATH=/data/cache/stealthops.db
# Key folder (auth.db, feeds, evidence, cases) on the same volume.
ENV STEALTHOPS_KEYS_DIR=/data/cache/keys
# Trust X-Forwarded-For from the proxy in front (the host's nginx reaches the container from
# the Docker bridge gateway, not 127.0.0.1), so rate limiting sees each client.
ENV FORWARDED_ALLOW_IPS=*

EXPOSE 8000

ENTRYPOINT ["docker-entrypoint.sh"]
# No CMD: the entrypoint starts the dashboard on ${PORT:-8000}; any arguments given run instead
# (e.g. `docker compose exec stealthops python main.py --create-user alice`).
