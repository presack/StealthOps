#!/bin/sh
# Container entrypoint: refuse personal mode, then start the web dashboard.
#
# The personal dashboard has no login and uses the API keys it is given, so a container
# (reachable from the network) must run TRAINING_MODE (shared password) or SERVER_MODE
# (user accounts). Settings come from the environment (.env via docker compose, or the
# --env-vars-file / --env-vars of deploy/gcp.sh and deploy/azure.sh).
#
# PORT (set by Cloud Run and similar platforms) overrides the default 8000.
set -e

truthy() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in 1|true|yes) return 0 ;; *) return 1 ;; esac
}

if [ "$#" -eq 0 ]; then
  if ! truthy "${TRAINING_MODE:-}" && ! truthy "${SERVER_MODE:-}"; then
    echo "error: set TRAINING_MODE=1 (with TRAINING_AUTH_USER / TRAINING_AUTH_PASS) or SERVER_MODE=1" >&2
    echo "       (with FERNET_KEY) in .env: the personal dashboard has no login and must not be" >&2
    echo "       served from a container. See .env.example." >&2
    exit 64
  fi
  set -- python main.py --web --host 0.0.0.0 --port "${PORT:-8000}"
fi
exec "$@"
