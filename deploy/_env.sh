# Shared by deploy/gcp.sh and deploy/azure.sh (sourced, not run).
#
# The container settings come from an env file (default ./.env, or STEALTHOPS_ENV_FILE):
# copy .env.example, choose TRAINING_MODE or SERVER_MODE and fill in its credentials.
# Personal mode has no login and is refused here and by the container itself.

ENV_FILE="${STEALTHOPS_ENV_FILE:-.env}"

# KEY=VALUE lines with a value, comments and blanks dropped, surrounding quotes removed.
env_pairs() {
  [[ -f "${ENV_FILE}" ]] || return 0
  sed -e 's/\r$//' "${ENV_FILE}" | grep -E '^[A-Za-z_][A-Za-z0-9_]*=.+' | sed -E "s/^([^=]+)=[\"']?(.*[^\"'])[\"']?$/\1=\2/"
}

env_value() {
  env_pairs | grep -E "^$1=" | tail -1 | cut -d= -f2-
}

_truthy() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in 1|true|yes) return 0 ;; *) return 1 ;; esac
}

require_hosted_mode() {
  if [[ ! -f "${ENV_FILE}" ]]; then
    echo "error: ${ENV_FILE} not found. Copy .env.example to .env and set TRAINING_MODE or SERVER_MODE."
    exit 1
  fi
  if _truthy "$(env_value TRAINING_MODE)"; then
    if [[ -z "$(env_value TRAINING_AUTH_USER)" || -z "$(env_value TRAINING_AUTH_PASS)" ]]; then
      echo "error: TRAINING_MODE needs TRAINING_AUTH_USER and TRAINING_AUTH_PASS in ${ENV_FILE}"
      exit 1
    fi
  elif _truthy "$(env_value SERVER_MODE)"; then
    if [[ -z "$(env_value FERNET_KEY)" ]]; then
      echo "error: SERVER_MODE needs FERNET_KEY in ${ENV_FILE} (stealthops --generate-fernet-key)"
      exit 1
    fi
  else
    echo "error: set TRAINING_MODE=1 or SERVER_MODE=1 in ${ENV_FILE}: the personal dashboard has no login"
    exit 1
  fi
}

# gcloud --env-vars-file wants YAML (values may hold commas: rotated keys are comma lists).
env_yaml() {
  env_pairs | while IFS= read -r line; do
    key="${line%%=*}"; value="${line#*=}"
    value="${value//\\/\\\\}"; value="${value//\"/\\\"}"
    printf '%s: "%s"\n' "${key}" "${value}"
  done
}
