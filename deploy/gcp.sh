#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   bash deploy/gcp.sh <PROJECT_ID> [REGION] [SERVICE_NAME]
# Example:
#   bash deploy/gcp.sh my-gcp-project us-central1 stealthops
#
# Reads the container settings from ./.env (or STEALTHOPS_ENV_FILE): TRAINING_MODE or
# SERVER_MODE with its credentials is required (see .env.example). The service is reachable
# without Google sign-in (--allow-unauthenticated): the dashboard's own login protects it.
# One instance only: query jobs and logins live in memory. SERVER_MODE accounts live in
# auth.db, which Cloud Run does not keep across restarts: prefer the VM route
# (create-vm.sh + vm-setup.sh) for SERVER_MODE.

PROJECT_ID="${1:-}"
REGION="${2:-us-central1}"
SERVICE_NAME="${3:-stealthops}"
IMAGE="gcr.io/${PROJECT_ID}/${SERVICE_NAME}:latest"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "error: project id is required"
  echo "usage: bash deploy/gcp.sh <PROJECT_ID> [REGION] [SERVICE_NAME]"
  exit 1
fi

# shellcheck source=deploy/_env.sh
source "$(dirname "$0")/_env.sh"
require_hosted_mode
ENV_YAML="$(mktemp)"
trap 'rm -f "${ENV_YAML}"' EXIT
env_yaml > "${ENV_YAML}"

echo "==> Setting gcloud project to ${PROJECT_ID}"
gcloud config set project "${PROJECT_ID}"

echo "==> Enabling required APIs"
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com

echo "==> Building container image ${IMAGE}"
gcloud builds submit --tag "${IMAGE}" .

echo "==> Deploying Cloud Run service ${SERVICE_NAME} in ${REGION}"
gcloud run deploy "${SERVICE_NAME}" \
  --image "${IMAGE}" \
  --region "${REGION}" \
  --platform managed \
  --allow-unauthenticated \
  --port 8000 \
  --env-vars-file "${ENV_YAML}" \
  --min-instances 0 \
  --max-instances 1

echo "==> Done. Service URL:"
gcloud run services describe "${SERVICE_NAME}" \
  --region "${REGION}" \
  --format='value(status.url)'

