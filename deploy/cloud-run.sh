#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${1:-}"
REGION="${2:-asia-south1}"
SERVICE="${3:-ecdat-api}"
REPOSITORY="ecdat"

if [[ -z "$PROJECT_ID" ]]; then
  echo "Usage: $0 <google-cloud-project-id> [region] [service-name]" >&2
  echo "Example: $0 my-gcp-project asia-south1" >&2
  exit 2
fi

command -v gcloud >/dev/null || { echo "gcloud CLI is required." >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required." >&2; exit 1; }

IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPOSITORY}/ecdat-api:latest"

echo "==> Selecting Google Cloud project: $PROJECT_ID"
gcloud config set project "$PROJECT_ID"

echo "==> Enabling Cloud Run, Cloud Build, and Artifact Registry APIs"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com

echo "==> Ensuring Artifact Registry repository exists"
if ! gcloud artifacts repositories describe "$REPOSITORY" --location "$REGION" >/dev/null 2>&1; then
  gcloud artifacts repositories create "$REPOSITORY" \
    --repository-format=docker \
    --location="$REGION" \
    --description="ECDAT demo container images"
fi

echo "==> Building API-only container in Google Cloud Build"
gcloud builds submit . --config cloudbuild-api.yaml --substitutions="_IMAGE=$IMAGE"

API_KEY="${ECDAT_API_KEY:-$(openssl rand -hex 32)}"

echo "==> Deploying ECDAT API to Cloud Run"
gcloud run deploy "$SERVICE" \
  --image "$IMAGE" \
  --region "$REGION" \
  --platform managed \
  --allow-unauthenticated \
  --memory 2Gi \
  --cpu 1 \
  --concurrency 10 \
  --max-instances 1 \
  --min 0 \
  --timeout 900 \
  --port 8080 \
  --set-env-vars "ECDAT_API_KEY=$API_KEY,ECDAT_MAX_CONCURRENT_SCANS=1"

API_ORIGIN="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)')"

cat <<EOF

ECDAT API deployed:
  $API_ORIGIN

Now configure Cloudflare Pages project: ecdat-demo

Settings > Variables and Secrets > Production:
  ECDAT_API_ORIGIN = $API_ORIGIN
  ECDAT_API_KEY    = $API_KEY   (mark this as Secret)

Repeat those two variables for Preview only if you intend to use preview deployments.
Do not put ECDAT_API_KEY in ui/.env, Vite variables, or any file committed to GitHub.

Cloud Run has a free usage allowance, not an unconditional free guarantee.
Keep max instances at 1 and monitor billing and logs after the first demo scan.
EOF
