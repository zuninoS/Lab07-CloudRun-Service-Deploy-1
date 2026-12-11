#!/usr/bin/env bash
# Build the image with Cloud Build and deploy cloudrun/service.yaml
# (web + MySQL sidecar) to Cloud Run, open to everyone on the internet.
#
#   export PROJECT_ID=my-lab-project         # required
#   export REGION=us-central1                # optional
#   ./scripts/deploy_cloud_run.sh --dry-run  # print the commands only
#   ./scripts/deploy_cloud_run.sh            # deploy with public, unauthenticated access (default)
#   ./scripts/deploy_cloud_run.sh --private  # deploy with IAM-authenticated access only
#
# Public access is granted by binding allUsers to roles/run.invoker. If an org
# policy (Domain Restricted Sharing, iam.allowedPolicyMemberDomains) rejects
# allUsers, the script falls back to disabling the Cloud Run invoker IAM check,
# which also makes the service reachable without credentials.
#
# This app is INTENTIONALLY VULNERABLE. Public access exposes it to the internet
# (what the lab's "internet-facing" Wiz findings expect); use it only in a
# throwaway lab project and delete the service afterwards:
#   gcloud run services delete watchlist --region "$REGION" --project "$PROJECT_ID"
set -euo pipefail
cd "$(dirname "$0")/.."

DRY_RUN=false
PUBLIC=true
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=true ;;
    --public)  PUBLIC=true ;;   # kept for compatibility; public is the default
    --private) PUBLIC=false ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

: "${PROJECT_ID:?set PROJECT_ID to the lab GCP project}"
REGION="${REGION:-us-central1}"
AR_REPO="${AR_REPO:-watchlist}"
SERVICE="watchlist"
TAG="${TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)}"
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE}:${TAG}"
RENDERED="$(mktemp)"
trap 'rm -f "$RENDERED"' EXIT

GCLOUD_SCOPE=(--region "$REGION" --project "$PROJECT_ID")

run() {
  echo "+ $*"
  if [ "$DRY_RUN" = false ]; then "$@"; fi
}

sed "s|\${IMAGE}|${IMAGE}|g" cloudrun/service.yaml > "$RENDERED"

run gcloud services enable run.googleapis.com artifactregistry.googleapis.com \
  cloudbuild.googleapis.com --project "$PROJECT_ID"

if [ "$DRY_RUN" = true ] || ! gcloud artifacts repositories describe "$AR_REPO" \
     --location "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1; then
  run gcloud artifacts repositories create "$AR_REPO" --repository-format docker \
    --location "$REGION" --project "$PROJECT_ID" \
    --description "antigravity-hermes-watchlist lab images"
fi

run gcloud builds submit . --tag "$IMAGE" --project "$PROJECT_ID"
run gcloud run services replace "$RENDERED" "${GCLOUD_SCOPE[@]}"

# ---------------------------------------------------------------- access
make_public() {
  # Ingress must accept traffic from the internet, not only internal / LB.
  run gcloud run services update "$SERVICE" "${GCLOUD_SCOPE[@]}" --ingress all --quiet

  echo "+ gcloud run services add-iam-policy-binding $SERVICE ${GCLOUD_SCOPE[*]} --member allUsers --role roles/run.invoker"
  [ "$DRY_RUN" = true ] && return 0
  if gcloud run services add-iam-policy-binding "$SERVICE" "${GCLOUD_SCOPE[@]}" \
       --member allUsers --role roles/run.invoker --quiet >/dev/null; then
    echo "Granted allUsers roles/run.invoker."
  else
    echo "allUsers binding was rejected (likely org policy iam.allowedPolicyMemberDomains)." >&2
    echo "Falling back to disabling the invoker IAM check." >&2
    run gcloud run services update "$SERVICE" "${GCLOUD_SCOPE[@]}" --no-invoker-iam-check --quiet
  fi
}

make_private() {
  echo "+ gcloud run services remove-iam-policy-binding $SERVICE ${GCLOUD_SCOPE[*]} --member allUsers --role roles/run.invoker"
  if [ "$DRY_RUN" = false ]; then
    gcloud run services remove-iam-policy-binding "$SERVICE" "${GCLOUD_SCOPE[@]}" \
      --member allUsers --role roles/run.invoker --quiet >/dev/null 2>&1 || true
  fi
  run gcloud run services update "$SERVICE" "${GCLOUD_SCOPE[@]}" --invoker-iam-check --quiet
  echo "Service is private. Reach it with:"
  echo "  gcloud run services proxy $SERVICE ${GCLOUD_SCOPE[*]} --port 8080"
}

if [ "$PUBLIC" = true ]; then make_public; else make_private; fi

if [ "$DRY_RUN" = true ]; then
  echo "--- rendered service.yaml (dry run, nothing was deployed) ---"
  cat "$RENDERED"
  exit 0
fi

URL="$(gcloud run services describe "$SERVICE" "${GCLOUD_SCOPE[@]}" --format 'value(status.url)')"
echo "Service URL: $URL"

# ---------------------------------------------------------------- verify
# Prove the page is reachable with no credentials. IAM changes can take a
# minute to propagate, so retry before failing.
if [ "$PUBLIC" = true ]; then
  for attempt in $(seq 1 12); do
    code="$(curl -s -o /dev/null -w '%{http_code}' -L --max-time 15 "$URL/web/" || true)"
    if [ "$code" = "200" ]; then
      echo "Public access verified: $URL/web/ returned 200 without authentication."
      exit 0
    fi
    echo "Waiting for public access ($attempt/12): $URL/web/ returned $code"
    sleep 10
  done
  echo "ERROR: $URL/web/ is not publicly reachable (last status $code)." >&2
  echo "Check: gcloud run services get-iam-policy $SERVICE ${GCLOUD_SCOPE[*]}" >&2
  exit 1
fi
