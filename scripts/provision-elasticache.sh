#!/usr/bin/env bash
set -euo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-eu-west-1}}"
CACHE_NAME="${ELASTICACHE_CACHE_NAME:-polyhedge-passkeys-cache}"
DESCRIPTION="${ELASTICACHE_CACHE_DESCRIPTION:-Polyhedge passkey challenge cache}"

get_status() {
  aws elasticache describe-serverless-caches \
    --region "$REGION" \
    --serverless-cache-name "$CACHE_NAME" \
    --query 'ServerlessCaches[0].Status' \
    --output text 2>/dev/null || true
}

status="$(get_status)"
if [[ -z "$status" || "$status" == "None" || "$status" == "null" ]]; then
  echo "[elasticache] creating serverless cache: $CACHE_NAME ($REGION)"
  aws elasticache create-serverless-cache \
    --region "$REGION" \
    --serverless-cache-name "$CACHE_NAME" \
    --engine redis \
    --description "$DESCRIPTION" >/dev/null
  status="creating"
else
  echo "[elasticache] cache exists: $CACHE_NAME status=$status"
fi

if [[ "$status" != "available" ]]; then
  echo "[elasticache] waiting for availability..."
  for _ in {1..60}; do
    status="$(get_status)"
    echo "[elasticache] status=$status"
    if [[ "$status" == "available" ]]; then
      break
    fi
    sleep 10
  done
fi

if [[ "$status" != "available" ]]; then
  echo "[elasticache] cache did not become available in time" >&2
  exit 1
fi

address="$(aws elasticache describe-serverless-caches \
  --region "$REGION" \
  --serverless-cache-name "$CACHE_NAME" \
  --query 'ServerlessCaches[0].Endpoint.Address' \
  --output text)"
port="$(aws elasticache describe-serverless-caches \
  --region "$REGION" \
  --serverless-cache-name "$CACHE_NAME" \
  --query 'ServerlessCaches[0].Endpoint.Port' \
  --output text)"

if [[ -z "$address" || "$address" == "None" ]]; then
  echo "[elasticache] endpoint address unavailable" >&2
  exit 1
fi

redis_url="rediss://${address}:${port}"

echo "[elasticache] endpoint ready: ${address}:${port}"
echo "REDIS_URL=${redis_url}"
