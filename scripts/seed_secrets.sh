#!/usr/bin/env bash
# Out-of-band AWS Secrets Manager seeding script for ZeroTrace.
# Reads secret material from environment variables or interactive stdin prompts;
# never embeds secret literals in Git or CDK templates.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/seed_secrets.sh [--dry-run] [--help]

Environment variables (optional; prompted silently on stdin if omitted):
  AWS_REGION / AWS_DEFAULT_REGION   Target AWS region (default: ap-south-1)
  ZEROTRACE_SECRET_NAME             Secrets Manager name (default: zerotrace/day1/runtime-secrets)
  ZEROTRACE_SECRET_JSON             Complete JSON payload string (overrides individual prompts)
  ZEROTRACE_DEV_AUTH_HMAC_KEY       HMAC key used if signing dev-auth fallback tokens
  ZEROTRACE_KIOSK_ATTESTATION_KEY   Optional attestation verification key for kiosk reports
EOF
}

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

AWS_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-ap-south-1}}"
SECRET_NAME="${ZEROTRACE_SECRET_NAME:-zerotrace/day1/runtime-secrets}"

if ! command -v aws >/dev/null 2>&1; then
  echo "ERROR: aws CLI not found on PATH." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found on PATH." >&2
  exit 1
fi

read_secret_value() {
  local var_name="$1"
  local prompt_label="$2"
  local current_val="${!var_name:-}"
  if [[ -n "$current_val" ]]; then
    printf '%s' "$current_val"
    return 0
  fi
  if [[ ! -t 0 ]]; then
    # Allow piped stdin line when running non-interactively
    IFS= read -r current_val || true
  else
    read -r -s -p "$prompt_label: " current_val
    echo "" >&2
  fi
  if [[ -z "$current_val" ]]; then
    echo "ERROR: Missing required secret value for $var_name." >&2
    exit 1
  fi
  printf '%s' "$current_val"
}

if [[ -n "${ZEROTRACE_SECRET_JSON:-}" ]]; then
  SECRET_PAYLOAD="$(python3 -c '
import json, os, sys
raw = os.environ["ZEROTRACE_SECRET_JSON"]
parsed = json.loads(raw)
if not isinstance(parsed, dict) or not parsed:
    sys.exit("ZEROTRACE_SECRET_JSON must be a non-empty JSON object")
print(json.dumps(parsed, separators=(",", ":")))
')"
else
  DEV_AUTH_HMAC_KEY="$(read_secret_value ZEROTRACE_DEV_AUTH_HMAC_KEY "Enter ZEROTRACE_DEV_AUTH_HMAC_KEY")"
  KIOSK_ATTESTATION_KEY="$(read_secret_value ZEROTRACE_KIOSK_ATTESTATION_KEY "Enter ZEROTRACE_KIOSK_ATTESTATION_KEY")"
  SECRET_PAYLOAD="$(
    DEV_AUTH_HMAC_KEY_VAL="$DEV_AUTH_HMAC_KEY" \
    KIOSK_ATTESTATION_KEY_VAL="$KIOSK_ATTESTATION_KEY" \
    python3 -c '
import json, os
payload = {
    "dev_auth_hmac_key": os.environ["DEV_AUTH_HMAC_KEY_VAL"],
    "kiosk_attestation_key": os.environ["KIOSK_ATTESTATION_KEY_VAL"],
}
print(json.dumps(payload, separators=(",", ":")))
'
  )"
  unset DEV_AUTH_HMAC_KEY KIOSK_ATTESTATION_KEY
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY_RUN: Validated payload schema for secret '$SECRET_NAME' in region '$AWS_REGION' (payload redacted)."
  unset SECRET_PAYLOAD
  exit 0
fi

if aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --region "$AWS_REGION" >/dev/null 2>&1; then
  aws secretsmanager put-secret-value \
    --secret-id "$SECRET_NAME" \
    --secret-string "$SECRET_PAYLOAD" \
    --region "$AWS_REGION" \
    --query '{Name:Name,ARN:ARN,VersionId:VersionId}' \
    --output table
else
  aws secretsmanager create-secret \
    --name "$SECRET_NAME" \
    --description "ZeroTrace out-of-band runtime secrets" \
    --secret-string "$SECRET_PAYLOAD" \
    --region "$AWS_REGION" \
    --query '{Name:Name,ARN:ARN,VersionId:VersionId}' \
    --output table
fi

unset SECRET_PAYLOAD
echo "Seeded secret '$SECRET_NAME' in region '$AWS_REGION' successfully."
