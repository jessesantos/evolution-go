#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d)
project="evogo-webhook-test-$(openssl rand -hex 5)"
unset SMOKE_WEBHOOK_SECRET SMOKE_WEBHOOK_INSTANCE_ID
secret=$(openssl rand -base64 32)
printf 'SMOKE_WEBHOOK_SECRET=whsec_%s\nSMOKE_WEBHOOK_INSTANCE_ID=local-test-instance\n' "$secret" > "$work/test.env"
unset secret
compose=(docker compose --project-directory "$root" -p "$project" --env-file "$work/test.env" -f "$root/tests/local/compose.yaml")
cleanup() {
  "${compose[@]}" down --volumes --remove-orphans --rmi local >/dev/null 2>&1 || true
  rm -f -- "$work/test.env"
  rmdir -- "$work"
}
trap cleanup EXIT
"${compose[@]}" run --rm --no-deps receiver test --no-prompt --cached-only /app/receiver_test.ts
"${compose[@]}" up --build --abort-on-container-exit --exit-code-from integration
