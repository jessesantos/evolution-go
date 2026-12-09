#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
case "${1:-}" in
  '') build=--build ;;
  --no-build) build=--no-build ;;
  *) printf 'Uso: %s [--no-build]\n' "$0" >&2; exit 2 ;;
esac
env_file="$root/docker/local/.env"
if [[ ! -f "$env_file" ]]; then
  bash "$root/docker/local/bootstrap-env.sh"
fi
compose=(docker compose --project-directory "$root" --env-file "$env_file" -p evolution-go-fork-local)
"${compose[@]}" config --quiet
exec "${compose[@]}" up -d "$build" --wait --wait-timeout 105
