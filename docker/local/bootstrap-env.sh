#!/usr/bin/env bash
# Gera docker/local/.env com segredos aleatórios para o stack local do fork.
# Não imprime valores e não sobrescreve arquivo existente.
set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="$dir/.env"

if [[ -e "$target" ]]; then
  printf 'já existe: %s (nada foi alterado)\n' "$target" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  printf 'openssl não encontrado; instale-o para gerar os segredos\n' >&2
  exit 1
fi

postgres_password=$(openssl rand -hex 24)
auth_password=$(openssl rand -hex 24)
users_password=$(openssl rand -hex 24)
api_key=$(openssl rand -hex 32)
umask 077
(
  set -o noclobber
  printf 'POSTGRES_PASSWORD=%s\nEVOGO_AUTH_DB_PASSWORD=%s\nEVOGO_USERS_DB_PASSWORD=%s\nEVOGO_GLOBAL_API_KEY=%s\n' \
    "$postgres_password" "$auth_password" "$users_password" "$api_key" > "$target"
)
chmod 600 "$target"

printf 'gerado %s (modo 600); valores não são exibidos\n' "$target"
printf 'suba com: docker compose --env-file docker/local/.env up -d --build\n'
