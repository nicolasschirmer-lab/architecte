#!/bin/sh
set -eu
[ "$#" -gt 0 ] || exit 2
: "${PG_IMAGE:?approved digest required}"
printf '%s\n' "$PG_IMAGE" | grep -Eq '^postgres@sha256:[0-9a-f]{64}$' || { echo 'Invalid image reference' >&2; exit 2; }
command -v docker >/dev/null
command -v openssl >/dev/null
docker compose version >/dev/null
docker image inspect "$PG_IMAGE" >/dev/null 2>&1 || { echo 'Approved image must be preloaded; no automatic pull' >&2; exit 2; }
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
umask 077
tmp=$(mktemp -d)
project="pgrecipe-$(basename "$tmp" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
export PG_SECRET_FILE="$tmp/password"
compose() { docker compose -f "$base/compose-hardened.yaml" -p "$project" "$@"; }
cleanup() { compose down -v --remove-orphans || echo 'Cleanup failed; inspect runner' >&2; rm -rf "$tmp"; }
trap cleanup EXIT
openssl rand -hex 32 > "$PG_SECRET_FILE"
compose config --quiet
compose up -d --wait --pull never
for file in "$@"; do
 [ -f "$file" ] || exit 2
 sha256sum "$file"
 compose exec -T db psql -X -v ON_ERROR_STOP=1 -U recipe_admin -d recipe < "$file"
done
