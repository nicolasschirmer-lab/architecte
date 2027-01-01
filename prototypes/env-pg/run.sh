#!/bin/sh
set -eu
[ "$#" -ge 1 ] || { echo "Supply ordered SQL files" >&2; exit 2; }
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project="pgrecipe-$$"
compose() { docker compose -f "$base/compose.yaml" -p "$project" "$@"; }
trap 'compose down -v --remove-orphans' EXIT
compose up -d --wait
for file in "$@"; do
  [ -f "$file" ] || exit 2
  printf 'SQL: %s\n' "$file"
  sha256sum "$file"
  compose exec -T db psql -X -v ON_ERROR_STOP=1 -U recipe_admin -d recipe < "$file"
done
