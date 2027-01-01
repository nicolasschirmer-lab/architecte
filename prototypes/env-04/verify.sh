#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
cleanup() {
  for env in dev rec; do
    MARKER_FILE="$tmp/$env" docker compose -p "env04-$env" down -v || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
for env in dev rec; do
  printf '%s' "synthetic-$env" > "$tmp/$env"
  chmod 0444 "$tmp/$env"
  export MARKER_FILE="$tmp/$env"
  docker compose -p "env04-$env" run --rm init
  docker compose -p "env04-$env" up -d --no-deps probe
  docker compose -p "env04-$env" exec -T probe python -c "from pathlib import Path; import sys; assert Path('/run/secrets/marker').read_text() == 'synthetic-'+sys.argv[1]; Path('/data/marker').write_text(sys.argv[1])" "$env"
done
for env in dev rec; do
  export MARKER_FILE="$tmp/$env"
  docker compose -p "env04-$env" exec -T probe python -c "from pathlib import Path; import sys; assert Path('/data/marker').read_text()==sys.argv[1]; assert Path('/run/secrets/marker').read_text()=='synthetic-'+sys.argv[1]" "$env"
done
echo 'PASS: distinct synthetic markers and persistent volumes'
