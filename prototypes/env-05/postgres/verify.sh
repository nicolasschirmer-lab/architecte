#!/bin/sh
set -eu
cd "$(dirname "$0")"
project="env05-pg-$$"
tmp=$(mktemp -d)
dc() { docker compose -p "$project" "$@"; }
cleanup() { dc down -v || true; rm -rf "$tmp"; }
trap cleanup EXIT
dc up -d --wait
dc exec -T source psql -U postgres -v ON_ERROR_STOP=1 -c 'CREATE TABLE transactions(id integer PRIMARY KEY); INSERT INTO transactions VALUES (1);'
dc exec -T source pg_dump -U postgres -Fc postgres > "$tmp/backup.dump"
sha256sum "$tmp/backup.dump" > "$tmp/checksum"
dc exec -T source psql -U postgres -v ON_ERROR_STOP=1 -c 'INSERT INTO transactions VALUES (2);'
sha256sum -c "$tmp/checksum"
dc exec -T restore pg_restore -U postgres --exit-on-error -d postgres < "$tmp/backup.dump"
test "$(dc exec -T restore psql -U postgres -Atc 'SELECT count(*) FROM transactions')" = 1
test "$(dc exec -T source psql -U postgres -Atc 'SELECT count(*) FROM transactions')" = 2
echo 'PASS: logical backup restored to separate instance; source preserved'
