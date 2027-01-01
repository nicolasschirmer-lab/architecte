#!/bin/sh
set -eu
cd "$(dirname "$0")"
export ENV_NAME=dev
docker compose -p env02-dev up -d --wait
export ENV_NAME=rec
docker compose -p env02-rec up -d --wait
for env in dev rec; do
  export ENV_NAME="$env"
  actual=$(docker compose -p "env02-$env" exec -T probe python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080').read().decode())")
  test "$actual" = "$env"
done
export ENV_NAME=rec
rec_id=$(docker compose -p env02-rec ps -q probe)
rec_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$rec_id")
test -n "$rec_ip"
export ENV_NAME=dev
docker compose -p env02-dev exec -T probe python -c "import socket,sys; s=socket.socket(); s.settimeout(2); rc=s.connect_ex((sys.argv[1],8080)); s.close(); sys.exit(0 if rc != 0 else 1)" "$rec_ip"
echo "PASS: health, identity, DEV-to-REC network isolation"
