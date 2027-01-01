#!/bin/sh
set -eu
[ "$#" = 2 ] || { echo "Usage: run-modelion.sh checkout approved-commit" >&2; exit 2; }
root=$(CDPATH= cd -- "$1" && pwd)
commit=$2
printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || exit 2
[ "$(git -C "$root" rev-parse HEAD)" = "$commit" ] || exit 2
[ -z "$(git -C "$root" status --porcelain --untracked-files=all)" ] || exit 2
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
p="$root/prototypes/patrimony"
set -- "$p/schema.sql" "$p/002-lifecycle.sql" "$p/003-revocation.sql" "$p/004-decision-ledger.sql" "$p/005-atomic-revocation.sql" "$p/006-privileges.sql" "$p/007-execution-boundary.sql" "$p/test-isolation.sql" "$p/test-privileges.sql"
for f in "$@"; do [ -f "$f" ] && [ ! -L "$f" ] || exit 2; done
sh "$base/run-hardened.sh" "$@"
