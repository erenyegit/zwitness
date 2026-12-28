#!/bin/bash
# Copies a direct wallet and a proxy wallet, brings the copies to the same tip, then runs
# wallet_gate.py on them. Exit 0 only if the tips meet and every gate check passes; 1 if the
# tips never meet or the gate finds a difference; 2 if a step fails.
#
# The proxy serves a block only once the next header is known, so its tip trails upstream's:
# sync the direct copy to upstream's tip T, then sync the proxy copy until it reaches T (if it
# passes T, sync the direct copy again).
#
# Usage: same_height.sh SUFFIX   (copies go to w-directSUFFIX, w-proxySUFFIX; must be new)
# Environment, required, with absolute paths:
#   WALLETS     directory that holds the two wallets; copies and logs go there too
#   DEVTOOL     the zcash-devtool program
#   TREE_ROOTS  the tree_roots program (tree_roots.rs, built as an example of zcash-devtool)
# Optional: SRC_DIRECT (w-direct) and SRC_PROXY (w-proxy), the wallets' directory names;
#   PROXY_SERVER (127.0.0.1:9067); TRIES (40); PAUSE in seconds (10); GATE (wallet_gate.py here).
set -euo pipefail
trap 'echo "step failed at line $LINENO" >&2; exit 2' ERR

N="${1:?usage: same_height.sh SUFFIX}"
for v in WALLETS DEVTOOL TREE_ROOTS; do
  case "${!v:-}" in
    /*) ;;
    *) echo "$v must be set to an absolute path" >&2; exit 2 ;;
  esac
done
SRC_DIRECT="${SRC_DIRECT:-w-direct}"
SRC_PROXY="${SRC_PROXY:-w-proxy}"
PROXY_SERVER="${PROXY_SERVER:-127.0.0.1:9067}"
TRIES="${TRIES:-40}"
PAUSE="${PAUSE:-10}"
GATE="${GATE:-$(dirname "$(readlink -f "$0")")/wallet_gate.py}"

cd "$WALLETS"
DIRECT="w-direct$N"
PROXY="w-proxy$N"
for w in "$DIRECT" "$PROXY" "gate-$N"; do
  if [ -e "$w" ]; then echo "$w exists" >&2; exit 2; fi
done
cp -a -- "$SRC_DIRECT" "$DIRECT"
cp -a -- "$SRC_PROXY" "$PROXY"

tip() {
  python3 -I -c '
import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "/data.sqlite?mode=ro", uri=True)
t = c.execute("select max(height) from blocks").fetchone()[0]
if t is None:
    sys.exit("no blocks in " + sys.argv[1])
print(t)' "$1"
}

"$DEVTOOL" wallet -w "$DIRECT" sync > "same${N}_d0.log" 2>&1
td="$(tip "$DIRECT")"
tp=""
met=no
for i in $(seq 1 "$TRIES"); do
  "$DEVTOOL" wallet -w "$PROXY" sync -s "$PROXY_SERVER" > "same${N}_p$i.log" 2>&1
  tp="$(tip "$PROXY")"
  echo "try $i: direct $td proxy $tp"
  if [ "$tp" = "$td" ]; then met=yes; break; fi
  if [ "$tp" -gt "$td" ]; then
    "$DEVTOOL" wallet -w "$DIRECT" sync > "same${N}_d$i.log" 2>&1
    td="$(tip "$DIRECT")"
    if [ "$tp" = "$td" ]; then met=yes; break; fi
  fi
  sleep "$PAUSE"
done
if [ "$met" != yes ]; then
  echo "tips never met after $TRIES tries: direct $td proxy $tp" >&2
  exit 1
fi

trap - ERR
set +e
python3 -I "$GATE" "$PROXY" "$DIRECT" --tree-roots "$TREE_ROOTS" --work "gate-$N"
rc=$?
[ "$rc" -le 2 ] || rc=2
exit "$rc"
