"""Pass/fail check that two wallet DBs (zcash-devtool, zcash_client_sqlite) hold the same chain
state at the same tip. Exit 0 only when every check below holds; 1 when something differs or
is missing; 2 when the check itself cannot run (bad arguments, unreadable DB, tool failure).

Checks:
  1. both wallets have blocks and the same tip height;
  2. every row of `blocks` is equal (all columns);
  3. for each pool (sapling, orchard, ironwood): the tip is a checkpoint in both, and every
     checkpoint id both have is at the same position;
  4. for each checked height (the tip and the oldest common checkpoint), `tree_roots` exits 0
     on both and prints a root (Some, 32 bytes hex) for all three pools, and the roots are equal.

Not covered: notes, nullifiers, transactions, balances (the scanning caches and the shard blobs
can differ with the scan history; see the roots instead).

The DBs are opened read-only; `tree_roots` (which takes a write transaction) runs on copies
made with SQLite's backup API under --work (a new directory; nothing is deleted).

Usage: python3 -I wallet_gate.py WALLET_A WALLET_B --tree-roots TOOL --work NEW_DIR
"""

import argparse
import os
import re
import sqlite3
import subprocess
import sys

POOLS = ("sapling", "orchard", "ironwood")
ROOT_LINE = re.compile(r'^(sapling|orchard|ironwood)\s+Some\("([0-9a-f]{64})"\)$')


class Unusable(Exception):
    pass


def open_ro(wallet):
    path = os.path.join(wallet, "data.sqlite")
    if not os.path.isfile(path):
        raise Unusable(f"{path}: no such file")
    try:
        return sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.Error as e:
        raise Unusable(f"{path}: {e}")


def roots(tool, db_copy, height):
    """The three roots `tool` prints for `db_copy` at `height`, or Unusable."""
    try:
        r = subprocess.run([tool, db_copy, str(height)], capture_output=True, text=True,
                           timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Unusable(f"{tool}: {e}")
    if r.returncode != 0:
        raise Unusable(f"{tool} {db_copy} {height}: exit {r.returncode}: {r.stderr.strip()[-300:]}")
    found = {}
    for line in r.stdout.splitlines():
        m = ROOT_LINE.match(line.strip())
        if m:
            found[m.group(1)] = m.group(2)
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--tree-roots", required=True)
    ap.add_argument("--work", required=True)
    args = ap.parse_args()
    failures = []

    def fail(msg):
        failures.append(msg)
        print("FAIL", msg)

    try:
        os.makedirs(args.work)  # must be new
    except OSError as e:
        raise Unusable(f"--work {args.work}: {e}")
    ca, cb = open_ro(args.a), open_ro(args.b)
    try:
        ta = ca.execute("select max(height) from blocks").fetchone()[0]
        tb = cb.execute("select max(height) from blocks").fetchone()[0]
    except sqlite3.Error as e:
        raise Unusable(f"blocks: {e}")
    print(f"tips: {ta} {tb}")
    if ta is None or tb is None:
        fail("a wallet has no blocks")
        return failures
    if ta != tb:
        fail(f"tips differ: {ta} vs {tb}")
        return failures
    tip = ta

    cols_a = [r[1] for r in ca.execute("pragma table_info(blocks)")]
    cols_b = [r[1] for r in cb.execute("pragma table_info(blocks)")]
    if cols_a != cols_b:
        fail(f"blocks columns differ: {cols_a} vs {cols_b}")
    else:
        ra = ca.execute("select * from blocks order by height").fetchall()
        rb = cb.execute("select * from blocks order by height").fetchall()
        if len(ra) != len(rb):
            fail(f"blocks rows: {len(ra)} vs {len(rb)}")
        diff = [x[0] for x, y in zip(ra, rb) if x != y]
        if diff:
            fail(f"{len(diff)} blocks rows differ, first at {diff[0]}")
        print(f"blocks: {len(ra)} rows, {len(diff)} differ")

    common_ids = None
    for p in POOLS:
        q = f"select checkpoint_id, position from {p}_tree_checkpoints"
        try:
            pa, pb = dict(ca.execute(q).fetchall()), dict(cb.execute(q).fetchall())
        except sqlite3.Error as e:
            raise Unusable(f"{p} checkpoints: {e}")
        for name, cp in (("a", pa), ("b", pb)):
            if tip not in cp:
                fail(f"{p}: tip {tip} is not a checkpoint in wallet {name}")
        common = set(pa) & set(pb)
        moved = sorted(i for i in common if pa[i] != pb[i])
        if moved:
            fail(f"{p}: {len(moved)} common checkpoints at other positions, first {moved[0]}")
        print(f"{p} checkpoints: {len(pa)} {len(pb)}, common {len(common)}, moved {len(moved)}")
        common_ids = common if common_ids is None else common_ids & common
    if failures:
        return failures

    heights = sorted({tip, min(common_ids)})
    copies = []
    for name, c in (("a", ca), ("b", cb)):
        dst = os.path.join(args.work, f"{name}.sqlite")
        with sqlite3.connect(dst) as d:
            c.backup(d)
        copies.append(dst)
    for h in heights:
        got = [roots(args.tree_roots, db, h) for db in copies]
        for name, g in zip("ab", got):
            missing = [p for p in POOLS if p not in g]
            if missing:
                fail(f"roots at {h}: wallet {name} has no root for {', '.join(missing)}")
        for p in POOLS:
            x, y = got[0].get(p), got[1].get(p)
            if x is not None and y is not None and x != y:
                fail(f"roots at {h}: {p} differs: {x} vs {y}")
        print(f"roots at {h}: " + ", ".join(f"{p} {got[0].get(p, '-')[:16]}" for p in POOLS))
    return failures


if __name__ == "__main__":
    try:
        f = main()
    except Unusable as e:
        print("ERROR", e)
        sys.exit(2)
    if f:
        print(f"RESULT: {len(f)} check(s) failed")
        sys.exit(1)
    print("RESULT: all checks passed")
    sys.exit(0)
