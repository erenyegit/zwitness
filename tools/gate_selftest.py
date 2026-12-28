"""Offline tests of wallet_gate.py and same_height.sh with fake wallets and fake tools (no
network, no real wallet). Exit 0 only if every case gives the expected exit code.

Usage: python3 -I gate_selftest.py NEW_DIR   (wallet_gate.py and same_height.sh next to this)
"""

import os
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "wallet_gate.py")
SYNC = os.path.join(HERE, "same_height.sh")
COLS = ["height", "hash", "time", "sapling_tree", "sapling_commitment_tree_size",
        "orchard_commitment_tree_size", "sapling_output_count", "orchard_action_count",
        "ironwood_commitment_tree_size", "ironwood_action_count"]

FAKE_ROOTS = r'''#!/usr/bin/python3 -I
import os, sys
mode = os.environ.get("FAKE_ROOTS", "equal")
db, h = sys.argv[1], sys.argv[2]
if mode == "fail":
    sys.exit(1)
tag = os.path.basename(db)[0] if mode == "differ" else "x"
for p in ("sapling", "orchard", "ironwood"):
    if mode == "none":
        print(p, "None")
    elif mode == "missing" and p == "ironwood":
        pass
    else:
        v = (p[0] + tag + h).encode().hex()
        print(p, 'Some("' + (v * 8)[:64] + '")')
'''

FAKE_DEVTOOL = r'''#!/bin/bash
# fake zcash-devtool: `wallet -w DIR sync [...]` does nothing, or fails if FAKE_SYNC=fail
[ "${FAKE_SYNC:-ok}" = fail ] && exit 3
exit 0
'''


def wallet(path, tip=105, first=100, cps=(100, 103, 105), pos=None, change=None):
    os.makedirs(path)
    c = sqlite3.connect(os.path.join(path, "data.sqlite"))
    c.execute("create table blocks (" + ", ".join(COLS) + ")")
    for h in range(first, tip + 1):
        row = [h, f"hash{h}", h * 75, "t", h, h, 0, 0, h, 0]
        if change == h:
            row[1] = "other"
        c.execute(f"insert into blocks values ({','.join('?' * len(COLS))})", row)
    for p in ("sapling", "orchard", "ironwood"):
        c.execute(f"create table {p}_tree_checkpoints (checkpoint_id, position)")
        for i in cps:
            c.execute(f"insert into {p}_tree_checkpoints values (?, ?)",
                      (i, (pos or {}).get(i, i * 10)))
    c.commit()
    c.close()


def exe(path, text):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o755)


def main():
    root = os.path.abspath(sys.argv[1])  # same_height.sh changes directory
    os.makedirs(root)
    tool = os.path.join(root, "fake_tree_roots")
    dev = os.path.join(root, "fake_devtool")
    exe(tool, FAKE_ROOTS)
    exe(dev, FAKE_DEVTOOL)
    n = [0]
    results = []

    def gate(case, want, a_kw=None, b_kw=None, mode="equal", missing_b=False):
        n[0] += 1
        d = os.path.join(root, f"g{n[0]}")
        os.makedirs(d)
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        wallet(a, **(a_kw or {}))
        if not missing_b:
            wallet(b, **(b_kw or {}))
        r = subprocess.run(["python3", "-I", GATE, a, b, "--tree-roots", tool,
                            "--work", os.path.join(d, "work")],
                           capture_output=True, text=True, env={**os.environ, "FAKE_ROOTS": mode})
        results.append((case, want, r.returncode, r.stdout.strip().splitlines()[-1:]))

    gate("equal wallets", 0)
    gate("roots differ", 1, mode="differ")
    gate("root tool fails on both", 2, mode="fail")
    gate("roots are None on both", 1, mode="none")
    gate("a pool's root missing", 1, mode="missing")
    gate("tips differ", 1, b_kw={"tip": 104, "cps": (100, 103, 104)})
    gate("a blocks row differs", 1, b_kw={"change": 102})
    gate("tip is no checkpoint", 1, b_kw={"cps": (100, 103)})
    gate("checkpoint at another position", 1, b_kw={"pos": {103: 1}})
    gate("wallet missing", 2, missing_b=True)

    def sync(case, want, direct_kw, proxy_kw, fake_sync="ok", roots="equal"):
        n[0] += 1
        d = os.path.join(root, f"s{n[0]}")
        os.makedirs(d)
        wallet(os.path.join(d, "w-direct"), **direct_kw)
        wallet(os.path.join(d, "w-proxy"), **proxy_kw)
        env = {**os.environ, "WALLETS": d, "DEVTOOL": dev, "TREE_ROOTS": tool, "TRIES": "3",
               "PAUSE": "0", "GATE": GATE, "FAKE_ROOTS": roots, "FAKE_SYNC": fake_sync}
        r = subprocess.run(["bash", SYNC, "1"], capture_output=True, text=True, env=env)
        out = (r.stdout + r.stderr).strip().splitlines()
        results.append((case, want, r.returncode, out[-1:]))

    sync("sync: tips meet, gate passes", 0, {}, {})
    sync("sync: tips never meet", 1, {}, {"tip": 103, "cps": (100, 103)})
    sync("sync: tips meet, roots differ", 1, {}, {}, roots="differ")
    sync("sync: devtool fails", 2, {}, {}, fake_sync="fail")
    dev = os.path.relpath(dev)
    sync("sync: relative path refused", 2, {}, {})

    bad = 0
    for case, want, got, last in results:
        ok = want == got
        bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} {case}: want {want}, got {got}  {last}")
    print(f"{len(results) - bad}/{len(results)} cases as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
