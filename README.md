# zwitness

zwitness is a proxy that runs between a Zcash light wallet and a lightwalletd server.
It checks the blocks the server sends against the Zcash peer-to-peer network, and
passes on only those that match.

> [!WARNING]
> Experimental. zwitness has had no independent audit, so do not rely on it to protect
> real funds.

## Why it exists

A light wallet does not download the full blockchain. It asks a lightwalletd server for
**compact blocks**, a reduced form that holds just what a wallet needs to find its notes.
Wallets do some checks of their own, for example that each block links to the one before
it. They still depend on the server for much of what they see.

zwitness reduces that dependence. It gets block headers and full blocks from Zcash peers,
verifies the proof of work, and compares the server's compact blocks with them. If the
server alters a block or makes one up, the comparison fails and the block is not passed
on. The server itself needs no changes.

## How it works

```mermaid
flowchart TD
    W["Light wallet"]
    Z["<b>zwitness</b><br/>on your machine"]
    L["lightwalletd server"]
    P["Zcash P2P peers"]
    L -- "compact blocks" --> Z
    P -- "headers, full blocks" --> Z
    Z -- "checked blocks" --> W
```

1. **Headers.** Starting from a checkpoint in the source code, zwitness verifies every
   header and follows the chain with the most work among those its peers offer, within the
   supported fork limits and peer assumptions described in [SCOPE.txt](SCOPE.txt).
2. **Blocks.** Each compact block must agree with its header: the transaction list, and
   the note commitments, which are the on-chain records of shielded funds. The remaining
   supported compact-block fields are checked against full-block data or stored digest
   witnesses.
3. **Mismatches.** A block that fails a check is not served.
4. **Restarts.** Verified data can be kept on disk. It is checked again each time
   zwitness starts.

SCOPE.txt also describes each check and lists which wallet requests are supported.

## Who it is for

- Technical users who want to run this verification on their own machine without running
  a full node.
- Developers who work on wallets or lightwalletd, or study how the two interact.

Two wallets have been tried so far, both empty:

- `zcash-devtool`, a command-line wallet, in all the sync tests.
- Zkool v6.42.0: first only its sync engine, in a small test program, and then once the real
  Linux app. The app synced and recovered when zwitness was stopped, but its post-quantum
  addresses do not work through zwitness. [PILOT.txt](PILOT.txt) has the details.

Another wallet must at least let you choose the server address, but that alone does not make
it compatible: zwitness does not support every lightwalletd call.

## Quick start

You need:

- Linux x86_64, the only platform tested
- Rust 1.97.1, installed with rustup
- a C compiler and `protoc`, the Protocol Buffers compiler

Build and run:

```bash
git clone https://github.com/erenyegit/zwitness
cd zwitness
cargo +1.97.1 build --release --locked -p zwitness-proxy
./target/release/zwitness --data-dir ./zwitness-data
```

By default zwitness uses the server `https://zec.rocks:443` and listens on
`127.0.0.1:9067`. The first start took three to four minutes in two tests. After each start,
requests that need the newest block return `UNAVAILABLE` until zwitness has caught up.

Then, in another terminal, sync an existing `zcash-devtool` wallet through it:

```bash
zcash-devtool wallet -w WALLET_DIR sync -s 127.0.0.1:9067
```

The wallet's birthday, the height it starts scanning from, must be 3,543,405 or later;
some wallets round it down, see [SCOPE.txt](SCOPE.txt).
[USAGE.txt](USAGE.txt) covers the options, stopping, stored data and tests.

## Scope and limits

- **Not a full node.** zwitness does not independently validate all consensus rules,
  including transaction authorization, value balance and double-spend rules.
- **Mainnet only,** from NU7 activation (height 3,543,405) or NU8 activation (3,685,000).
- **Missing or old data.** An optional [health report](USAGE.txt) shows how old the data is,
  but wallets do not see it, and it cannot prove that the tip is the network's. A server can
  omit transactions from address queries or stop supplying new blocks. A wallet can
  then miss a payment or display a stale or incorrect balance. An output reported as
  unspent may already be spent.
- **Not supported:** post-quantum addresses (`tu1...`), transactions that still wait in the
  mempool, and the server's balance call for transparent addresses.
- **Peers.** It needs at least one connected peer that follows the real network. When the last one is
  lost during the check of the note commitments at the end of an epoch, that check no longer waits
  30 seconds although nobody is connected or being looked for. This is about that check only: the one
  of the very first block still can wait like that. It does not make a sync faster.
- **Privacy.** It does not add any. The server still sees transaction lookups, transparent
  addresses and the transactions you send.
- **Local use.** It limits the expensive full-block checks, per connection and in total. It
  does not limit users, connections, memory or the amount of data, and is not ready to run
  as a public server.
- **Not yet tested:** receiving, spending, balances and note trees with shielded notes. All
  wallets tried so far were empty: a view-only account in `zcash-devtool`, and in the Zkool
  app one account restored from words ([PILOT.txt](PILOT.txt)).
- **One day with one app.** With an empty wallet in Zkool v6.42.0, on one machine, zwitness came back by
  itself from three cut connections and three restarts within 24 hours ([PILOT-DAY.txt](PILOT-DAY.txt)). The app
  was set to sync at every block.
- **Peers that stay connected and do not answer.** In one run of two and a half hours, with the same app
  and an empty wallet, zwitness gave up such peers, said that it had none, and came back by itself when
  others could be reached ([PILOT-SILENT.txt](PILOT-SILENT.txt)). While no peer answered for 15 minutes, the
  wallet stood still, 2 blocks below the height it was told. A relay looked for the peers in both runs,
  more kindly than zwitness does by itself. Peers that answer slowly or wrongly, and a silent
  server, were not tried.
- **Twelve hours as it comes.** In one run with the same app and an empty wallet, zwitness looked for its
  peers itself and the app kept its own rhythm of a sync every 30 blocks. All 58 syncs completed, and
  both programs were restarted once ([PILOT-DEFAULT.txt](PILOT-DEFAULT.txt)). Nothing was cut or silenced on
  purpose, and no sync fell due while zwitness was starting.

See [SCOPE.txt](SCOPE.txt) and [LIMITS.txt](LIMITS.txt) for the full picture.

## What it costs

The extra checks take time, bandwidth and memory. This is one run on mainnet with an empty
wallet, from NU7 activation (height 3,543,405), about 188,000 blocks:

| | Time | zwitness downloads | zwitness sends to the wallet |
|---|---:|---:|---:|
| First start, before a wallet can sync | 116 s | 0.50 GB | – |
| First wallet sync | 255 s | 3.45 GB | 0.14 GB |
| Another new wallet, same blocks | 129 s | under 1 MB | 0.14 GB |
| Following the chain, per sync | 0.2 to 0.8 s | 0.5 MB for 10 blocks | 0.6 MB in 4 syncs |
| Restart with stored data, 3 times | 48 to 80 s | under 1 MB | – |

For comparison, the same wallet synced directly with the server in 79 s and received 0.15 GB.

- **The first two rows add up.** The wallet can start once the preparation is done. Later
  wallets reuse the checks, but the blocks still travel from zwitness to the wallet. If
  zwitness runs on another machine, that is network traffic too.
- **Processor time** is not the time you wait, because several cores work at once: 333 s for
  the preparation, 178 s for the first wallet sync and 250 to 355 s for a restart.
- **Memory and disk.** zwitness used up to 1.85 GB, kept 1.65 GB while it was idle, and stored
  559 MB. An earlier version reached 2.06 GB. These are observations, not limits.

The run was made on 2026-12-30 with the source of commit ed2522e, on a Linux machine with 12
threads that also ran a Zcash node. A first sync depends mostly on the peers: two earlier runs,
with earlier versions, took 175 s and 252 s for the first row, and 175 s and 275 s for the
second. Such runs do not show which version is faster.

Restarts have become shorter since then. With the same recorded data and local peers, five
restarts each, the median went from 63 s to 43 s, and zwitness kept 39 MB more memory afterwards
(29 MB more at the peak). This was not measured on mainnet, and the first start did not get
measurably faster.

After that, the memory zwitness keeps once it is ready went down by about a quarter, from 1,645
to 1,228 MiB, in the same kind of restart with recorded data, five each. Blocks are now kept in
their compact encoded form. That costs about 0.7 s of a restart that takes about half a minute,
less than the time differs from run to run. Serving a block takes more processor time, and going
back after a reorg takes 0.1 to 0.6 s more. This was not measured on mainnet either, and the table above is from before it.

One thread now opens the stored blocks at a restart, where each piece of 1,000 had its own. In eight
more pairs of such restarts that took the memory once ready from 1,226 to 1,120 MiB, about 8.6 % less,
because the allocator keeps less free memory. It does not make a restart faster: in 20 pairs it took
longer in 13, by 1.35 s in the median of the differences, on a machine whose speed changed a lot between
runs. This is recorded data on one machine with glibc 2.39. Another allocator, mainnet and the first
start were not measured, so the same gain cannot be expected there.

[EVIDENCE.txt](EVIDENCE.txt) has all runs, how they were made and the test results.

## Layout

```mermaid
flowchart TD
    proxy["<b>zwitness-proxy</b><br/>the zwitness program"]
    p2p["<b>zwitness-p2p</b><br/>connections to Zcash peers"]
    core["<b>zwitness-core</b><br/>the checks<br/>(no network code)"]
    proxy --> p2p
    proxy --> core
    p2p --> core
```

An arrow means "depends on". `tools/` holds scripts that compare two test wallets.

## Documentation

| File | Contents |
|---|---|
| [USAGE.txt](USAGE.txt) | build, run, stop and test |
| [SCOPE.txt](SCOPE.txt) | what is checked, what is trusted, which calls work |
| [LIMITS.txt](LIMITS.txt) | known limits and what has not been tested |
| [EVIDENCE.txt](EVIDENCE.txt) | test results and measurements |
| [ROADMAP.txt](ROADMAP.txt) | what is planned, and what is not |
| [PILOT.txt](PILOT.txt) | first trial with a wallet app, and the steps still open |
| [PILOT-DAY.txt](PILOT-DAY.txt) | 24 hours with one wallet app and no funds: the plan, made before, and the results |
| [PILOT-SILENT.txt](PILOT-SILENT.txt) | peers that stay connected and do not answer: the plan, fixed before the run, and the results |
| [PILOT-DEFAULT.txt](PILOT-DEFAULT.txt) | 12 hours with nothing set but the address: the plan, fixed before the run, and the results |
| [PRIOR-WORK.txt](PRIOR-WORK.txt) | related projects and how this one differs |
| [THIRD-PARTY.txt](THIRD-PARTY.txt) | third-party material and test data |
| [MANIFEST.sha256](MANIFEST.sha256) | SHA-256 of every other file |

## Licence

zwitness is available under the [MIT licence](LICENSE). Third-party files and dependencies
keep their own licences and notices, listed in [THIRD-PARTY.txt](THIRD-PARTY.txt).

Developed with AI assistance.
