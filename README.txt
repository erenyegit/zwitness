ZWITNESS

zwitness is a proxy that runs between a Zcash light wallet and a lightwalletd server.
It checks the blocks the server sends against the Zcash peer-to-peer network, and
passes on only those that match.

Status: experimental. It has had no independent audit, so do not rely on it to protect
real funds.


WHY IT EXISTS

A light wallet does not download the full blockchain. It asks a lightwalletd server for
compact blocks, a reduced form that holds just what a wallet needs to find its notes.
Wallets do some checks of their own, for example that each block links to the one before
it. They still depend on the server for much of what they see.

zwitness reduces that dependence. It gets block headers and full blocks from Zcash peers,
verifies the proof of work, and compares the server's compact blocks with them. If the
server alters a block or makes one up, the comparison fails and the block is not passed
on. The server itself needs no changes.


HOW IT WORKS

    wallet  -->  zwitness  -->  lightwalletd      compact blocks, queries
                           -->  Zcash P2P peers   headers, full blocks

1. Headers. Starting from a checkpoint in the source code, zwitness verifies every header
   and follows the chain with the most work among those its peers offer.
2. Blocks. Each compact block must agree with its header: the transaction list, and the
   note commitments, which are the on-chain records of shielded funds. The other fields a
   wallet reads are compared with the full block from a peer.
3. Mismatches. A block that fails a check is not served.
4. Restarts. Verified data can be kept on disk. It is checked again each time zwitness
   starts.

SCOPE.txt describes the checks and lists which wallet requests are supported.


WHO IT IS FOR

- Technical users who want to run this verification on their own machine without running
  a full node.
- Developers who work on wallets or lightwalletd, or study how the two interact.

The only wallet tested so far is zcash-devtool, a command-line wallet. Another wallet
must at least let you choose the server address, but that alone does not make it
compatible: zwitness does not support every lightwalletd call.


QUICK START

You need:
- Linux x86_64, the only platform tested
- Rust 1.97.1, installed with rustup
- a C compiler and protoc, the Protocol Buffers compiler

Build and run:

    git clone https://github.com/erenyegit/zwitness
    cd zwitness
    cargo +1.97.1 build --release --locked -p zwitness-proxy
    ./target/release/zwitness --data-dir ./zwitness-data

By default zwitness uses the server https://zec.rocks:443 and listens on 127.0.0.1:9067.
The first start took about three minutes in one test. Until the first blocks are verified,
wallet requests return UNAVAILABLE.

Then, in another terminal, sync an existing zcash-devtool wallet through it:

    zcash-devtool wallet -w WALLET_DIR sync -s 127.0.0.1:9067

The wallet's birthday, the height it starts scanning from, must be 3,543,405 or later.
USAGE.txt covers the options, stopping, stored data and tests.


SCOPE AND LIMITS

- Not a full node. zwitness does not independently validate all consensus rules, including
  transaction authorization, value balance and double-spend rules.
- Mainnet only, from NU7 activation (height 3,543,405) or NU8 activation (3,685,000).
- The proxy has no dedicated health or data-age warning. A server can omit transactions
  from address queries or stop supplying new blocks. A wallet can then miss a payment or
  display a stale or incorrect balance. An output reported as unspent may already be
  spent.
- It needs at least one connected peer that follows the real network.
- It does not add privacy. The server still sees transaction lookups, transparent
  addresses and the transactions you send.
- It is meant for local use. It has no request limits and is not ready to run as a public
  server.
- Only syncing with an empty, view-only account has been tested. Receiving and spending
  have not.

See SCOPE.txt and LIMITS.txt for the full picture.


WHAT IT COSTS

The extra checks take time, bandwidth and memory. This is one first sync of about 179,000
blocks:

                              with zwitness     directly
    zwitness preparation      165 s             -
    wallet sync               219 s             47 s
    data received             4.4 GB            0.15 GB

zwitness used up to 1.9 GB of memory and stored 534 MB. The wallet can start syncing once
the preparation is done, so the two times add up.

This was a single run on 2026-12-27, before the project was renamed to zwitness. The two
syncs ran one after the other, not under identical conditions, so read the numbers as an
example and not as a benchmark. In the comparison that followed, the block records in both
wallets were the same, and so were the note tree roots that were compared. EVIDENCE.txt
has the details and the test results.


DOCUMENTATION

    USAGE.txt         build, run, stop and test
    SCOPE.txt         what is checked, what is trusted, which calls work
    LIMITS.txt        known limits and what has not been tested
    EVIDENCE.txt      test results and measurements
    PRIOR-WORK.txt    related projects and how this one differs
    THIRD-PARTY.txt   third-party material and test data
    MANIFEST.sha256   SHA-256 of every other file


LICENCE

zwitness is available under the MIT licence (see LICENSE). Third-party files and
dependencies keep their own licences and notices, listed in THIRD-PARTY.txt.

Developed with AI assistance.
