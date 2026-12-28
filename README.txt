ZWITNESS
Experimental verifying proxy for Zcash light wallets.

This is an experimental source release. No outside audit has been done. Do not rely on it for money.

WHAT IT DOES
A light wallet normally believes what its lightwalletd server sends. zwitness runs next to the
wallet and offers the lightwalletd protocol, except for some calls listed in SCOPE.txt. It fetches
compact blocks from an ordinary lightwalletd server, fetches block headers and full blocks from
Zcash peers, and passes a block on to the wallet only if the two agree and the headers carry valid
proof of work.

    wallet  -->  zwitness (your machine)  -->  lightwalletd server   (compact blocks, queries)
                                          -->  Zcash P2P peers       (headers, full blocks)

No lightwalletd changes are required. The wallet must let you set a custom server address, but that
alone does not mean it will work: compatibility depends on the calls the wallet uses, and some are
not supported (SCOPE.txt). So far only zcash-devtool, a command-line wallet, has been tested. No
mobile or desktop wallet app has been tried.

NETWORK
Zcash mainnet only, from height 3,543,405 (NU7 activation) on. Older wallets are not supported.

QUICK START (details in USAGE.txt)
    cargo +1.97.1 build --release --locked -p zwitness-proxy
    ./target/release/zwitness --data-dir ./zwitness-data
Then point the wallet at 127.0.0.1:9067. Stop it with Ctrl-C.

WHO MIGHT USE IT, AND WHY
- Someone who uses a light wallet with a custom server setting, cannot run a full node, and wants
  altered or made-up blocks from the server to be refused.
- Developers who want to compare what a lightwalletd server sends with the chain.

WHAT IT CANNOT DO
It does not make a wallet private. It cannot tell that a server has left out a transaction in an
answer about an address, that its data is fresh, or that a balance is right. Receiving and spending
with a funded wallet were not tried. It trusts a checkpoint in the source, and it needs at least one
connected peer that follows the network's chain. SCOPE.txt says what is and is not checked, and
LIMITS.txt lists the known limits.

WHY LOCAL, OR A FEW TRUSTED USERS
There is no limit on requests, memory or CPU time per client, no health signal, and the link from
the wallet is unencrypted unless you configure TLS. By default it listens on 127.0.0.1 only. It is
not built to be a public server.

WHAT IT COSTS
It is slower than using the server directly and uses more disk, network and memory. In one measured
first sync, made before the project was renamed (EVIDENCE.txt), the proxy needed 165 s before the
wallet could start, and the wallet then needed 219 s, against 47 s without the proxy.

FILES
LICENSE          MIT licence of this project
SCOPE.txt        what is checked, what is trusted, which calls work
USAGE.txt        build, run, stop, test
LIMITS.txt       known limits and what has not been tested
EVIDENCE.txt     test results and measurements, with source and binary hashes
PRIOR-WORK.txt   related projects and how this one differs, with sources
THIRD-PARTY.txt  third-party material, test data and licence notes
tools/           scripts that compare two test wallets
MANIFEST.sha256  SHA-256 of every other file

NAMES
The program is zwitness. The source has three Rust packages: zwitness-core (checks), zwitness-p2p
(peer connections) and zwitness-proxy (the program). They are not published on crates.io.

LICENCE
MIT, see LICENSE. The two protocol files in zwitness-proxy/proto/ have their own MIT notice. The
Rust crates that cargo downloads keep their own licences (THIRD-PARTY.txt).

Developed with AI assistance.
