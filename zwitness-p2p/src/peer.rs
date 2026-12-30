//! One connection to a Zcash peer.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zwitness_core::Error;
use zwitness_core::chain::HeaderChain;
use zwitness_core::error::Result;
use zwitness_core::header::BlockHeader;
use zwitness_core::params::HEADER_SIZE;
use zwitness_core::util::sha256d;

use crate::codec::{self, MSG_BLOCK, PROTOCOL_VERSION, VersionInfo};

pub const USER_AGENT: &str = "/zwitness-p2p:0.1.0/";
/// Peers below this version cannot follow NU8; same as our own version.
pub const MIN_PEER_VERSION: u32 = PROTOCOL_VERSION;

pub struct Peer {
    stream: TcpStream,
    pub addr: SocketAddr,
    pub info: VersionInfo,
    timeout: Duration,
    /// A competing branch this peer has sent part of (`sync::sync_from_peer_for`).
    pub(crate) branch: Option<HeaderChain>,
    /// See [`Peer::has_more_headers`].
    pub(crate) more: bool,
    /// See [`Peer::waited_for_headers`].
    waited: Duration,
}

fn io_err(e: std::io::Error) -> Error {
    Error::Malformed(format!("peer i/o: {e}"))
}

/// Reads from the stream with every `read` call bounded by `deadline`. The socket read timeout
/// alone bounds each call, not a whole message: a peer sending a byte now and then would keep
/// `read_exact` going for ever.
struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "deadline passed while reading a message",
            ));
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

fn fresh_nonce() -> u64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    (t.as_nanos() as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15
}

impl Peer {
    /// True if the last headers taken from this peer filled a whole message and it was not
    /// asked, or did not answer, since then: it has more, as far as anyone can tell.
    pub fn has_more_headers(&self) -> bool {
        self.more
    }

    /// How long all answers with headers from this peer took to arrive, together. The time to
    /// check them is not in it: that says nothing about the peer.
    pub fn waited_for_headers(&self) -> Duration {
        self.waited
    }

    /// Connects and completes the version/verack handshake.
    pub fn connect(addr: SocketAddr, timeout: Duration) -> Result<Peer> {
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(io_err)?;
        stream.set_read_timeout(Some(timeout)).map_err(io_err)?;
        stream.set_write_timeout(Some(timeout)).map_err(io_err)?;
        stream.set_nodelay(true).ok();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let nonce = fresh_nonce();
        let mut peer = Peer {
            stream,
            addr,
            info: VersionInfo {
                version: 0,
                services: 0,
                nonce: 0,
                user_agent: String::new(),
                start_height: 0,
            },
            timeout,
            branch: None,
            more: false,
            waited: Duration::ZERO,
        };
        peer.send(
            "version",
            &codec::version_payload(nonce, now, USER_AGENT, 0),
        )?;
        let deadline = Instant::now() + timeout;
        let (mut got_version, mut got_verack) = (false, false);
        while !(got_version && got_verack) {
            if Instant::now() > deadline {
                return Err(Error::Malformed("handshake timeout".into()));
            }
            let (cmd, payload) = peer.recv_raw(deadline)?;
            match cmd.as_str() {
                "version" if !got_version => {
                    let info = codec::parse_version(&payload)?;
                    if info.nonce == nonce {
                        return Err(Error::Malformed("connected to ourselves".into()));
                    }
                    if info.version < MIN_PEER_VERSION {
                        return Err(Error::Unsupported(format!(
                            "peer protocol version {}",
                            info.version
                        )));
                    }
                    peer.info = info;
                    got_version = true;
                    peer.send("verack", &[])?;
                }
                "verack" => got_verack = true,
                "reject" => return Err(Error::Malformed("peer rejected our version".into())),
                _ => {}
            }
        }
        Ok(peer)
    }

    fn send(&mut self, cmd: &str, payload: &[u8]) -> Result<()> {
        self.stream
            .write_all(&codec::encode(cmd, payload))
            .map_err(io_err)
    }

    /// The next message, which must have arrived completely by `deadline`.
    fn recv_raw(&mut self, deadline: Instant) -> Result<(String, Vec<u8>)> {
        let mut r = DeadlineReader {
            stream: &self.stream,
            deadline,
        };
        codec::read_message(&mut r).map_err(io_err)?
    }

    /// Next message that is not housekeeping; answers pings on the way.
    fn recv(&mut self, deadline: Instant) -> Result<(String, Vec<u8>)> {
        loop {
            if Instant::now() > deadline {
                return Err(Error::Malformed("peer response timeout".into()));
            }
            let (cmd, payload) = self.recv_raw(deadline)?;
            match cmd.as_str() {
                "ping" if payload.len() == 8 => self.send("pong", &payload)?,
                "ping" | "pong" | "addr" | "addrv2" | "inv" | "sendheaders" | "sendaddrv2"
                | "getaddr" | "getheaders" | "getblocks" | "feefilter" | "mempool" | "tx"
                | "verack" => {}
                _ => return Ok((cmd, payload)),
            }
        }
    }

    /// Handles whatever an idle connection has received so far, without waiting: answers
    /// pings, drops everything else (gossip, late answers to requests that timed out). Zebra
    /// pings every 59 s and closes a connection that does not answer within 20 s
    /// (`HEARTBEAT_INTERVAL`, `REQUEST_TIMEOUT`), so a pooled peer must be serviced at least
    /// that often. Returns the number of messages handled.
    ///
    /// One call takes at most the peer timeout: messages that keep coming after it are left for
    /// the next call, and a message still incomplete then is an error.
    pub fn service_idle(&mut self) -> Result<usize> {
        let deadline = Instant::now() + self.timeout;
        let mut handled = 0;
        loop {
            if Instant::now() >= deadline {
                return Ok(handled);
            }
            self.stream.set_nonblocking(true).map_err(io_err)?;
            let mut b = [0u8; 1];
            let r = self.stream.peek(&mut b);
            self.stream.set_nonblocking(false).map_err(io_err)?;
            match r {
                Ok(0) => return Err(Error::Malformed("peer closed the connection".into())),
                Ok(_) => {
                    // a message has started arriving; it must be complete by the deadline
                    let (cmd, payload) = self.recv_raw(deadline)?;
                    if cmd == "ping" && payload.len() == 8 {
                        self.send("pong", &payload)?;
                    }
                    handled += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(handled),
                Err(e) => return Err(io_err(e)),
            }
        }
    }

    /// Up to 160 headers following the first locator hash the peer knows.
    pub fn get_headers(&mut self, locator: &[[u8; 32]]) -> Result<Vec<BlockHeader>> {
        let t0 = Instant::now();
        self.send("getheaders", &codec::getheaders_payload(locator))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let (cmd, payload) = self.recv(deadline)?;
            if cmd == "headers" {
                self.waited += t0.elapsed();
                return codec::parse_headers(&payload);
            }
        }
    }

    /// Addresses of other nodes the peer knows (`getaddr`; Zebra answers with a shuffled part
    /// of its address book, at most 1000). Small unsolicited `addr` messages (a node announcing
    /// itself) are collected too; returns once a larger answer arrives or the timeout passes.
    pub fn get_addr(&mut self) -> Result<Vec<SocketAddr>> {
        self.send("getaddr", &[])?;
        let deadline = Instant::now() + self.timeout;
        let mut out = Vec::new();
        while Instant::now() < deadline {
            let (cmd, payload) = match self.recv_raw(deadline) {
                Ok(m) => m,
                Err(_) if !out.is_empty() => break,
                Err(e) => return Err(e),
            };
            match cmd.as_str() {
                "ping" if payload.len() == 8 => self.send("pong", &payload)?,
                "addr" => {
                    let a = codec::parse_addr(&payload)?;
                    let big = a.len() > 1;
                    out.extend(a);
                    if big {
                        break;
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The serialized blocks with these hashes, in the same order, one `getdata` at a time.
    /// See [`Self::fetch_blocks`].
    pub fn get_blocks(&mut self, hashes: &[[u8; 32]]) -> Result<Vec<Vec<u8>>> {
        self.fetch_blocks(hashes, 1)
    }

    /// The serialized blocks with these hashes, in the same order. A block is matched to a
    /// request by the hash of its first 1487 bytes; nothing else is verified here.
    ///
    /// Requests go out as `getdata` messages of at most 16 hashes, with up to `depth` of them
    /// outstanding. A Zebra peer handles one request per connection at a time and answers in
    /// order, so the next request is already queued when it finishes one (no idle round trip).
    /// It sends at most about 1 MB of blocks per `getdata` and silently skips the rest
    /// ([`codec::GETDATA_SENT_BYTES_LIMIT`]); skipped hashes are requested again. Every received
    /// block resets the timeout, and every round delivers at least one block, so this ends.
    pub fn fetch_blocks(&mut self, hashes: &[[u8; 32]], depth: usize) -> Result<Vec<Vec<u8>>> {
        let mut got = std::collections::HashMap::new();
        let put = |h, b| {
            got.insert(h, b);
            Ok(())
        };
        self.fetch_blocks_into(hashes, depth, |_| true, put)?;
        hashes
            .iter()
            .map(|h| {
                got.get(h)
                    .cloned()
                    .ok_or_else(|| Error::Malformed("a requested block is missing".into()))
            })
            .collect()
    }

    /// Like [`Self::fetch_blocks`], for blocks that another peer may bring as well. `wanted` is
    /// asked about each block right before it is requested, and what it does not want is left
    /// out. `put` gets each block as it arrives (at most once each); an error from it ends the
    /// fetch. The answers to requests already sent (at most `depth`) are always read, so that
    /// the connection can be used for the next request.
    pub fn fetch_blocks_into(
        &mut self,
        hashes: &[[u8; 32]],
        depth: usize,
        wanted: impl Fn(&[u8; 32]) -> bool,
        mut put: impl FnMut([u8; 32], Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        use std::collections::{HashSet, VecDeque};
        struct Sent {
            hashes: Vec<[u8; 32]>,
            bytes: usize,
        }
        let depth = depth.max(1);
        let mut todo: VecDeque<[u8; 32]> = hashes.iter().copied().collect();
        let mut got: HashSet<[u8; 32]> = HashSet::new();
        let mut sent: VecDeque<Sent> = VecDeque::new();
        let mut deadline = Instant::now() + self.timeout;
        // puts the hashes of a finished request that did not arrive back at the front
        let requeue = |r: Sent, todo: &mut VecDeque<[u8; 32]>, got: &HashSet<[u8; 32]>| {
            for h in r.hashes.into_iter().rev() {
                if !got.contains(&h) && !todo.contains(&h) {
                    todo.push_front(h);
                }
            }
        };
        loop {
            while sent.len() < depth {
                todo.retain(&wanted);
                if todo.is_empty() {
                    break;
                }
                let n = todo.len().min(codec::GETDATA_MAX_BLOCK_COUNT);
                let hs: Vec<[u8; 32]> = todo.drain(..n).collect();
                self.send("getdata", &codec::inv_payload(MSG_BLOCK, &hs))?;
                sent.push_back(Sent {
                    hashes: hs,
                    bytes: 0,
                });
            }
            if sent.is_empty() {
                return Ok(());
            }
            let (cmd, payload) = self.recv(deadline)?;
            match cmd.as_str() {
                "block" if payload.len() >= HEADER_SIZE => {
                    let h = sha256d(&payload[..HEADER_SIZE]);
                    if got.contains(&h) {
                        continue;
                    }
                    let Some(pos) = sent.iter().position(|r| r.hashes.contains(&h)) else {
                        continue; // not asked for (or asked for before and already re-queued)
                    };
                    // answers come in request order: the requests before this one are finished
                    for _ in 0..pos {
                        let r = sent.pop_front().unwrap();
                        requeue(r, &mut todo, &got);
                    }
                    let r = sent.front_mut().unwrap();
                    r.bytes += payload.len();
                    got.insert(h);
                    put(h, payload)?;
                    deadline = Instant::now() + self.timeout;
                    let complete = r.hashes.iter().all(|x| got.contains(x));
                    if complete || r.bytes >= codec::GETDATA_SENT_BYTES_LIMIT {
                        let r = sent.pop_front().unwrap();
                        requeue(r, &mut todo, &got);
                    }
                }
                "notfound"
                    if codec::parse_inv(&payload)?
                        .iter()
                        .any(|(_, h)| sent.iter().any(|r| r.hashes.contains(h))) =>
                {
                    return Err(Error::Malformed(
                        "peer does not have a requested block".into(),
                    ));
                }
                _ => {}
            }
        }
    }

    /// The serialized block with this hash. Not verified here.
    pub fn get_block(&mut self, hash: [u8; 32]) -> Result<Vec<u8>> {
        self.send("getdata", &codec::inv_payload(MSG_BLOCK, &[hash]))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let (cmd, payload) = self.recv(deadline)?;
            match cmd.as_str() {
                "block" => return Ok(payload),
                "notfound" if codec::parse_inv(&payload)?.iter().any(|(_, h)| *h == hash) => {
                    return Err(Error::Malformed("peer does not have the block".into()));
                }
                _ => {}
            }
        }
    }
}
