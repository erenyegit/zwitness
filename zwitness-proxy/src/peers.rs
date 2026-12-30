//! A small pool of P2P connections shared by the syncer and the full-block checks.
//!
//! Zebra accepts one connection per IP and refuses a reconnect within 119 s
//! (`DEFAULT_MAX_CONNS_PER_IP`, `MIN_PEER_RECONNECTION_DELAY`), so connections are kept and
//! reused, and an address is not retried for 130 s.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zwitness_p2p::Peer;

use crate::PeerSource;

const RETRY_AFTER: Duration = Duration::from_secs(130);

struct Inner {
    idle: Vec<Peer>,
    in_use: HashSet<SocketAddr>,
    tried: HashMap<SocketAddr, Instant>,
    /// callers of `take_first` waiting now
    first: usize,
}

pub struct PeerPool {
    inner: Mutex<Inner>,
    source: PeerSource,
    target: usize,
    timeout: Duration,
    /// held by the search of [`PeerPool::refill_except`] under way
    searching: Mutex<()>,
}

impl PeerPool {
    pub fn new(source: PeerSource, target: usize, timeout: Duration) -> Self {
        PeerPool {
            inner: Mutex::new(Inner {
                idle: Vec::new(),
                in_use: HashSet::new(),
                tried: HashMap::new(),
                first: 0,
            }),
            source,
            target,
            timeout,
            searching: Mutex::new(()),
        }
    }

    /// Connected peers (idle or busy).
    pub fn connected(&self) -> usize {
        self.inner.lock().unwrap().in_use.len()
    }

    /// Addresses of the connected peers (idle or busy).
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.inner.lock().unwrap().in_use.iter().copied().collect()
    }

    /// [`Self::take_except`] for the syncer: while it waits, a peer that comes back goes to it,
    /// not to a full-block check. Wallet requests can keep every peer busy, and without new
    /// headers the proxy would fall behind.
    pub fn take_first(&self, avoid: &[SocketAddr], wait: Duration) -> Option<Peer> {
        self.inner.lock().unwrap().first += 1;
        let p = self.wait_for(avoid, wait, 0);
        self.inner.lock().unwrap().first -= 1;
        p
    }

    /// True while the syncer waits for a peer.
    pub fn syncer_waits(&self) -> bool {
        self.inner.lock().unwrap().first > 0
    }

    /// Takes an idle peer, waiting up to `wait` for one to come back.
    pub fn take(&self, wait: Duration) -> Option<Peer> {
        self.take_except(&[], wait)
    }

    /// Takes an idle peer whose address is not in `avoid`, waiting up to `wait` for one to
    /// come back. Returns `None` at once when every connected peer is in `avoid`.
    pub fn take_except(&self, avoid: &[SocketAddr], wait: Duration) -> Option<Peer> {
        self.wait_for(avoid, wait, 1)
    }

    /// Leaves `leave` idle peers to each caller of `take_first`.
    fn wait_for(&self, avoid: &[SocketAddr], wait: Duration, leave: usize) -> Option<Peer> {
        let end = Instant::now() + wait;
        loop {
            {
                let mut g = self.inner.lock().unwrap();
                if g.idle.len() > leave * g.first
                    && let Some(i) = g.idle.iter().rposition(|p| !avoid.contains(&p.addr))
                {
                    return Some(g.idle.remove(i));
                }
                if !avoid.is_empty() && g.in_use.iter().all(|a| avoid.contains(a)) {
                    return None;
                }
            }
            if Instant::now() >= end {
                return None;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Returns a peer that is still usable.
    pub fn put(&self, p: Peer) {
        self.inner.lock().unwrap().idle.insert(0, p);
    }

    /// Forgets a peer after an error (the connection is closed when it is dropped).
    pub fn drop_peer(&self, p: Peer) {
        self.inner.lock().unwrap().in_use.remove(&p.addr);
    }

    /// Services every idle peer once (answers pings, drops gossip); peers that fail are
    /// forgotten. Busy peers are serviced by whoever is using them. All at once, and each peer
    /// is back in the pool as soon as it is done: one that keeps sending can take the whole
    /// peer timeout, and must not make the others miss their pings or be missing meanwhile.
    pub fn keepalive(&self) {
        let idle: Vec<Peer> = std::mem::take(&mut self.inner.lock().unwrap().idle);
        self.service(idle, |p| self.put(p));
    }

    /// Services peers held by the caller, at once; returns the ones still usable.
    pub fn service_held(&self, held: Vec<Peer>) -> Vec<Peer> {
        let ok = Mutex::new(Vec::with_capacity(held.len()));
        self.service(held, |p| ok.lock().unwrap().push(p));
        ok.into_inner().unwrap()
    }

    fn service(&self, peers: Vec<Peer>, ok: impl Fn(Peer) + Sync) {
        thread::scope(|s| {
            for mut p in peers {
                let ok = &ok;
                s.spawn(move || match p.service_idle() {
                    Ok(_) => ok(p),
                    Err(e) => {
                        eprintln!("[peers] {} dropped while idle: {e}", p.addr);
                        self.drop_peer(p);
                    }
                });
            }
        });
    }

    /// Connects new peers in parallel until `target` are connected or candidates run out.
    pub fn refill(&self) -> usize {
        self.search(&[])
    }

    /// [`Self::refill`] without the addresses in `avoid`, unless such a search is still under
    /// way: with silent addresses one can take longer than the time until the next is due.
    pub fn refill_except(&self, avoid: &[SocketAddr]) -> usize {
        let Ok(_one) = self.searching.try_lock() else {
            return 0;
        };
        self.search(avoid)
    }

    fn search(&self, avoid: &[SocketAddr]) -> usize {
        if self.connected() >= self.target {
            return 0;
        }
        // without the lock: DNS can take long, and the health report needs the pool meanwhile
        let all: Vec<SocketAddr> = match &self.source {
            PeerSource::Fixed(v) => v.clone(),
            PeerSource::Seeds => zwitness_p2p::seeds::resolve_mainnet()
                .into_iter()
                .map(|(a, _)| a)
                .collect(),
        };
        let candidates: Vec<SocketAddr> = {
            let mut g = self.inner.lock().unwrap();
            let now = Instant::now();
            g.tried.retain(|_, t| now.duration_since(*t) < RETRY_AFTER);
            let fresh: Vec<SocketAddr> = all
                .into_iter()
                .filter(|a| {
                    !g.in_use.contains(a)
                        && !avoid.contains(a)
                        && (!g.tried.contains_key(a) || matches!(self.source, PeerSource::Fixed(_)))
                })
                .take(48)
                .collect();
            for a in &fresh {
                g.tried.insert(*a, now);
            }
            fresh
        };
        let (tx, rx) = mpsc::channel();
        for a in candidates {
            let tx = tx.clone();
            let timeout = self.timeout;
            thread::spawn(move || {
                let _ = tx.send(Peer::connect(a, timeout));
            });
        }
        drop(tx);
        let mut added = 0;
        for p in rx.into_iter().flatten() {
            let mut g = self.inner.lock().unwrap();
            if g.in_use.len() < self.target && g.in_use.insert(p.addr) {
                g.idle.push(p);
                added += 1;
            }
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    use super::PeerPool;
    use crate::PeerSource;

    /// A search can take longer than the time until the next one is due.
    #[test]
    fn one_search_for_peers_at_a_time() {
        // takes connections and never says a word
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let source = PeerSource::Fixed(vec![silent.local_addr().unwrap()]);
        let pool = PeerPool::new(source, 8, Duration::from_secs(2));
        let ended = AtomicUsize::new(0);
        let mut held = Vec::new();
        std::thread::scope(|s| {
            let search = || {
                pool.refill_except(&[]);
                ended.fetch_add(1, SeqCst);
            };
            s.spawn(search);
            let t0 = Instant::now();
            while held.is_empty() && t0.elapsed() < Duration::from_secs(1) {
                held.extend(silent.accept());
            }
            // the first one still waits for an answer
            for _ in 0..3 {
                s.spawn(search);
            }
            while ended.load(SeqCst) < 3 && t0.elapsed() < Duration::from_millis(1_500) {
                std::thread::sleep(Duration::from_millis(5));
            }
            held.extend(std::iter::from_fn(|| silent.accept().ok()));
            assert_eq!((held.len(), ended.load(SeqCst)), (1, 3));
        });
    }
}
