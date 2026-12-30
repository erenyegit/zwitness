//! A small pool of P2P connections shared by the syncer and the full-block checks.
//!
//! Zebra accepts one connection per IP and refuses a reconnect within 119 s
//! (`DEFAULT_MAX_CONNS_PER_IP`, `MIN_PEER_RECONNECTION_DELAY`), so connections are kept and
//! reused, and an address is not retried for 130 s.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Condvar, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zwitness_p2p::Peer;

use crate::PeerSource;

const RETRY_AFTER: Duration = Duration::from_secs(130);

struct Inner {
    idle: Vec<Peer>,
    in_use: HashSet<SocketAddr>,
    tried: HashMap<SocketAddr, Instant>,
    /// for each caller of `take_first` waiting now, the addresses it does not want
    first: Vec<Vec<SocketAddr>>,
}

pub struct PeerPool {
    inner: Mutex<Inner>,
    source: PeerSource,
    target: usize,
    timeout: Duration,
    searches: Mutex<Searches>,
    search_ended: Condvar,
}

/// Searches for peers begun and ended so far. At most one is under way, whoever asked for it.
#[derive(Default)]
struct Searches {
    begun: u64,
    ended: u64,
}

/// The search under way. It ends with this value, also when it panics.
struct Search<'a>(&'a PeerPool);

impl Drop for Search<'_> {
    fn drop(&mut self) {
        self.0.searches.lock().unwrap().ended += 1;
        self.0.search_ended.notify_all();
    }
}

impl PeerPool {
    pub fn new(source: PeerSource, target: usize, timeout: Duration) -> Self {
        PeerPool {
            inner: Mutex::new(Inner {
                idle: Vec::new(),
                in_use: HashSet::new(),
                tried: HashMap::new(),
                first: Vec::new(),
            }),
            source,
            target,
            timeout,
            searches: Mutex::default(),
            search_ended: Condvar::new(),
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
        self.inner.lock().unwrap().first.push(avoid.to_vec());
        let p = self.wait_for(avoid, wait, true);
        let mut g = self.inner.lock().unwrap();
        let i = g.first.iter().position(|a| a == avoid);
        g.first.swap_remove(i.expect("added above"));
        p
    }

    /// True while the syncer waits for a peer.
    pub fn syncer_waits(&self) -> bool {
        !self.inner.lock().unwrap().first.is_empty()
    }

    /// Takes an idle peer, waiting up to `wait` for one to come back.
    pub fn take(&self, wait: Duration) -> Option<Peer> {
        self.take_except(&[], wait)
    }

    /// Takes an idle peer whose address is not in `avoid`, waiting up to `wait` for one to
    /// come back. Returns `None` at once when every connected peer is in `avoid`.
    pub fn take_except(&self, avoid: &[SocketAddr], wait: Duration) -> Option<Peer> {
        self.wait_for(avoid, wait, false)
    }

    /// Unless `first`, leaves an idle peer to each waiting caller of `take_first`, but none that
    /// it does not want: such a peer would be idle until that caller is done.
    fn wait_for(&self, avoid: &[SocketAddr], wait: Duration, first: bool) -> Option<Peer> {
        let end = Instant::now() + wait;
        loop {
            {
                let mut g = self.inner.lock().unwrap();
                let left = |p: &Peer| !first && g.first.iter().any(|a| !a.contains(&p.addr));
                let spare = g.idle.iter().filter(|p| left(p)).count() > g.first.len();
                let usable = |p: &Peer| !avoid.contains(&p.addr) && (spare || !left(p));
                if let Some(i) = g.idle.iter().rposition(usable) {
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
    ///
    /// When this returns and fewer are connected, every attempt of a search that began after the
    /// call has ended, and so has every earlier one. If a search is under way it waits for that
    /// one first, and callers that waited together share the next one.
    pub fn refill(&self) -> usize {
        let mut s = self.searches.lock().unwrap();
        let mine = s.begun + 1;
        while s.ended < mine && self.connected() < self.target {
            if s.begun == s.ended {
                return self.search(s, &[]);
            }
            s = self.search_ended.wait(s).unwrap();
        }
        0
    }

    /// [`Self::refill`] without the addresses in `avoid`, unless a search is still under way:
    /// with silent addresses one can take longer than the time until the next is due.
    pub fn refill_except(&self, avoid: &[SocketAddr]) -> usize {
        let s = self.searches.lock().unwrap();
        if s.begun > s.ended {
            return 0;
        }
        self.search(s, avoid)
    }

    fn search(&self, mut s: MutexGuard<Searches>, avoid: &[SocketAddr]) -> usize {
        s.begun += 1;
        let _under_way = Search(self);
        drop(s);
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
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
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

    /// Full-block checks that find no peer ask for a search each, also while the syncer's is
    /// under way. Each connection attempt here is one search, as there is one address.
    #[test]
    fn searches_do_not_overlap_whoever_asks() {
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let pool = PeerPool::new(PeerSource::Fixed(vec![addr]), 8, Duration::from_millis(300));
        let end = AtomicBool::new(false);
        let (tx, attempts) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut before: Option<TcpStream> = None;
                for c in silent.incoming() {
                    if end.load(SeqCst) {
                        return;
                    }
                    // whether the pool has given up the attempt before this one
                    let alone = before.as_mut().is_none_or(|b| {
                        b.set_nonblocking(true).unwrap();
                        let r = std::io::copy(b, &mut std::io::sink());
                        !r.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                    });
                    before = Some(c.unwrap());
                    tx.send(alone).unwrap();
                }
            });
            let background = s.spawn(|| pool.refill_except(&[]));
            let mut alone = vec![attempts.recv().unwrap()];
            let all: Vec<_> = (0..4).map(|_| s.spawn(|| pool.refill())).collect();
            for t in all {
                assert_eq!(t.join().unwrap(), 0);
            }
            background.join().unwrap();
            alone.extend(attempts.try_iter());
            // searches that failed do not stop the next one
            pool.refill();
            alone.push(attempts.try_recv().expect("another search"));
            end.store(true, SeqCst);
            drop(TcpStream::connect(addr));
            assert!(alone.iter().all(|a| *a), "{alone:?}");
        });
    }
}
