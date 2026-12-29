//! How much full-block checking runs at once.
//!
//! A full-block check is the expensive part of a wallet request: each piece holds a peer, the
//! full blocks it sent and a thread. Two limits, over all wallets together:
//!
//! - requests with a check under way ([`Gate::admit`]): at most `max_checks`, and at most
//!   `max_checks_per_client` from one connection. More of them wait, without a thread, for up to
//!   `check_wait`, at most `max_checks_waiting` at a time. A request that gets no place is
//!   refused with a retryable error; it is never answered from data that was not checked.
//!   `check_wait` is only the wait for a place, not a deadline for the request.
//! - pieces fetched and compared at the same moment ([`Check::turn`]): at most as many as peers
//!   are connected (and `target_peers`). Turns go to the connection that has the fewest, then to
//!   the request that has the fewest, then to the longest waiting, so a long range does not
//!   keep a single block of another wallet waiting for its end.
//!
//! Not limited here: bytes and memory (a piece is `full_check_piece` blocks of any size),
//! requests that need no check, connections, and how long an admitted request waits for its
//! turns. The limit per connection is not one per user: a wallet that opens several connections
//! counts once for each.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

/// The connection a request came from (`None`: not known; those count as one).
pub type Client = Option<SocketAddr>;

/// How often a waiting piece looks whether it is still wanted.
const LOOK_AGAIN: Duration = Duration::from_millis(100);

#[derive(Default)]
struct State {
    /// requests with a check under way, and the turns they hold, per connection
    clients: HashMap<Client, (usize, usize)>,
    checks: usize,
    /// turns held, in all and per check
    active: usize,
    turns: HashMap<u64, usize>,
    /// waiting pieces, oldest first
    waiting: BTreeMap<u64, (Client, u64)>,
    /// requests waiting for a place, oldest first; one that left is found when its turn comes
    queue: VecDeque<(Client, oneshot::Sender<Check>)>,
    next: u64,
    refused: u64,
}

impl State {
    /// Takes a place for `client`, if there is one.
    fn place(&mut self, g: &Arc<Gate>, client: Client) -> Result<Check, Refused> {
        let mine = self.clients.get(&client).map_or(0, |c| c.0);
        if self.checks >= g.max_checks {
            return Err(Refused::All(self.checks));
        }
        if mine >= g.max_per_client {
            return Err(Refused::Client(mine));
        }
        self.checks += 1;
        self.clients.entry(client).or_default().0 += 1;
        self.next += 1;
        Ok(Check {
            gate: g.clone(),
            client,
            id: self.next,
        })
    }

    /// The waiting piece whose turn is next.
    fn first(&self) -> Option<u64> {
        self.waiting
            .iter()
            .min_by_key(|(ticket, (client, check))| {
                (
                    self.clients.get(client).map_or(0, |c| c.1),
                    self.turns.get(check).copied().unwrap_or(0),
                    **ticket,
                )
            })
            .map(|(ticket, _)| *ticket)
    }
}

/// What is running now, and how many requests were refused since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// requests with a check under way, and requests waiting for a place
    pub checks: usize,
    pub queued: usize,
    /// pieces that have their turn, and pieces waiting for it
    pub active: usize,
    pub waiting: usize,
    pub refused: u64,
}

pub struct Gate {
    max_checks: usize,
    max_per_client: usize,
    max_queued: usize,
    state: Mutex<State>,
    changed: Condvar,
}

/// Why a request was not admitted.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    All(usize),
    Client(usize),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::All(n) => write!(f, "{n} requests are having full blocks checked already"),
            Refused::Client(n) => write!(
                f,
                "{n} requests of this connection are having full blocks checked already"
            ),
        }
    }
}

impl Gate {
    pub fn new(max_checks: usize, max_per_client: usize, max_queued: usize) -> Arc<Self> {
        Arc::new(Gate {
            max_checks: max_checks.max(1),
            max_per_client: max_per_client.max(1),
            max_queued,
            state: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    /// Counts one more request with a check under way, until the returned value is dropped.
    /// Does not wait.
    pub fn try_admit(self: &Arc<Self>, client: Client) -> Result<Check, Refused> {
        let mut s = self.state.lock().unwrap();
        let r = s.place(self, client);
        s.refused += r.is_err() as u64;
        r
    }

    /// [`Self::try_admit`], waiting up to `wait` for a place. Dropping the future leaves the
    /// queue (or gives back a place that was just given).
    pub async fn admit(self: &Arc<Self>, client: Client, wait: Duration) -> Result<Check, Refused> {
        let (rx, why) = {
            let mut s = self.state.lock().unwrap();
            let why = match s.place(self, client) {
                Ok(c) => return Ok(c),
                Err(e) => e,
            };
            s.queue.retain(|(_, tx)| !tx.is_closed());
            if s.queue.len() >= self.max_queued {
                s.refused += 1;
                return Err(why);
            }
            let (tx, rx) = oneshot::channel();
            s.queue.push_back((client, tx));
            (rx, why)
        };
        match tokio::time::timeout(wait, rx).await {
            Ok(Ok(c)) => Ok(c),
            _ => {
                self.state.lock().unwrap().refused += 1;
                Err(why)
            }
        }
    }

    /// Gives free places to the requests that wait, oldest first; one whose connection has all
    /// it may have does not hold up the others.
    fn hand_out(self: &Arc<Self>) {
        loop {
            let (tx, check) = {
                let mut s = self.state.lock().unwrap();
                s.queue.retain(|(_, tx)| !tx.is_closed());
                let Some((i, check)) = (0..s.queue.len()).find_map(|i| {
                    let client = s.queue[i].0;
                    s.place(self, client).ok().map(|c| (i, c))
                }) else {
                    return;
                };
                (s.queue.remove(i).expect("just found").1, check)
            };
            // Not under the lock: if the request left just now, the place comes straight back
            // here, and dropping it hands it out again.
            let _ = tx.send(check);
        }
    }

    pub fn load(&self) -> Load {
        let s = self.state.lock().unwrap();
        Load {
            checks: s.checks,
            queued: s.queue.iter().filter(|(_, tx)| !tx.is_closed()).count(),
            active: s.active,
            waiting: s.waiting.len(),
            refused: s.refused,
        }
    }
}

/// An admitted request.
pub struct Check {
    gate: Arc<Gate>,
    client: Client,
    id: u64,
}

impl Check {
    /// Waits for the turn of one piece; `None` once `stop()` says it is not wanted any more.
    /// `at_once` is how many turns there are now (peers come and go). The caller must not wait
    /// for another check while it holds a turn: that check may be waiting for one.
    pub fn turn(&self, at_once: impl Fn() -> usize, stop: impl Fn() -> bool) -> Option<Turn<'_>> {
        let ticket = {
            let mut s = self.gate.state.lock().unwrap();
            s.next += 1;
            let t = s.next;
            s.waiting.insert(t, (self.client, self.id));
            t
        };
        loop {
            // both look at other locks: not while holding this one
            let (n, stop) = (at_once().max(1), stop());
            let mut s = self.gate.state.lock().unwrap();
            if stop {
                s.waiting.remove(&ticket);
                self.gate.changed.notify_all();
                return None;
            }
            if s.active < n && s.first() == Some(ticket) {
                s.waiting.remove(&ticket);
                s.active += 1;
                *s.turns.entry(self.id).or_default() += 1;
                s.clients.entry(self.client).or_default().1 += 1;
                // there may be a turn for the next one too
                self.gate.changed.notify_all();
                return Some(Turn { check: self });
            }
            drop(self.gate.changed.wait_timeout(s, LOOK_AGAIN).unwrap());
        }
    }
}

impl Drop for Check {
    fn drop(&mut self) {
        let mut s = self.gate.state.lock().unwrap();
        s.checks -= 1;
        if let Some(c) = s.clients.get_mut(&self.client) {
            c.0 -= 1;
            if *c == (0, 0) {
                s.clients.remove(&self.client);
            }
        }
        drop(s);
        self.gate.hand_out();
    }
}

/// The turn of one piece; given back when dropped.
pub struct Turn<'a> {
    check: &'a Check,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let c = self.check;
        let mut s = c.gate.state.lock().unwrap();
        s.active -= 1;
        if let Some(n) = s.turns.get_mut(&c.id) {
            *n -= 1;
            if *n == 0 {
                s.turns.remove(&c.id);
            }
        }
        // the check itself still counts, so the entry stays
        if let Some(x) = s.clients.get_mut(&c.client) {
            x.1 -= 1;
        }
        drop(s);
        c.gate.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::mpsc;
    use std::thread;

    fn client(n: u16) -> Client {
        Some(([127, 0, 0, 1], n).into())
    }

    fn idle(g: &Gate) {
        let s = g.state.lock().unwrap();
        assert_eq!((s.checks, s.active), (0, 0));
        assert!(s.clients.is_empty() && s.turns.is_empty());
        assert!(s.waiting.is_empty() && s.queue.is_empty());
    }

    /// Polls once.
    fn poll<F: Future + Unpin>(f: &mut F) -> Option<F::Output> {
        match std::pin::Pin::new(f)
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(r) => Some(r),
            std::task::Poll::Pending => None,
        }
    }

    /// Waits until `n` pieces are queued.
    fn queued(g: &Gate, n: usize) {
        while g.load().waiting != n {
            thread::yield_now();
        }
    }

    #[test]
    fn one_connection_cannot_take_every_place() {
        let g = Gate::new(3, 2, 0);
        let a = [
            g.try_admit(client(1)).unwrap(),
            g.try_admit(client(1)).unwrap(),
        ];
        assert_eq!(g.try_admit(client(1)).err(), Some(Refused::Client(2)));
        let b = g.try_admit(client(2)).unwrap();
        assert_eq!(g.try_admit(client(3)).err(), Some(Refused::All(3)));
        assert_eq!(g.load().refused, 2);
        drop(b);
        let c = g.try_admit(client(3)).unwrap();
        drop(a);
        drop(c);
        idle(&g);
    }

    const LONG: Duration = Duration::from_secs(3600);

    /// Places go to the oldest waiting request that may have one: not to a connection that has
    /// all it may have, and not to a request that left.
    #[tokio::test]
    async fn waiting_requests_get_places_in_order() {
        let g = Gate::new(2, 1, 3);
        let a = g.try_admit(client(1)).unwrap();
        let b = g.try_admit(client(2)).unwrap();
        let mut same = Box::pin(g.admit(client(1), LONG));
        let mut left = Box::pin(g.admit(client(3), LONG));
        let mut next = Box::pin(g.admit(client(4), LONG));
        assert!(poll(&mut same).is_none() && poll(&mut left).is_none());
        assert!(poll(&mut next).is_none());
        // the queue is full
        assert_eq!(g.admit(client(5), LONG).await.err(), Some(Refused::All(2)));
        drop(left);
        drop(b); // connection 1 still has its place: skipped; 3 left
        let c = poll(&mut next).expect("a place").unwrap();
        assert!(poll(&mut same).is_none());
        drop(a);
        let d = poll(&mut same).expect("a place").unwrap();
        // a place given to a request that leaves before it looks is not lost
        let mut late = Box::pin(g.admit(client(6), LONG));
        assert!(poll(&mut late).is_none());
        drop(c);
        assert_eq!(g.load().checks, 2);
        drop(late);
        assert_eq!(g.load().checks, 1);
        drop(d);
        idle(&g);
    }

    /// Without a place in time, a request is refused and leaves nothing behind.
    #[tokio::test]
    async fn waiting_ends() {
        let g = Gate::new(1, 1, 8);
        let a = g.try_admit(client(1)).unwrap();
        let r = g.admit(client(2), Duration::from_millis(20)).await;
        assert_eq!(r.err(), Some(Refused::All(1)));
        assert_eq!((g.load().refused, g.load().queued), (1, 0));
        drop(a);
        idle(&g);
    }

    /// Starts a waiting piece for each of `who`, in that order, while every turn is taken,
    /// then gives one turn back; returns whose piece gets it.
    fn next_turn(g: &Gate, who: &[&Check], held: Vec<Turn>, name: &[&'static str]) -> &'static str {
        let allowed = AtomicUsize::new(held.len());
        let (tx, rx) = mpsc::channel();
        thread::scope(|s| {
            for (k, c) in who.iter().enumerate() {
                let (tx, allowed) = (tx.clone(), &allowed);
                s.spawn(move || {
                    let t = c.turn(|| allowed.load(SeqCst), || false).unwrap();
                    tx.send(name[k]).unwrap();
                    drop(t);
                });
                queued(g, k + 1);
            }
            let mut held = held;
            held.pop();
            let first = rx.recv().unwrap();
            drop(held);
            first
        })
    }

    /// The connection that has no turn is next, although the busy one asked first, and with
    /// another request that has no turn either.
    #[test]
    fn turns_go_to_the_connection_that_has_the_fewest() {
        let g = Gate::new(8, 8, 0);
        let [busy, more] = [(); 2].map(|()| g.try_admit(client(1)).unwrap());
        let other = g.try_admit(client(2)).unwrap();
        let held = (0..2).map(|_| busy.turn(|| 2, || false).unwrap()).collect();
        let who = next_turn(
            &g,
            &[&busy, &more, &other],
            held,
            &["busy", "more", "other"],
        );
        assert_eq!(who, "other");
        drop((busy, more, other));
        idle(&g);
    }

    /// Of one connection's requests, the one that has no turn is next.
    #[test]
    fn turns_go_to_the_request_that_has_the_fewest() {
        let g = Gate::new(8, 8, 0);
        let [long, single] = [(); 2].map(|()| g.try_admit(client(1)).unwrap());
        let held = (0..2).map(|_| long.turn(|| 2, || false).unwrap()).collect();
        let who = next_turn(
            &g,
            &[&long, &long, &single],
            held,
            &["long", "long", "single"],
        );
        assert_eq!(who, "single");
        drop((long, single));
        idle(&g);
    }

    /// A piece nobody wants any more leaves the queue, and the one behind it gets the turn.
    #[test]
    fn a_piece_that_is_given_up_does_not_block_the_next() {
        let g = Gate::new(8, 8, 0);
        let c = g.try_admit(client(1)).unwrap();
        let held = c.turn(|| 1, || false).unwrap();
        let gone = AtomicBool::new(false);
        thread::scope(|s| {
            let first = s.spawn(|| c.turn(|| 1, || gone.load(SeqCst)).is_none());
            queued(&g, 1);
            let second = s.spawn(|| c.turn(|| 1, || false).is_some());
            queued(&g, 2);
            gone.store(true, SeqCst);
            assert!(first.join().unwrap());
            drop(held);
            assert!(second.join().unwrap());
        });
        drop(c);
        idle(&g);
    }

    /// Many threads, never more turns than allowed, nothing left behind.
    #[test]
    fn never_more_turns_than_allowed() {
        let g = Gate::new(16, 16, 0);
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        thread::scope(|s| {
            for k in 0..16 {
                let (g, now, most) = (&g, &now, &most);
                s.spawn(move || {
                    let c = g.try_admit(client(k % 4)).unwrap();
                    for _ in 0..50 {
                        let t = c.turn(|| 3, || false).unwrap();
                        most.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
                        thread::yield_now();
                        now.fetch_sub(1, SeqCst);
                        drop(t);
                    }
                });
            }
        });
        assert!((1..=3).contains(&most.load(SeqCst)));
        idle(&g);
    }
}
