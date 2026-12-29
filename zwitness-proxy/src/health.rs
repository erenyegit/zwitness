//! What the proxy knows about its own progress, and how old it is.
//!
//! This only reports; nothing here changes what is served. While the proxy catches up after a
//! start or a rejected block, wallets are not told a newest block (`Verified::caught_up`), and
//! this report says so.
//! After that they get the same answers whether the state is `working` or `error`. The HTTP
//! status is 200 in every state; a monitor has to read `state`.
//!
//! `working` means that nothing in [`Reason`] applies. It does not mean that the header tip is
//! the network's tip: the proxy sees only what its peers show it, and peers that all follow the
//! same withheld or dishonest branch look like healthy ones here.
//!
//! Durations are monotonic, so changing the computer's clock does not make old data look new.
//! The one exception is the age of the newest header, which compares the time in the header with
//! the computer's clock; a clock that is wrong shows up there, in both directions. The monotonic
//! clock may stand still while a computer sleeps; the header's age does not.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::limits::Load;
use crate::state::Shared;

/// Time as this module needs it (tests bring their own).
pub trait Clock: Send + Sync {
    /// Time since some fixed moment; never goes back.
    fn monotonic(&self) -> Duration;
    /// Seconds since 1970 by the computer's clock, which can be wrong or set back.
    fn unix(&self) -> i64;
}

pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock(Instant::now())
    }
}

impl Clock for SystemClock {
    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }
    fn unix(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }
}

/// What a failed sync round failed on. The words go into the health answer; the full message
/// (which can name peers, blocks and the upstream server) only goes to the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// No peer gave the headers or the full block that was needed.
    NoPeer,
    /// The upstream server did not answer, answered with an error or stopped early.
    UpstreamUnavailable,
    /// Something upstream sent (or the data dir kept) failed a check and was dropped.
    DataRejected,
    /// The peers' copies did not settle a commitment check.
    CheckUnsettled,
    /// Anything else.
    Internal,
}

impl ErrorKind {
    pub fn word(self) -> &'static str {
        match self {
            ErrorKind::NoPeer => "no_peer",
            ErrorKind::UpstreamUnavailable => "upstream_unavailable",
            ErrorKind::DataRejected => "data_rejected",
            ErrorKind::CheckUnsettled => "check_unsettled",
            ErrorKind::Internal => "internal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Wallets are not told a newest block yet, and the last round did not fail.
    Starting,
    /// None of the reasons applies.
    Working,
    /// Blocks are served, but something says that they may be old.
    Lagging,
    /// The last sync round failed. Blocks verified before are still served.
    Error,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            State::Starting => "starting",
            State::Working => "working",
            State::Lagging => "lagging",
            State::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NothingServed,
    /// Some blocks are checked, but the proxy has not caught up since its start or since a block
    /// that was served failed its full-block check, so wallets are not told a newest block
    /// (`Verified::caught_up`).
    CatchingUp,
    LastRoundFailed,
    /// No connected peer answered a request for headers in the last `PEER_FRESH`.
    NoUsablePeer,
    /// The served tip is `BEHIND` or more blocks below the header tip.
    ServedBehindHeaders,
    /// The time in the newest header is more than `HEADER_AGE` ago.
    NewestHeaderOld,
    /// The time in the newest header is more than `HEADER_AGE` ahead of the computer's clock.
    NewestHeaderInFuture,
    /// The header tip has been the same for more than `HEADER_AGE`.
    HeaderTipUnchanged,
}

impl Reason {
    pub fn word(self) -> &'static str {
        match self {
            Reason::NothingServed => "nothing_served",
            Reason::CatchingUp => "catching_up",
            Reason::LastRoundFailed => "last_round_failed",
            Reason::NoUsablePeer => "no_usable_peer",
            Reason::ServedBehindHeaders => "served_behind_headers",
            Reason::NewestHeaderOld => "newest_header_old",
            Reason::NewestHeaderInFuture => "newest_header_in_future",
            Reason::HeaderTipUnchanged => "header_tip_unchanged",
        }
    }
}

/// Blocks come every 25 s on average since NU7: ten minutes without one are 24 times that,
/// which chance alone practically never gives. Header times may be off by some minutes too.
pub const HEADER_AGE: Duration = Duration::from_secs(600);
/// Headers are asked for in every round (15 s apart, longer while blocks are fetched).
pub const PEER_FRESH: Duration = Duration::from_secs(300);
/// One block is normal: the newest one waits for the header after it.
pub const BEHIND: u32 = 3;

#[derive(Default)]
struct Marks {
    header_tip: Option<([u8; 32], Duration)>,
    served: Option<Duration>,
    /// when each peer last answered a request for headers
    peers: HashMap<SocketAddr, Duration>,
    last_round_failed: Option<bool>,
    last_error: Option<(ErrorKind, Duration)>,
}

/// Collects when things last happened. Nothing here comes from wallet requests.
pub struct Health {
    clock: Box<dyn Clock>,
    marks: Mutex<Marks>,
}

impl Health {
    pub fn new(clock: Box<dyn Clock>) -> Self {
        Health {
            clock,
            marks: Mutex::default(),
        }
    }

    /// The header tip after a header sync.
    pub(crate) fn header_tip(&self, hash: [u8; 32]) {
        let now = self.clock.monotonic();
        let mut m = self.marks.lock().unwrap();
        if m.header_tip.is_none_or(|(h, _)| h != hash) {
            m.header_tip = Some((hash, now));
        }
    }

    /// New blocks passed the checks and are served from now on.
    pub(crate) fn served_advanced(&self) {
        let now = self.clock.monotonic();
        self.marks.lock().unwrap().served = Some(now);
    }

    pub(crate) fn peer_answered(&self, addr: SocketAddr) {
        let now = self.clock.monotonic();
        let mut m = self.marks.lock().unwrap();
        m.peers.retain(|_, t| now.saturating_sub(*t) <= PEER_FRESH);
        m.peers.insert(addr, now);
    }

    pub(crate) fn round_ended(&self, r: Result<(), ErrorKind>) {
        let now = self.clock.monotonic();
        let mut m = self.marks.lock().unwrap();
        m.last_round_failed = Some(r.is_err());
        if let Err(k) = r {
            m.last_error = Some((k, now));
        }
    }
}

/// One look at the proxy. Ages in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub state: State,
    pub reasons: Vec<Reason>,
    pub header_tip: Option<u32>,
    pub served_tip: Option<u32>,
    pub newest_header_age: Option<i64>,
    pub header_tip_unchanged: Option<u64>,
    pub served_tip_unchanged: Option<u64>,
    pub peers_connected: usize,
    pub peers_usable: usize,
    pub last_error: Option<(ErrorKind, u64)>,
    pub load: Load,
}

/// What the report takes from the rest of the proxy.
struct Seen {
    header_tip: Option<u32>,
    /// time in the newest header
    header_time: Option<i64>,
    served_tip: Option<u32>,
    caught_up: bool,
    connected: Vec<SocketAddr>,
    load: Load,
}

pub fn report(shared: &Shared) -> Report {
    let (header_tip, header_time, served_tip, caught_up) = {
        let v = shared.v.read().unwrap();
        let c = v.chain.as_ref();
        (
            c.map(|c| c.tip_height()),
            c.map(|c| c.tip().time() as i64),
            v.checked_tip,
            v.caught_up,
        )
    };
    shared.health.report(Seen {
        header_tip,
        header_time,
        served_tip,
        caught_up,
        connected: shared.peers.addresses(),
        load: shared.checks.load(),
    })
}

impl Health {
    fn report(&self, seen: Seen) -> Report {
        let Seen {
            header_tip,
            header_time,
            served_tip,
            caught_up,
            connected,
            load,
        } = seen;
        let (now, unix) = (self.clock.monotonic(), self.clock.unix());
        let m = self.marks.lock().unwrap();
        let age = |t: Duration| now.saturating_sub(t);
        let usable = connected
            .iter()
            .filter(|a| m.peers.get(a).is_some_and(|t| age(*t) <= PEER_FRESH))
            .count();
        let header_age = header_time.map(|t| unix - t);
        let limit = HEADER_AGE.as_secs() as i64;

        let mut reasons = Vec::new();
        let mut note = |yes: bool, r: Reason| {
            if yes {
                reasons.push(r);
            }
        };
        note(served_tip.is_none(), Reason::NothingServed);
        note(served_tip.is_some() && !caught_up, Reason::CatchingUp);
        note(m.last_round_failed == Some(true), Reason::LastRoundFailed);
        note(usable == 0, Reason::NoUsablePeer);
        note(
            header_tip
                .zip(served_tip)
                .is_some_and(|(h, s)| h.saturating_sub(s) >= BEHIND),
            Reason::ServedBehindHeaders,
        );
        note(
            header_age.is_some_and(|a| a > limit),
            Reason::NewestHeaderOld,
        );
        note(
            header_age.is_some_and(|a| a < -limit),
            Reason::NewestHeaderInFuture,
        );
        note(
            m.header_tip.is_some_and(|(_, t)| age(t) > HEADER_AGE),
            Reason::HeaderTipUnchanged,
        );
        let state = if m.last_round_failed == Some(true) {
            State::Error
        } else if served_tip.is_none() || !caught_up {
            State::Starting
        } else if reasons.is_empty() {
            State::Working
        } else {
            State::Lagging
        };
        Report {
            state,
            reasons,
            header_tip,
            served_tip,
            newest_header_age: header_age,
            header_tip_unchanged: m.header_tip.map(|(_, t)| age(t).as_secs()),
            served_tip_unchanged: served_tip.and(m.served).map(|t| age(t).as_secs()),
            peers_connected: connected.len(),
            peers_usable: usable,
            last_error: m.last_error.map(|(k, t)| (k, age(t).as_secs())),
            load,
        }
    }
}

impl Report {
    /// Numbers and fixed words only, so nothing needs escaping.
    pub fn json(&self) -> String {
        fn num<T: ToString>(v: Option<T>) -> String {
            v.map_or("null".into(), |v| v.to_string())
        }
        let reasons: Vec<String> = self
            .reasons
            .iter()
            .map(|r| format!("\"{}\"", r.word()))
            .collect();
        let mut s = String::new();
        let _ = write!(
            s,
            "{{\"state\":\"{}\",\"reasons\":[{}],\"header_tip\":{},\"served_tip\":{},\"behind\":{},\
             \"newest_header_age_s\":{},\"header_tip_unchanged_s\":{},\"served_tip_unchanged_s\":{},\
             \"peers_connected\":{},\"peers_usable\":{},\"last_error\":{},\
             \"checks\":{{\"requests\":{},\"requests_waiting\":{},\"pieces\":{},\"pieces_waiting\":{},\"refused\":{}}}}}",
            self.state.word(),
            reasons.join(","),
            num(self.header_tip),
            num(self.served_tip),
            num(self
                .header_tip
                .zip(self.served_tip)
                .map(|(h, s)| h.saturating_sub(s))),
            num(self.newest_header_age),
            num(self.header_tip_unchanged),
            num(self.served_tip_unchanged),
            self.peers_connected,
            self.peers_usable,
            self.last_error.map_or("null".into(), |(k, a)| format!(
                "{{\"kind\":\"{}\",\"age_s\":{a}}}",
                k.word()
            )),
            self.load.checks,
            self.load.queued,
            self.load.active,
            self.load.waiting,
            self.load.refused,
        );
        s
    }
}

/// Requests answered at the same time; more wait to be accepted.
const HTTP_AT_ONCE: usize = 8;
const HTTP_REQUEST_BYTES: usize = 4096;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Answers `GET /health` over plain HTTP, always with status 200 when there is a report: the
/// state is in the body, for the reader to judge. Refuses a listener other machines can reach.
///
/// It is not part of the lightwalletd protocol, whose messages have no place for this.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{addr} is not a loopback address"),
        ));
    }
    let places = Arc::new(tokio::sync::Semaphore::new(HTTP_AT_ONCE));
    loop {
        let place = places.clone().acquire_owned().await.expect("never closed");
        match listener.accept().await {
            Ok((s, _)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(HTTP_TIMEOUT, answer(s, &shared)).await;
                    drop(place);
                });
            }
            // out of file descriptors, or the caller left already
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn answer(mut s: TcpStream, shared: &Shared) -> std::io::Result<()> {
    let mut req = Vec::new();
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).await?;
        if n == 0 || req.len() + n > HTTP_REQUEST_BYTES {
            return Ok(());
        }
        req.extend_from_slice(&buf[..n]);
    }
    let (status, body) = match route(&String::from_utf8_lossy(&req)) {
        "200 OK" => ("200 OK", report(shared).json()),
        s => (s, format!("{{\"error\":\"{s}\"}}")),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncache-control: no-store\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(body.as_bytes()).await?;
    s.shutdown().await
}

fn route(req: &str) -> &'static str {
    let mut lines = req.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    // A web page can point its own name at 127.0.0.1 and read the answer as its own; the
    // browser then sends that name.
    let host = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or("", |(_, v)| v.trim());
    let local = host == "localhost"
        || host.starts_with("localhost:")
        || host
            .parse::<SocketAddr>()
            .map(|a| a.ip())
            .or_else(|_| host.trim_matches(['[', ']']).parse())
            .is_ok_and(|ip| ip.is_loopback());
    if !local {
        "403 Forbidden"
    } else if path != "/health" {
        "404 Not Found"
    } else if method != "GET" {
        "405 Method Not Allowed"
    } else {
        "200 OK"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seconds of the monotonic and the wall clock, set by the test.
    #[derive(Clone, Default)]
    struct TestClock(Arc<Mutex<(u64, i64)>>);

    impl Clock for TestClock {
        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.0.lock().unwrap().0)
        }
        fn unix(&self) -> i64 {
            self.0.lock().unwrap().1
        }
    }

    impl TestClock {
        fn pass(&self, secs: u64) {
            let mut t = self.0.lock().unwrap();
            t.0 += secs;
            t.1 += secs as i64;
        }
    }

    const NOW: i64 = 1_800_000_000;

    fn peer(n: u8) -> SocketAddr {
        ([10, 0, 0, n], 8233).into()
    }

    /// A proxy that follows the chain: header tip 100 made 20 s ago, 99 served, two peers.
    fn following() -> (Health, TestClock) {
        let c = TestClock::default();
        *c.0.lock().unwrap() = (1_000, NOW);
        let h = Health::new(Box::new(c.clone()));
        h.header_tip([1; 32]);
        h.peer_answered(peer(1));
        h.peer_answered(peer(2));
        h.served_advanced();
        h.round_ended(Ok(()));
        (h, c)
    }

    fn seen() -> Seen {
        Seen {
            header_tip: Some(100),
            header_time: Some(NOW - 20),
            served_tip: Some(99),
            caught_up: true,
            connected: vec![peer(1), peer(2)],
            load: Load::default(),
        }
    }

    fn verdict(h: &Health, s: Seen) -> (State, Vec<Reason>) {
        let r = h.report(s);
        (r.state, r.reasons)
    }

    #[test]
    fn working_needs_every_sign() {
        let (h, _) = following();
        let r = h.report(seen());
        assert_eq!((r.state, r.reasons.len()), (State::Working, 0));
        assert_eq!((r.peers_connected, r.peers_usable), (2, 2));
        assert_eq!(r.newest_header_age, Some(20));
        // two behind is still normal, three is not
        let behind = |served| Seen {
            served_tip: Some(served),
            ..seen()
        };
        assert_eq!(verdict(&h, behind(98)).0, State::Working);
        assert_eq!(
            verdict(&h, behind(97)),
            (State::Lagging, vec![Reason::ServedBehindHeaders])
        );
    }

    /// Before anything is known, and while the first sync runs.
    #[test]
    fn starting_is_not_working() {
        let c = TestClock::default();
        let h = Health::new(Box::new(c.clone()));
        let nothing = || Seen {
            header_tip: None,
            header_time: None,
            served_tip: None,
            caught_up: false,
            connected: vec![],
            load: Load::default(),
        };
        let r = h.report(nothing());
        assert_eq!(r.state, State::Starting);
        assert_eq!(r.reasons, [Reason::NothingServed, Reason::NoUsablePeer]);
        assert!(r.json().contains("\"header_tip\":null"), "{}", r.json());
        h.round_ended(Err(ErrorKind::NoPeer));
        assert_eq!(h.report(nothing()).state, State::Error);

        // some blocks are checked, however close to the header tip
        let (h, _) = following();
        let on_the_way = || Seen {
            caught_up: false,
            ..seen()
        };
        let want = (State::Starting, vec![Reason::CatchingUp]);
        assert_eq!(verdict(&h, on_the_way()), want);
        h.round_ended(Err(ErrorKind::UpstreamUnavailable));
        let want = vec![Reason::CatchingUp, Reason::LastRoundFailed];
        assert_eq!(verdict(&h, on_the_way()), (State::Error, want));
    }

    /// Every peer stops answering, one way or another: connections that stay open but silent,
    /// or no connection left.
    #[test]
    fn stalled_peers_are_not_healthy() {
        let (h, c) = following();
        c.pass(300);
        let at = |t: i64| Seen {
            header_time: Some(t),
            ..seen()
        };
        assert_eq!(verdict(&h, at(NOW + 290)).0, State::Working);
        c.pass(1);
        assert_eq!(
            verdict(&h, at(NOW + 290)),
            (State::Lagging, vec![Reason::NoUsablePeer])
        );
        let (h, _) = following();
        let r = h.report(Seen {
            connected: vec![],
            ..seen()
        });
        assert_eq!((r.state, r.peers_usable), (State::Lagging, 0));
        // an answer from a peer that is gone does not count for the ones connected now
        let r = h.report(Seen {
            connected: vec![peer(3)],
            ..seen()
        });
        assert_eq!((r.peers_connected, r.peers_usable), (1, 0));
        assert_eq!(r.reasons, [Reason::NoUsablePeer]);
    }

    /// Peers that answer every time but never have a new header: the heights stay close
    /// together, and still this is not `working`.
    #[test]
    fn a_header_tip_that_stands_still_is_noticed() {
        let (h, c) = following();
        for _ in 0..40 {
            c.pass(15);
            h.header_tip([1; 32]);
            h.peer_answered(peer(1));
            h.round_ended(Ok(()));
        }
        // 600 s: the header is 620 s old by now
        assert_eq!(verdict(&h, seen()).1, [Reason::NewestHeaderOld]);
        c.pass(1);
        let want = [Reason::NewestHeaderOld, Reason::HeaderTipUnchanged];
        assert_eq!(verdict(&h, seen()), (State::Lagging, want.to_vec()));
        // also with a clock set back so that the header looks new
        c.0.lock().unwrap().1 = NOW;
        assert_eq!(verdict(&h, seen()).1, [Reason::HeaderTipUnchanged]);
        h.header_tip([2; 32]);
        assert_eq!(verdict(&h, seen()).0, State::Working);
        assert_eq!(h.report(seen()).header_tip_unchanged, Some(0));
    }

    /// Setting the computer's clock changes the age of the newest header and nothing else.
    #[test]
    fn setting_the_clock_does_not_change_durations() {
        let (h, c) = following();
        c.pass(60);
        let before = h.report(seen());
        assert_eq!(before.state, State::Working);
        for (to, why) in [
            (NOW - 86_400, Reason::NewestHeaderInFuture),
            (NOW + 86_400, Reason::NewestHeaderOld),
        ] {
            c.0.lock().unwrap().1 = to;
            let r = h.report(seen());
            assert_eq!((r.state, &r.reasons[..]), (State::Lagging, &[why][..]));
            assert_eq!(r.newest_header_age, Some(to - (NOW - 20)));
            assert_eq!(r.header_tip_unchanged, Some(60));
            assert_eq!(r.served_tip_unchanged, Some(60));
            assert_eq!(r.peers_usable, 2);
        }
    }

    /// The state follows the last round; the error stays visible with its age.
    #[test]
    fn a_failed_round_is_an_error_until_one_succeeds() {
        let (h, c) = following();
        h.round_ended(Err(ErrorKind::UpstreamUnavailable));
        c.pass(30);
        let r = h.report(seen());
        assert_eq!(
            (r.state, &r.reasons[..]),
            (State::Error, &[Reason::LastRoundFailed][..])
        );
        assert_eq!(r.served_tip, Some(99), "what is served does not change");
        h.round_ended(Ok(()));
        let r = h.report(seen());
        assert_eq!(r.state, State::Working);
        assert_eq!(r.last_error, Some((ErrorKind::UpstreamUnavailable, 30)));
        let j = r.json();
        assert!(
            j.contains(r#""last_error":{"kind":"upstream_unavailable","age_s":30}"#),
            "{j}"
        );
    }

    #[test]
    fn only_local_names_and_the_one_path_are_answered() {
        let r = |line: &str, host: &str| route(&format!("{line} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        for host in ["localhost", "localhost:1", "127.0.0.1:9068", "[::1]:9068"] {
            assert_eq!(r("GET /health", host), "200 OK", "{host}");
        }
        for host in [
            "",
            "evil.example",
            "evil.example:9068",
            "127.0.0.1.evil.example",
            "10.0.0.1",
        ] {
            assert_eq!(r("GET /health", host), "403 Forbidden", "{host}");
        }
        assert_eq!(r("GET /", "localhost"), "404 Not Found");
        assert_eq!(r("POST /health", "localhost"), "405 Method Not Allowed");
        assert_eq!(route("GET /health HTTP/1.0\r\n\r\n"), "403 Forbidden");
    }
}
