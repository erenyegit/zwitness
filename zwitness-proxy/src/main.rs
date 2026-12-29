//! zwitness: point a wallet at this instead of a lightwalletd server.
//!
//! ```text
//! zwitness [--upstream URL] [--listen ADDR] [--from nu7|nu8] [--tls-cert PEM --tls-key PEM]
//!          [--peers IP:PORT,...] [--no-full-block-check] [--poll-secs N]
//!          (--no-full-block-check is for experiments: only checks 1 and 2 of the
//!          crate docs then hold)
//!          [--data-dir DIR] [--health ADDR]
//! ```
//! Defaults: upstream `https://zec.rocks:443`, listen 127.0.0.1:9067, from nu7, no TLS, peers from
//! DNS seeders.

use std::net::SocketAddr;
use std::thread;
use std::time::Duration;

use zwitness_proxy::rpc::compact_tx_streamer_server::CompactTxStreamerServer;
use zwitness_proxy::service::ProxyService;
use zwitness_proxy::state::Shared;
use zwitness_proxy::syncer::Syncer;
use zwitness_proxy::{Config, PeerSource, Start, connect_upstream, server_tls};

#[tokio::main]
async fn main() {
    let mut cfg = Config::mainnet("https://zec.rocks:443", Start::Nu7);
    let mut listen: SocketAddr = "127.0.0.1:9067".parse().unwrap();
    let (mut tls_cert, mut tls_key): (Option<String>, Option<String>) = (None, None);
    let mut health: Option<SocketAddr> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--upstream" => cfg.upstream = args.next().expect("--upstream URL"),
            "--listen" => {
                listen = args
                    .next()
                    .expect("--listen ADDR")
                    .parse()
                    .expect("listen address")
            }
            "--peers" => {
                cfg.peers = PeerSource::Fixed(
                    args.next()
                        .expect("--peers LIST")
                        .split(',')
                        .map(|s| s.parse().expect("peer address"))
                        .collect(),
                )
            }
            "--health" => {
                let a: SocketAddr = args
                    .next()
                    .expect("--health ADDR")
                    .parse()
                    .expect("health address");
                if !a.ip().is_loopback() {
                    eprintln!("--health takes a loopback address, such as 127.0.0.1:9068");
                    std::process::exit(2);
                }
                health = Some(a);
            }
            "--no-full-block-check" => cfg.full_block_check = false,
            "--data-dir" => {
                cfg.data_dir = Some(args.next().expect("--data-dir DIR").into());
            }
            "--from" => {
                let start = match args.next().as_deref() {
                    Some("nu7") => Start::Nu7,
                    Some("nu8") => Start::Nu8,
                    _ => {
                        eprintln!("--from takes nu7 or nu8");
                        std::process::exit(2);
                    }
                };
                cfg = Config {
                    checkpoint: Config::mainnet("", start).checkpoint,
                    ..cfg
                };
            }
            "--tls-cert" => tls_cert = args.next(),
            "--tls-key" => tls_key = args.next(),
            "--poll-secs" => {
                cfg.poll = Duration::from_secs(args.next().expect("N").parse().expect("seconds"))
            }
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    eprintln!(
        "[proxy] upstream {}, listening on {listen}{}, verifying from height {}, full-block check {}",
        cfg.upstream,
        if tls_cert.is_some() { " (TLS)" } else { "" },
        cfg.start_height(),
        if cfg.full_block_check { "on" } else { "OFF" }
    );
    if !cfg.full_block_check {
        eprintln!(
            "[proxy] with the full-block check off, txids, nullifiers, ciphertexts and transparent data are upstream's word (only the header, merkle root and commitment checks hold): for experiments only"
        );
    }
    let health = match health {
        None => None,
        Some(a) => Some(tokio::net::TcpListener::bind(a).await.unwrap_or_else(|e| {
            eprintln!("[proxy] --health {a}: {e}");
            std::process::exit(1);
        })),
    };
    let client = connect_upstream(&cfg.upstream).await.unwrap_or_else(|e| {
        eprintln!("[proxy] {e}");
        std::process::exit(1);
    });
    let shared = Shared::new(cfg);
    let syncer = Syncer::new(
        shared.clone(),
        tokio::runtime::Handle::current(),
        client.clone(),
    );
    thread::spawn(move || syncer.run());
    if let Some(l) = health {
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = zwitness_proxy::health::serve(l, shared).await {
                eprintln!("[proxy] health: {e}");
            }
        });
    }
    let mut server = tonic::transport::Server::builder();
    match (tls_cert, tls_key) {
        (Some(c), Some(k)) => {
            let read = |p: &str| {
                std::fs::read(p).unwrap_or_else(|e| {
                    eprintln!("[proxy] {p}: {e}");
                    std::process::exit(1);
                })
            };
            server = server
                .tls_config(server_tls(&read(&c), &read(&k)))
                .expect("TLS config");
        }
        (None, None) => {}
        _ => {
            eprintln!("--tls-cert and --tls-key go together");
            std::process::exit(2);
        }
    }
    server
        .add_service(CompactTxStreamerServer::new(ProxyService::new(
            shared, client,
        )))
        .serve(listen)
        .await
        .expect("gRPC server");
}
