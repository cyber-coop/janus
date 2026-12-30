use discv4::{Node, NodeId, NodeRecord};
use rand::Rng;
use secp256k1::SecretKey;
use sha3::Digest;
use sha3::Keccak256;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::net::Ipv6Addr;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::error;
use tracing::info;
use tracing::trace;
use tracing::warn;

use janus::config;
use janus::errors;
use janus::mac;
use janus::message;
use janus::utils;

static SERVER_PORT: u16 = 30303;
// Kept below Docker's default 10s stop timeout so the drain finishes (or gives
// up) on its own instead of being cut short by SIGKILL.
const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(8);
const BOOTSTRAP_NODES: &[&str] = &[
    "enode://d860a01f9722d78051619d1e2351aba3f43f943f6f00718d1b9baa4101932a1f5011f16bb2b1bb35db20d6fe28fa0bf09636d26a87d31de9ec6203eeedb1f666@18.138.108.67:30303", // bootnode-aws-ap-southeast-1-001
    "enode://22a8232c3abc76a16ae9d6c3b164f98775fe226f0917b0ca871128a74a8e9630b458460865bab457221f1d448dd9791d24c4e5d88786180ac185df813a68d4de@3.209.45.79:30303", // bootnode-aws-us-east-1-001
    "enode://2b252ab6a1d0f971d9722cb839a42cb81db019ba44c08754628ab4a823487071b5695317c8ccd085219c3a03af063495b2f1da8d18218da2d6a82981b45e6ffc@65.108.70.101:30303", // bootnode-hetzner-hel
    "enode://4aeb4ab6c14b23e2c4cfdce879c04b0748a20d8e9b59e25ded2a08143e265c6c25936e74cbc8e641e3312ca288673d91f2f93f8e277de3cfa444ecdaaf982052@157.90.35.166:30303", // bootnode-hetzner-fsn
];

// Ethereum mainnet network info, shared by both the incoming and outgoing STATUS replies.
const GENESIS_HASH: [u8; 32] = [
    212, 229, 103, 64, 248, 118, 174, 248, 192, 16, 184, 106, 64, 213, 245, 103, 69, 161, 24, 208,
    144, 106, 52, 230, 154, 236, 140, 13, 177, 203, 143, 163,
];
const FORK_HASH: [u8; 4] = [252, 100, 236, 4]; // 0xfc64ec04
const FORK_NEXT: u64 = 1150000;
const NETWORK_ID: u64 = 1;
const NODE_KEY_PATH: &str = "node.key";
// How often to check for finished days missing from daily_stats.
const DAILY_STATS_INTERVAL: Duration = Duration::from_secs(60 * 60);

// Loads the node's persistent discovery identity from `path`, generating and
// saving a new one on first run. This is a separate, auto-managed file (not
// config.toml) so restarts keep the same identity instead of every restart
// looking like a brand new, unknown node to the rest of the network.
fn load_or_generate_node_key(path: &str) -> SecretKey {
    if let Ok(hex_key) = std::fs::read_to_string(path) {
        match hex::decode(hex_key.trim())
            .ok()
            .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
        {
            Some(key) => return key,
            None => warn!(
                "{} exists but doesn't contain a valid key, generating a new one",
                path
            ),
        }
    }

    let key = SecretKey::new(&mut secp256k1::rand::thread_rng());
    match std::fs::write(path, hex::encode(key.secret_bytes())) {
        Ok(()) => info!("Generated a new node identity and saved it to {}", path),
        Err(err) => warn!(
            "Generated a new node identity but couldn't save it to {}: {} - identity will reset on next restart",
            path, err
        ),
    }
    key
}

#[tokio::main]
async fn main() {
    // init logger
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    info!("Starting Janus!");

    let cfg = config::read_config();

    let connect_options = PgConnectOptions::new()
        .host(&cfg.database.host)
        .username(&cfg.database.user)
        .password(&cfg.database.password)
        .database(&cfg.database.dbname);

    let pool = PgPoolOptions::new()
        .connect_with(connect_options)
        .await
        .expect("database to be reachable");
    info!("Connection to the database created");

    sqlx::migrate!()
        .run(&pool)
        .await
        .expect("database migrations to succeed");
    info!("Database migrations applied");

    let secret_key = match &cfg.node.secret_key {
        Some(hex_key) => {
            let bytes =
                hex::decode(hex_key).expect("node.secret_key in config.toml must be valid hex");
            SecretKey::from_slice(&bytes)
                .expect("node.secret_key in config.toml must be a valid secp256k1 key")
        }
        None => load_or_generate_node_key(NODE_KEY_PATH),
    };

    let node = Node::new(
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SERVER_PORT).into(),
        secret_key,
        BOOTSTRAP_NODES.iter().map(|v| v.parse().unwrap()).collect(),
        None,
        true,
        SERVER_PORT,
    )
    .await
    .unwrap();
    info!("Discv4 server started");

    // Create the channel for status task to query those peers
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<NodeRecord>();

    // `cancel_token` signals the three main loops to stop starting new work.
    // `tracker` tracks every in-flight connection handler so we can wait for
    // them to actually finish (rather than just stop spawning new ones) before
    // the process exits.
    let cancel_token = CancellationToken::new();
    let tracker = TaskTracker::new();

    let mut discovery_task = {
        // shadow naming (maybe this is a mistake)
        let pool = pool.clone();
        let cancel_token = cancel_token.clone();
        tokio::spawn(async move {
            loop {
                let target = NodeId::random();
                info!("Looking up random target: {}", target);
                let result = tokio::select! {
                    _ = cancel_token.cancelled() => {
                        info!("Discovery loop shutting down");
                        break;
                    }
                    result = node.lookup(target) => result,
                };

                for entry in result {
                    info!("Found node: {:?}", entry);
                    // Upsert the node and bump last_discovered_at, but only if it hasn't
                    // been discovered in the last 24h. This both fixes the ON CONFLICT-less
                    // insert (which used to silently fail on every rediscovery) and throttles
                    // how often an already-known node gets a fresh status-check triggered.
                    let discovered = sqlx::query(
                        "INSERT INTO nodes (ip, tcp_port, udp_port, id, last_discovered_at) \
                         VALUES ($1,$2,$3,$4,NOW()) \
                         ON CONFLICT (id) DO UPDATE \
                            SET last_discovered_at = NOW() \
                            WHERE nodes.last_discovered_at IS NULL \
                               OR nodes.last_discovered_at < NOW() - INTERVAL '24 hours' \
                         RETURNING id;",
                    )
                    .bind(entry.address.to_string())
                    .bind(entry.tcp_port as i32)
                    .bind(entry.udp_port as i32)
                    .bind(entry.id.as_bytes())
                    .fetch_optional(&pool)
                    .await;

                    if let Ok(Some(_)) = discovered {
                        let _ = tx.send(entry);
                    }
                }

                info!("Current nodes: {}", node.num_nodes());
            }
        })
    };

    // The channel is unbounded, so it can still hold many queued nodes when
    // shutdown starts: check the token first so we don't dial all of them.
    let mut status_task = {
        let pool = pool.clone();
        let tracker = tracker.clone();
        let cancel_token = cancel_token.clone();
        tokio::spawn(async move {
            loop {
                let entry = tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => break,
                    entry = rx.recv() => match entry {
                        Some(entry) => entry,
                        None => break,
                    },
                };
                let addr = SocketAddr::from((entry.address, entry.tcp_port));

                let pool = pool.clone();
                tracker.spawn(async move {
                    let node_id = entry.id.as_bytes();
                    let result = match dial(addr).await {
                        Ok(mut stream) => {
                            handle_outgoing_connection(&mut stream, &pool, node_id, addr).await
                        }
                        Err(err) => Err(err),
                    };
                    if let Err(err) = &result {
                        log_connection_error(err);
                    }
                    record_attempt(&pool, Some(node_id), addr, OUTGOING, &result).await;
                });
            }
            info!("Status task shutting down");
        })
    };

    let mut server_task = {
        let pool = pool.clone();
        let tracker = tracker.clone();
        let cancel_token = cancel_token.clone();
        tokio::spawn(async move {
            let tcp_bind_addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, SERVER_PORT));
            let listener = TcpListener::bind(tcp_bind_addr)
                .await
                .expect("server to start");
            info!("Server started on [::]:{SERVER_PORT}");

            loop {
                let (mut socket, addr) = tokio::select! {
                    _ = cancel_token.cancelled() => {
                        info!("Server task shutting down");
                        break;
                    }
                    conn = listener.accept() => match conn {
                        Ok(conn) => conn,
                        Err(err) => {
                            error!("Failed to accept connection: {}", err);
                            continue;
                        }
                    },
                };
                info!("New connection: {:?}", addr);

                let pool = pool.clone();
                tracker.spawn(async move {
                    let mut node_id = None;
                    let result = handle_incoming_connection(
                        &mut socket,
                        &pool,
                        &secret_key.secret_bytes(),
                        &mut node_id,
                        addr,
                    )
                    .await;
                    if let Err(err) = &result {
                        log_connection_error(err);
                    }
                    record_attempt(&pool, node_id.as_deref(), addr, INCOMING, &result).await;
                    info!("Connection closed ({:?})", addr);
                });
            }
        })
    };

    let mut stats_task = {
        let pool = pool.clone();
        let cancel_token = cancel_token.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(DAILY_STATS_INTERVAL);
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => break,
                    _ = interval.tick() => {}
                }
                match snapshot_daily_stats(&pool).await {
                    Ok(days) if !days.is_empty() => {
                        info!("Computed daily stats for {}", days.join(", "))
                    }
                    Ok(_) => {}
                    Err(err) => warn!("Failed to compute daily stats: {}", err),
                }
            }
        })
    };

    // docker stop / compose down send SIGTERM, not SIGINT, so both need to be
    // handled for graceful shutdown to actually trigger under real deployment.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received Ctrl+C, shutting down");
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM, shutting down");
        }
        _ = &mut discovery_task => {
            warn!("Discovery task exited unexpectedly");
        }
        _ = &mut server_task => {
            warn!("Server task exited unexpectedly");
        }
        _ = &mut status_task => {
            warn!("Status task exited unexpectedly");
        }
        _ = &mut stats_task => {
            warn!("Daily stats task exited unexpectedly");
        }
    }

    // Signal the main loops to stop starting new work, and wait for them to
    // actually finish (they may be mid-lookup/mid-accept).
    cancel_token.cancel();
    info!("Waiting for the main loops to stop...");
    let _ = tokio::join!(discovery_task, server_task, status_task, stats_task);

    // Now drain: let every already-spawned connection handler run to completion
    // instead of being dropped when the process exits.
    // Bounded by SHUTDOWN_GRACE_PERIOD so we exit on our own before Docker's
    // SIGKILL; a second signal skips the wait.
    tracker.close();
    info!(
        "Waiting up to {:?} for {} in-flight connection(s) to finish...",
        SHUTDOWN_GRACE_PERIOD,
        tracker.len()
    );
    tokio::select! {
        _ = tracker.wait() => info!("Shutdown complete"),
        _ = tokio::time::sleep(SHUTDOWN_GRACE_PERIOD) => {
            warn!(
                "Grace period elapsed, dropping {} in-flight connection(s)",
                tracker.len()
            );
        }
        _ = tokio::signal::ctrl_c() => warn!("Received second Ctrl+C, forcing shutdown"),
        _ = sigterm.recv() => warn!("Received second SIGTERM, forcing shutdown"),
    }
}

/// Fills daily_stats for every finished day that isn't in daily_stats_runs
/// yet, from the first day with a successful handshake. A node counts on a
/// day when it completed a handshake with us that day, in either direction.
/// It all runs as one statement, so a day is either fully computed or not at
/// all, and running it again only picks up the days still missing.
/// Returns the days computed.
async fn snapshot_daily_stats(pool: &PgPool) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH missing AS ( \
            SELECT d::date AS day \
            FROM generate_series( \
                (SELECT min(attempted_at)::date FROM connection_attempts WHERE outcome = 'success'), \
                CURRENT_DATE - 1, \
                INTERVAL '1 day') AS d \
            WHERE NOT EXISTS (SELECT 1 FROM daily_stats_runs r WHERE r.day = d::date) \
         ), stats AS ( \
            INSERT INTO daily_stats \
                (day, network_id, genesis, fork_id, client_name, client_version, nodes, ips) \
            SELECT m.day, n.network_id, n.genesis, n.fork_id, \
                   NULLIF(split_part(n.client, '/', 1), ''), \
                   substring(n.client FROM '/v?([0-9]+\\.[0-9]+\\.[0-9]+)'), \
                   count(DISTINCT a.node_id), count(DISTINCT a.ip) \
            FROM missing m \
            JOIN connection_attempts a ON a.outcome = 'success' \
                 AND a.attempted_at >= m.day AND a.attempted_at < m.day + 1 \
            JOIN nodes n ON n.id = a.node_id \
            GROUP BY 1, 2, 3, 4, 5, 6 \
            ON CONFLICT DO NOTHING \
         ) \
         INSERT INTO daily_stats_runs (day) SELECT day FROM missing \
         ON CONFLICT DO NOTHING \
         RETURNING day::text;",
    )
    .fetch_all(pool)
    .await
}

// Subprotocol-specific disconnects (0x10) are the one case that most likely
// points at a bug in our own code rather than expected peer behavior, so they
// get bumped to error! while everything else stays at its usual quiet level.
fn log_connection_error(err: &errors::Errors) {
    match err {
        errors::Errors::Disconnect(message::DisconnectReason::SubprotocolError) => {
            error!("{}", err);
        }
        errors::Errors::Disconnect(_)
        | errors::Errors::TimeOut
        | errors::Errors::UnreachableNode
        | errors::Errors::ConnectionRefused => {
            trace!("{}", err);
        }
        errors::Errors::EIP8Error(_)
        | errors::Errors::UnexpectedMessage(_)
        | errors::Errors::UnreadablePayload(_)
        | errors::Errors::Other(_) => {
            warn!("{}", err);
        }
    }
}

const INCOMING: &str = "incoming";
const OUTGOING: &str = "outgoing";

async fn dial(addr: SocketAddr) -> Result<TcpStream, errors::Errors> {
    match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err(errors::Errors::ConnectionRefused)
        }
        Ok(Err(_)) => Err(errors::Errors::UnreachableNode),
        Err(_) => Err(errors::Errors::TimeOut),
    }
}

// Stores one row in connection_attempts. A failure to write is only logged:
// it must not change how the connection itself is reported.
async fn record_attempt(
    pool: &PgPool,
    node_id: Option<&[u8]>,
    addr: SocketAddr,
    direction: &str,
    result: &Result<(), errors::Errors>,
) {
    let (outcome, disconnect_reason, detail) = match result {
        Ok(()) => ("success", None, None),
        Err(err) => {
            let reason = match err {
                errors::Errors::Disconnect(reason) => Some(reason.code() as i16),
                _ => None,
            };
            let detail = match err {
                errors::Errors::Other(_)
                | errors::Errors::UnexpectedMessage(_)
                | errors::Errors::EIP8Error(_) => {
                    Some(err.to_string().chars().take(500).collect::<String>())
                }
                _ => None,
            };
            (err.kind(), reason, detail)
        }
    };
    let tcp_port = (direction == OUTGOING).then_some(addr.port() as i32);

    if let Err(err) = sqlx::query(
        "INSERT INTO connection_attempts \
            (node_id, ip, tcp_port, direction, outcome, disconnect_reason, detail) \
         VALUES ($1,$2,$3,$4,$5,$6,$7);",
    )
    .bind(node_id)
    .bind(addr.ip().to_canonical().to_string())
    .bind(tcp_port)
    .bind(direction)
    .bind(outcome)
    .bind(disconnect_reason)
    .bind(detail)
    .execute(pool)
    .await
    {
        warn!("Couldn't record connection attempt: {}", err);
    }
}

// How long the outgoing handler waits for the peer's STATUS before sending
// ours anyway (see handle_outgoing_connection). Well under the 5s handshake
// timeout clients like Geth and Bor use.
const STATUS_WAIT: Duration = Duration::from_secs(2);

// Sends our (mainnet) STATUS for the negotiated eth version.
async fn send_status(
    version: u32,
    stream: &mut TcpStream,
    egress_mac: &mut mac::MAC,
    egress_aes: &mut utils::Aes256Ctr64BE,
) {
    let payload = if version >= 69 {
        message::create_eth69_status_message(message::Status69 {
            version,
            network_id: NETWORK_ID,
            genesis: GENESIS_HASH.to_vec(),
            fork_id: (FORK_HASH.to_vec(), FORK_NEXT),
            earliest: 0,
            latest: 0,
            latest_hash: GENESIS_HASH.to_vec(),
        })
    } else {
        message::create_status_message(message::Status {
            version,
            network_id: NETWORK_ID,
            td: vec![0],
            blockhash: GENESIS_HASH.to_vec(),
            genesis: GENESIS_HASH.to_vec(),
            fork_id: (FORK_HASH.to_vec(), FORK_NEXT),
        })
    };
    let _ = utils::send_message(payload, stream, egress_mac, egress_aes).await;
}

// Which message we expect next during the handshake.
#[derive(Clone, Copy)]
enum PeerMessage {
    Hello,
    Status,
}

// Reads the next frame and turns a DISCONNECT into `Errors::Disconnect`.
// Snappy compression only starts after HELLO, so a disconnect sent instead of
// HELLO is plain RLP while one sent instead of STATUS is compressed.
async fn read_peer_message(
    stream: &mut TcpStream,
    ingress_mac: &mut mac::MAC,
    ingress_aes: &mut utils::Aes256Ctr64BE,
    expected: PeerMessage,
) -> Result<Vec<u8>, errors::Errors> {
    let mut body = utils::read_message(stream, ingress_mac, ingress_aes).await?;

    // Some peers PING before sending their STATUS. We don't answer: the
    // handshake is over long before they'd give up waiting for a PONG.
    while matches!(expected, PeerMessage::Status) && matches!(body[0], 0x02 | 0x03) {
        trace!("Skipping PING/PONG while waiting for STATUS");
        body = utils::read_message(stream, ingress_mac, ingress_aes).await?;
    }

    if body[0] == 0x01 {
        let compressed = matches!(expected, PeerMessage::Status);
        // A disconnect we can't parse is more likely a bug on our side than a
        // real reason code, so report the raw payload instead of inventing one.
        let reason = message::parse_disconnect_message(&body[1..], compressed)
            .ok_or_else(|| errors::Errors::UnreadablePayload(body[1..].to_vec()))?;
        trace!("Disconnect: {}", reason);
        return Err(errors::Errors::Disconnect(reason));
    }

    let expected_id = match expected {
        PeerMessage::Hello => 0x80,
        PeerMessage::Status => 0x10,
    };
    if body[0] != expected_id {
        trace!(
            "expected message 0x{:02x}, got 0x{:02x}",
            expected_id, body[0]
        );
        return Err(errors::Errors::UnexpectedMessage(body[0]));
    }

    Ok(body)
}

#[tracing::instrument(
    skip(stream, pool, private_key, node_id),
    fields(remote_id = tracing::field::Empty, ip = tracing::field::Empty, client = tracing::field::Empty, eth_version = tracing::field::Empty, network_id = tracing::field::Empty)
)]
async fn handle_incoming_connection(
    stream: &mut TcpStream,
    pool: &PgPool,
    private_key: &[u8],
    // Set as soon as the peer has identified itself, so the caller can
    // attribute the attempt even when a later step fails.
    node_id: &mut Option<Vec<u8>>,
    // Taken from accept(): asking the socket again panics if the peer
    // already hung up.
    peer_addr: SocketAddr,
) -> Result<(), errors::Errors> {
    let peer_addr = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port());
    let span = tracing::Span::current();
    span.record("ip", peer_addr.ip().to_string());

    let mut nonce = vec![0; 32];
    rand::rng().fill_bytes(&mut nonce);
    let ephemeral_privkey = SecretKey::new(&mut secp256k1::rand::thread_rng())
        .secret_bytes()
        .to_vec();
    let pad = vec![0; 100]; // should be generated randomly but we don't really care

    // Handle auth eip8 message
    let (payload, shared_mac_data) = utils::read_auth_eip8(stream).await?;
    let (remote_id, remote_nonce, ephemeral_shared_secret) =
        utils::verify_auth_eip8(&payload, &shared_mac_data, private_key, &ephemeral_privkey)
            .map_err(|err| errors::Errors::EIP8Error(err.to_string()))?;
    span.record("remote_id", hex::encode(&remote_id[0..6]));
    *node_id = Some(remote_id.clone());

    // Send Ack message
    let init_msg = utils::create_ack(&remote_id, &nonce, &ephemeral_privkey, &pad)
        .map_err(|err| errors::Errors::EIP8Error(err.to_string()))?;
    stream.write_all(&init_msg).await?;

    // Setup Frame
    // IMPORTANT!!! When receiving connection we reverse nonce order (see https://github.com/paradigmxyz/reth/blob/main/crates/net/ecies/src/algorithm.rs#L584C31-L584C39)
    let nonce_material = [nonce.clone(), remote_nonce.clone()].concat();
    let mut hasher = Keccak256::new();
    hasher.update(&nonce_material);
    let h_nonce = hasher.finalize().to_vec();
    let remote_data = [shared_mac_data, payload].concat();
    let (mut ingress_aes, mut ingress_mac, mut egress_aes, mut egress_mac) = utils::setup_frame(
        remote_nonce,
        nonce,
        ephemeral_shared_secret,
        remote_data,
        init_msg,
        h_nonce,
    );

    info!("Sending HELLO message");
    // Create Hello
    let secp = secp256k1::Secp256k1::new();
    let private_key = secp256k1::SecretKey::from_slice(&private_key).unwrap();
    let hello_message = message::HelloMessage {
        protocol_version: message::BASE_PROTOCOL_VERSION,
        client: String::from("deadbrain corp."),
        capabilities: vec![
            ("eth".into(), 64),
            ("eth".into(), 65),
            ("eth".into(), 66),
            ("eth".into(), 67),
            ("eth".into(), 68),
            ("eth".into(), 69),
        ],
        port: 0,
        id: secp256k1::PublicKey::from_secret_key(&secp, &private_key).serialize_uncompressed()
            [1..]
            .to_vec(),
    };

    let payload = message::create_hello_message(hello_message);
    let _ = utils::send_message(payload, stream, &mut egress_mac, &mut egress_aes).await;

    // Handle HELLO
    let uncrypted_body = read_peer_message(
        stream,
        &mut ingress_mac,
        &mut ingress_aes,
        PeerMessage::Hello,
    )
    .await?;

    let hello = message::parse_hello_message(&uncrypted_body[1..])
        .map_err(|_| errors::Errors::UnreadablePayload(uncrypted_body[1..].to_vec()))?;
    span.record("client", &hello.client);

    let capabilities = serde_json::to_string(&hello.capabilities).unwrap();

    // We need to find the highest eth version it supports
    let mut version = 0;
    for capability in &hello.capabilities {
        if capability.0.to_string() == "eth" {
            if capability.1 > version && capability.1 < 70 {
                version = capability.1;
            }
        }
    }
    span.record("eth_version", version);

    info!("Handling STATUS message");
    let uncrypted_body = read_peer_message(
        stream,
        &mut ingress_mac,
        &mut ingress_aes,
        PeerMessage::Status,
    )
    .await?;

    let (network_id, fork_id, genesis) = if version >= 69 {
        let status = match message::parse_eth69_status_message(&uncrypted_body[1..]) {
            Ok(status) => status,
            Err(err) => {
                warn!("Fail to parse STATUS eth/69 : {}", err);
                return Err(errors::Errors::UnreadablePayload(
                    uncrypted_body[1..].to_vec(),
                ));
            }
        };

        info!("Found eth69 status {:?}", &status);
        (status.network_id, status.fork_id.0, status.genesis)
    } else {
        let status = match message::parse_status_message(&uncrypted_body[1..]) {
            Ok(status) => status,
            Err(err) => {
                warn!("Fail to parse STATUS eth/68 and lower : {}", err);
                return Err(errors::Errors::UnreadablePayload(
                    uncrypted_body[1..].to_vec(),
                ));
            }
        };
        info!("Found status {:?}", &status);
        (status.network_id, status.fork_id.0, status.genesis)
    };
    span.record("network_id", network_id);
    send_status(version, stream, &mut egress_mac, &mut egress_aes).await;

    info!("Sending STATUS message done");

    let cap: Vec<(String, u32)> = serde_json::from_str(&capabilities).unwrap();
    // last_ping_timestamp is the last successful handshake in either direction.
    sqlx::query("INSERT INTO nodes (ip, tcp_port, id, network_id, fork_id, genesis, client, capabilities, last_ping_timestamp) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW()) ON CONFLICT (id) DO UPDATE SET network_id=$4, fork_id = $5, genesis=$6, client=$7, capabilities=$8, last_ping_timestamp = NOW();")
        .bind(peer_addr.ip().to_string())
        .bind(peer_addr.port() as i32)
        .bind(&remote_id)
        .bind(network_id as i64)
        .bind(&fork_id)
        .bind(&genesis)
        .bind(&hello.client)
        .bind(serde_json::to_value(&cap).unwrap())
        .execute(pool)
        .await?;

    Ok(())
}

#[tracing::instrument(
    skip(stream, pool, remote_id),
    fields(remote_id = %hex::encode(&remote_id[0..6]), client = tracing::field::Empty, ip = tracing::field::Empty, eth_version = tracing::field::Empty, network_id = tracing::field::Empty)
)]
async fn handle_outgoing_connection(
    stream: &mut TcpStream,
    pool: &PgPool,
    remote_id: &[u8],
    peer_addr: SocketAddr,
) -> Result<(), errors::Errors> {
    let span = tracing::Span::current();
    let peer_addr = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port());
    span.record("ip", peer_addr.ip().to_string());
    let private_key = SecretKey::new(&mut secp256k1::rand::thread_rng())
        .secret_bytes()
        .to_vec();
    let mut nonce = vec![0; 32];
    rand::rng().fill_bytes(&mut nonce);
    let ephemeral_privkey = SecretKey::new(&mut secp256k1::rand::thread_rng())
        .secret_bytes()
        .to_vec();
    let pad = vec![0; 100]; // should be generated randomly but we don't really care

    /******************
     *
     *  Create Auth message (EIP8 supported)
     *
     ******************/
    info!("Creating EIP8 Auth message");
    let init_msg =
        utils::create_auth_eip8(remote_id, &private_key, &nonce, &ephemeral_privkey, &pad)
            .map_err(|err| errors::Errors::EIP8Error(err.to_string()))?;

    // send the message
    info!("Sending EIP8 Auth message");

    stream.write_all(&init_msg).await?;

    info!("waiting for answer...");

    // Read Ack
    let (payload, shared_mac_data) = utils::read_ack_message(stream).await?;

    // Handle Ack
    info!("ACK message received");
    let (_, remote_nonce, ephemeral_shared_secret) =
        utils::handle_ack_message(&payload, &shared_mac_data, &private_key, &ephemeral_privkey)
            .map_err(|err| errors::Errors::EIP8Error(err.to_string()))?;

    /******************
     *
     *  Setup Frame
     *
     ******************/

    let nonce_material = [remote_nonce.clone(), nonce.clone()].concat();
    let mut hasher = Keccak256::new();
    hasher.update(&nonce_material);
    let h_nonce = hasher.finalize().to_vec();
    let remote_data = [shared_mac_data, payload].concat();
    let (mut ingress_aes, mut ingress_mac, mut egress_aes, mut egress_mac) = utils::setup_frame(
        remote_nonce,
        nonce,
        ephemeral_shared_secret,
        remote_data,
        init_msg,
        h_nonce,
    );

    info!("Frame setup done !");

    info!("Received Ack, waiting for Header");

    /******************
     *
     *  Handle HELLO
     *
     ******************/

    let uncrypted_body = read_peer_message(
        stream,
        &mut ingress_mac,
        &mut ingress_aes,
        PeerMessage::Hello,
    )
    .await?;
    let hello_message = message::parse_hello_message(&uncrypted_body[1..])
        .map_err(|_| errors::Errors::UnreadablePayload(uncrypted_body[1..].to_vec()))?;
    span.record("client", &hello_message.client);

    let capabilities = serde_json::to_string(&hello_message.capabilities).unwrap();

    // We need to find the highest eth version it supports
    let mut version = 0;
    for capability in &hello_message.capabilities {
        if capability.0.to_string() == "eth" {
            if capability.1 > version && capability.1 < 70 {
                version = capability.1;
            }
        }
    }
    span.record("eth_version", version);

    /******************
     *
     *  Create Hello
     *
     ******************/

    info!("Sending HELLO message");
    // Create Hello
    let secp = secp256k1::Secp256k1::new();
    let private_key = secp256k1::SecretKey::from_slice(&private_key).unwrap();
    let hello = message::HelloMessage {
        protocol_version: message::BASE_PROTOCOL_VERSION,
        client: String::from("deadbrain corp."),
        capabilities: vec![
            ("eth".into(), 64),
            ("eth".into(), 65),
            ("eth".into(), 66),
            ("eth".into(), 67),
            ("eth".into(), 68),
            ("eth".into(), 69),
            // TODO: add 70 and 71
        ],
        port: 0,
        id: secp256k1::PublicKey::from_secret_key(&secp, &private_key).serialize_uncompressed()
            [1..]
            .to_vec(),
    };

    let payload = message::create_hello_message(hello);
    let _ = utils::send_message(payload, stream, &mut egress_mac, &mut egress_aes).await;

    /******************
     *
     *  Send STATUS message
     *
     *  Our STATUS is mainnet's, so a peer on another network
     *  disconnects as soon as it sees it, before we learn which
     *  network it's on. Most clients send their STATUS right
     *  after HELLO, so we wait briefly for it first. Some (Bor)
     *  wait for ours and time out otherwise, so after
     *  STATUS_WAIT we send ours anyway (issue #16).
     *
     *  `peek()` waits for bytes that actually arrived and
     *  consumes nothing, so timing out can't leave half a frame
     *  read and break the MAC/AES state. (`readable()` looked
     *  equivalent but returns at once while the socket is still
     *  flagged readable from the HELLO read, so it never waited.)
     *
     ******************/

    let mut first_byte = [0u8; 1];
    let theirs_first = matches!(
        tokio::time::timeout(STATUS_WAIT, stream.peek(&mut first_byte)).await,
        Ok(Ok(n)) if n > 0
    );
    if !theirs_first {
        info!("No STATUS yet, sending ours first");
        send_status(version, stream, &mut egress_mac, &mut egress_aes).await;
    }

    /******************
     *
     *  Handle STATUS message
     *
     ******************/

    info!("Handling STATUS message");
    let uncrypted_body = read_peer_message(
        stream,
        &mut ingress_mac,
        &mut ingress_aes,
        PeerMessage::Status,
    )
    .await?;

    let (their_network_id, their_fork_id, their_genesis) = if version >= 69 {
        let their_status = message::parse_eth69_status_message(&uncrypted_body[1..])
            .map_err(|_| errors::Errors::UnreadablePayload(uncrypted_body[1..].to_vec()))?;
        info!("network_id = {:?}", &their_status.network_id);

        (
            their_status.network_id,
            their_status.fork_id.0,
            their_status.genesis,
        )
    } else {
        let their_status = message::parse_status_message(&uncrypted_body[1..])
            .map_err(|_| errors::Errors::UnreadablePayload(uncrypted_body[1..].to_vec()))?;
        info!("network_id = {:?}", &their_status.network_id);

        (
            their_status.network_id,
            their_status.fork_id.0,
            their_status.genesis,
        )
    };
    span.record("network_id", their_network_id);
    if theirs_first {
        send_status(version, stream, &mut egress_mac, &mut egress_aes).await;
    }

    let cap: Vec<(String, u32)> = serde_json::from_str(&capabilities).unwrap();
    sqlx::query("UPDATE nodes SET network_id = $1, fork_id = $2, genesis = $3, capabilities = $4, client = $5, last_ping_timestamp = NOW() WHERE id = $6;")
        .bind(their_network_id as i64)
        .bind(&their_fork_id)
        .bind(&their_genesis)
        .bind(serde_json::to_value(&cap).unwrap())
        .bind(&hello_message.client)
        .bind(&remote_id)
        .execute(pool)
        .await?;

    Ok(())
}
