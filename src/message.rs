use std::error;

const BASE_PROTOCOL_OFFSET: u8 = 16;
pub const BASE_PROTOCOL_VERSION: u32 = 5;

// devp2p caps a message at 16 MiB; the snappy header states the decompressed
// size, so check it before letting the decoder allocate that much.
const MAX_DECOMPRESSED_SIZE: usize = 16 * 1024 * 1024;

fn decompress(payload: &[u8]) -> Result<Vec<u8>, Box<dyn error::Error>> {
    if snap::raw::decompress_len(payload)? > MAX_DECOMPRESSED_SIZE {
        return Err("snappy payload exceeds 16 MiB once decompressed".into());
    }
    Ok(snap::raw::Decoder::new().decompress_vec(payload)?)
}

// https://github.com/ethereum/devp2p/blob/master/rlpx.md#disconnect-0x01
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    DisconnectRequested,
    TcpSubsystemError,
    BreachOfProtocol,
    UselessPeer,
    TooManyPeers,
    AlreadyConnected,
    IncompatibleP2PVersion,
    NullNodeIdentity,
    ClientQuitting,
    UnexpectedIdentity,
    SameIdentity,
    ReadTimeout,
    SubprotocolError,
    Unknown(u8),
}

impl From<u8> for DisconnectReason {
    fn from(reason: u8) -> Self {
        match reason {
            0x00 => Self::DisconnectRequested,
            0x01 => Self::TcpSubsystemError,
            0x02 => Self::BreachOfProtocol,
            0x03 => Self::UselessPeer,
            0x04 => Self::TooManyPeers,
            0x05 => Self::AlreadyConnected,
            0x06 => Self::IncompatibleP2PVersion,
            0x07 => Self::NullNodeIdentity,
            0x08 => Self::ClientQuitting,
            0x09 => Self::UnexpectedIdentity,
            0x0A => Self::SameIdentity,
            0x0B => Self::ReadTimeout,
            0x10 => Self::SubprotocolError,
            other => Self::Unknown(other),
        }
    }
}

impl DisconnectReason {
    pub fn code(self) -> u8 {
        match self {
            Self::DisconnectRequested => 0x00,
            Self::TcpSubsystemError => 0x01,
            Self::BreachOfProtocol => 0x02,
            Self::UselessPeer => 0x03,
            Self::TooManyPeers => 0x04,
            Self::AlreadyConnected => 0x05,
            Self::IncompatibleP2PVersion => 0x06,
            Self::NullNodeIdentity => 0x07,
            Self::ClientQuitting => 0x08,
            Self::UnexpectedIdentity => 0x09,
            Self::SameIdentity => 0x0A,
            Self::ReadTimeout => 0x0B,
            Self::SubprotocolError => 0x10,
            Self::Unknown(code) => code,
        }
    }
}

impl std::fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let s = match self {
            Self::DisconnectRequested => "Disconnect requested",
            Self::TcpSubsystemError => "TCP sub-system error",
            Self::BreachOfProtocol => "Breach of protocol",
            Self::UselessPeer => "Useless peer",
            Self::TooManyPeers => "Too many peers",
            Self::AlreadyConnected => "Already connected",
            Self::IncompatibleP2PVersion => "Incompatible P2P protocol version",
            Self::NullNodeIdentity => "Null node identity received",
            Self::ClientQuitting => "Client quitting",
            Self::UnexpectedIdentity => "Unexpected identity",
            Self::SameIdentity => "Identity is the same as this node",
            Self::ReadTimeout => "Timeout waiting for a message",
            Self::SubprotocolError => "Subprotocol-specific reason",
            Self::Unknown(reason) => return write!(f, "Unknown disconnect reason ({})", reason),
        };
        write!(f, "{}", s)
    }
}

// Snappy compression only applies once both sides have exchanged HELLO, so a
// disconnect sent in place of HELLO arrives as plain RLP.
pub fn parse_disconnect_message(payload: &[u8], compressed: bool) -> Option<DisconnectReason> {
    let decompressed;
    let message = if compressed {
        decompressed = decompress(payload).ok()?;
        &decompressed[..]
    } else {
        payload
    };

    // The spec wraps the reason in a list ([reason]), but some clients send
    // the bare value, so accept both.
    let r = rlp::Rlp::new(message);
    let reason: u8 = if r.is_list() {
        r.val_at(0).ok()?
    } else {
        r.as_val().ok()?
    };
    Some(reason.into())
}

pub fn create_ping_message() -> Vec<u8> {
    let payload = rlp::encode_list(&[0_u8; 0]);
    let code: Vec<u8> = vec![0x02];

    let mut enc = snap::raw::Encoder::new();
    let payload_compressed = enc.compress_vec(&payload).unwrap();

    return [code.to_vec(), payload_compressed].concat();
}

pub fn create_pong_message() -> Vec<u8> {
    let payload = rlp::encode_list(&[0_u8; 0]);
    let code: Vec<u8> = vec![0x03];

    let mut enc = snap::raw::Encoder::new();
    let payload_compressed = enc.compress_vec(&payload).unwrap();

    return [code.to_vec(), payload_compressed].concat();
}

#[derive(Debug)]
pub struct Status {
    pub version: u32,
    pub network_id: u64,
    pub td: Vec<u8>,
    pub blockhash: Vec<u8>,
    pub genesis: Vec<u8>,
    pub fork_id: (Vec<u8>, u64), // [Fork Hash, Next Fork]
}

// Create status message following the ETH protocol
pub fn create_status_message(status: Status) -> Vec<u8> {
    let mut s = rlp::RlpStream::new();
    s.begin_unbounded_list();
    s.append(&status.version);
    s.append(&status.network_id);
    s.append(&status.td);
    s.append(&status.blockhash);
    s.append(&status.genesis);
    s.begin_list(2);
    s.append(&status.fork_id.0);
    s.append(&status.fork_id.1);

    s.finalize_unbounded_list();

    let payload = s.as_raw();
    let code: Vec<u8> = vec![0x00 + BASE_PROTOCOL_OFFSET];

    let mut enc = snap::raw::Encoder::new();
    let payload_compressed = enc.compress_vec(&payload).unwrap();

    return [code.to_vec(), payload_compressed].concat();
}

pub fn parse_status_message(payload: &[u8]) -> Result<Status, Box<dyn error::Error>> {
    let message = decompress(payload)?;

    let r = rlp::Rlp::new(&message);
    if !r.is_list() || r.is_empty() {
        return Err("empty or malformed STATUS".into());
    }

    let version: u32 = r.val_at(0)?;
    let network_id: u64 = r.val_at(1)?;
    let td: Vec<u8> = r.val_at(2)?;
    let blockhash: Vec<u8> = r.val_at(3)?;
    let genesis: Vec<u8> = r.val_at(4)?;

    // get forkid info
    let forkidrlp = r.at(5)?;
    let fork_hash: Vec<u8> = forkidrlp.val_at(0)?;
    let fork_next: u64 = forkidrlp.val_at(1)?;

    Ok(Status {
        version,
        network_id,
        td,
        blockhash,
        genesis,
        fork_id: (fork_hash, fork_next),
    })
}

#[derive(Debug)]
pub struct Status69 {
    pub version: u32,
    pub network_id: u64,
    pub genesis: Vec<u8>,
    pub fork_id: (Vec<u8>, u64),
    pub earliest: u32,
    pub latest: u32,
    pub latest_hash: Vec<u8>,
}

pub fn create_eth69_status_message(status: Status69) -> Vec<u8> {
    let mut s = rlp::RlpStream::new();
    s.begin_unbounded_list();
    s.append(&status.version);
    s.append(&status.network_id);
    s.append(&status.genesis);
    s.begin_list(2);
    s.append(&status.fork_id.0);
    s.append(&status.fork_id.1);
    s.append(&status.earliest);
    s.append(&status.latest);
    s.append(&status.latest_hash);
    s.finalize_unbounded_list();

    let payload = s.as_raw();
    let code: Vec<u8> = vec![0x00 + BASE_PROTOCOL_OFFSET];

    let mut enc = snap::raw::Encoder::new();
    let payload_compressed = enc.compress_vec(&payload).unwrap();

    return [code.to_vec(), payload_compressed].concat();
}

pub fn parse_eth69_status_message(payload: &[u8]) -> Result<Status69, Box<dyn error::Error>> {
    let message = decompress(payload)?;

    let r = rlp::Rlp::new(&message);
    if !r.is_list() || r.is_empty() {
        return Err("empty or malformed STATUS".into());
    }

    // Bor (Polygon) still sends the total difficulty right after the network
    // ID, shifting every later field by one. The fork ID is the only list in
    // the message, so find where it is to tell the two layouts apart.
    let shift = if r.at(3)?.is_list() { 0 } else { 1 };

    let version: u32 = r.val_at(0)?;
    let network_id: u64 = r.val_at(1)?;
    let genesis: Vec<u8> = r.val_at(2 + shift)?;
    let forkidrlp = r.at(3 + shift)?;
    let fork_hash: Vec<u8> = forkidrlp.val_at(0)?;
    let fork_next: u64 = forkidrlp.val_at(1)?;
    let earliest: u32 = r.val_at(4 + shift)?;
    let latest: u32 = r.val_at(5 + shift)?;
    let latest_hash: Vec<u8> = r.val_at(6 + shift)?;

    Ok(Status69 {
        version,
        network_id,
        genesis,
        fork_id: (fork_hash, fork_next),
        earliest,
        latest,
        latest_hash,
    })
}

#[derive(Clone, Debug)]
pub struct HelloMessage {
    pub protocol_version: u32,
    pub client: String,
    pub capabilities: Vec<(String, u32)>,
    pub port: u16,
    pub id: Vec<u8>,
}

pub fn create_hello_message(hello: HelloMessage) -> Vec<u8> {
    let mut s = rlp::RlpStream::new();

    s.begin_list(5);
    s.append(&hello.protocol_version);
    s.append(&hello.client);

    s.begin_list(hello.capabilities.len());
    for capability in hello.capabilities {
        s.begin_list(2);
        s.append(&capability.0);
        s.append(&capability.1);
    }

    s.append(&hello.port);
    s.append(&hello.id);

    let payload = s.as_raw();
    let code: Vec<u8> = vec![0x80];
    // Add HELLO code in front
    let message = [code.to_vec(), payload.to_vec()].concat();

    return message;
}

pub fn parse_hello_message(payload: &[u8]) -> Result<HelloMessage, Box<dyn error::Error>> {
    let r = rlp::Rlp::new(payload);

    let protocol_version: u32 = r.val_at(0)?;
    let client: String = r.val_at(1)?;
    let capabilities_list = r.at(2)?;
    if !capabilities_list.is_list() {
        return Err("HELLO capabilities must be a list".into());
    }

    let mut capabilities: Vec<(String, u32)> = vec![];
    for capability in capabilities_list.iter() {
        let name: String = capability.val_at(0)?;
        let version: u32 = capability.val_at(1)?;

        capabilities.push((name, version));
    }

    let port = r.val_at(3)?;
    let id = r.val_at(4)?;

    Ok(HelloMessage {
        protocol_version,
        client,
        capabilities,
        port,
        id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_disconnect_uncompressed_and_compressed() {
        // [0x04] = TooManyPeers
        let plain = rlp::encode_list(&[0x04_u8]).to_vec();
        assert_eq!(
            parse_disconnect_message(&plain, false),
            Some(DisconnectReason::TooManyPeers)
        );

        let compressed = snap::raw::Encoder::new().compress_vec(&plain).unwrap();
        assert_eq!(
            parse_disconnect_message(&compressed, true),
            Some(DisconnectReason::TooManyPeers)
        );
    }

    #[test]
    fn parse_disconnect_bare_reason() {
        // Seen from real peers: snappy-compressed bare byte 0x08, no list
        assert_eq!(
            parse_disconnect_message(&[0x01, 0x00, 0x08], true),
            Some(DisconnectReason::ClientQuitting)
        );
        assert_eq!(
            parse_disconnect_message(&[0x04], false),
            Some(DisconnectReason::TooManyPeers)
        );
        // reason 0 is RLP-encoded as the empty string
        assert_eq!(
            parse_disconnect_message(&[0x80], false),
            Some(DisconnectReason::DisconnectRequested)
        );
        // an empty list still has no reason
        assert_eq!(parse_disconnect_message(&[0xc0], false), None);
    }

    fn eth69_status_fields() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (vec![0xaa; 32], vec![0x22, 0xd5, 0x23, 0xb2], vec![0xbb; 32])
    }

    #[test]
    fn parse_eth69_status_standard() {
        let (genesis, fork_hash, latest_hash) = eth69_status_fields();
        let msg = create_eth69_status_message(Status69 {
            version: 69,
            network_id: 1,
            genesis: genesis.clone(),
            fork_id: (fork_hash.clone(), 0),
            earliest: 0,
            latest: 99_906_077,
            latest_hash,
        });
        let status = parse_eth69_status_message(&msg[1..]).unwrap();
        assert_eq!((status.network_id, status.genesis), (1, genesis));
        assert_eq!(status.fork_id, (fork_hash, 0));
        assert_eq!(status.latest, 99_906_077);
    }

    #[test]
    fn parse_eth69_status_bor_with_td() {
        // Same layout as Polygon peers send: total difficulty after network ID
        let (genesis, fork_hash, latest_hash) = eth69_status_fields();
        let mut s = rlp::RlpStream::new_list(8);
        s.append(&69_u32);
        s.append(&137_u64);
        s.append(&vec![0x5a_u8, 0x63, 0xd8, 0xac]); // td
        s.append(&genesis);
        s.begin_list(2);
        s.append(&fork_hash);
        s.append(&0_u64);
        s.append(&99_906_077_u32);
        s.append(&99_906_077_u32);
        s.append(&latest_hash);
        let compressed = snap::raw::Encoder::new().compress_vec(&s.out()).unwrap();

        let status = parse_eth69_status_message(&compressed).unwrap();
        assert_eq!((status.network_id, status.genesis), (137, genesis));
        assert_eq!(status.fork_id, (fork_hash, 0));
        assert_eq!(status.latest, 99_906_077);
    }

    #[test]
    fn disconnect_reason_code_round_trips() {
        for code in 0..=u8::MAX {
            assert_eq!(DisconnectReason::from(code).code(), code);
        }
    }

    #[test]
    fn malformed_peer_messages_are_errors() {
        let compressed = |b: &[u8]| snap::raw::Encoder::new().compress_vec(b).unwrap();
        let not_a_list = rlp::encode(&42_u32).to_vec();
        let short_list = rlp::encode_list(&[1_u32, 2]).to_vec();

        for bad in [&[][..], &[0xff; 8][..], &not_a_list[..], &short_list[..]] {
            assert!(parse_hello_message(bad).is_err());
            assert!(parse_status_message(&compressed(bad)).is_err());
            assert!(parse_eth69_status_message(&compressed(bad)).is_err());
        }
        // not valid snappy at all
        assert!(parse_status_message(&[0xff; 8]).is_err());
        assert!(parse_eth69_status_message(&[0xff; 8]).is_err());
    }

    #[test]
    fn oversized_snappy_payload_is_rejected() {
        // varint header claiming 1 GiB of decompressed data
        let mut header = vec![];
        let mut n: u64 = 1 << 30;
        while n >= 0x80 {
            header.push((n as u8) | 0x80);
            n >>= 7;
        }
        header.push(n as u8);
        assert!(parse_status_message(&header).is_err());
        assert_eq!(parse_disconnect_message(&header, true), None);
    }
}
