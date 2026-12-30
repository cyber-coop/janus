use std::error::Error;
use std::fmt;

use crate::message::DisconnectReason;

#[derive(Debug, Clone)]
pub enum Errors {
    UnreachableNode,
    ConnectionRefused,
    Disconnect(DisconnectReason),
    // Carries the underlying crypto/RLP error, e.g. a MAC mismatch.
    EIP8Error(String),
    TimeOut,
    UnexpectedMessage(u8),
    UnreadablePayload(Vec<u8>),
    Other(String),
}

impl fmt::Display for Errors {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Errors::UnreachableNode => write!(f, "Unreachable node"),
            Errors::ConnectionRefused => write!(f, "Connection refused"),
            Errors::Disconnect(reason) => write!(f, "node disconnected: {}", reason),
            Errors::EIP8Error(detail) => write!(f, "EIP8 error: {}", detail),
            Errors::TimeOut => write!(f, "Time Out error"),
            Errors::UnexpectedMessage(code) => {
                write!(f, "Unexpected message type 0x{:02x} during handshake", code)
            }
            Errors::UnreadablePayload(payload) => {
                write!(f, "Couldn't read payload {}", hex::encode(payload))
            }
            Errors::Other(detail) => write!(f, "{}", detail),
        }
    }
}

impl Error for Errors {}

impl Errors {
    // Stable label stored in connection_attempts.outcome.
    pub fn kind(&self) -> &'static str {
        match self {
            Errors::UnreachableNode => "unreachable",
            Errors::ConnectionRefused => "refused",
            Errors::Disconnect(_) => "disconnect",
            Errors::EIP8Error(_) => "handshake_error",
            Errors::TimeOut => "timeout",
            Errors::UnexpectedMessage(_) => "unexpected_message",
            Errors::UnreadablePayload(_) => "unreadable_payload",
            Errors::Other(_) => "other",
        }
    }
}

// Lets most existing `?` call sites keep working unchanged: timeouts and I/O
// failures get bucketed automatically, while call sites that know they're
// hitting a specific failure mode (crypto, disconnect, parsing) still build
// the more specific variant explicitly instead of relying on this fallback.
impl From<std::io::Error> for Errors {
    fn from(err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::TimedOut {
            Errors::TimeOut
        } else {
            Errors::Other(err.to_string())
        }
    }
}

impl From<Box<dyn Error>> for Errors {
    fn from(err: Box<dyn Error>) -> Self {
        if err.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
            return Errors::TimeOut;
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::TimedOut {
                return Errors::TimeOut;
            }
        }
        Errors::Other(err.to_string())
    }
}

impl From<sqlx::Error> for Errors {
    fn from(err: sqlx::Error) -> Self {
        Errors::Other(err.to_string())
    }
}
