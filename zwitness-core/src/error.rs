use std::fmt;

/// Why a piece of server or peer data was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes could not be parsed, or a field has the wrong length.
    Malformed(String),
    /// The request is outside what this version can verify (network, height range, format).
    Unsupported(String),
    /// Equihash solution or target check failed.
    BadPow {
        height: Option<u32>,
        reason: &'static str,
    },
    /// `nBits` differs from the difficulty adjustment result.
    BadDifficulty {
        height: u32,
        expected: u32,
        got: u32,
    },
    /// Block time breaks the median-time-past rules.
    BadTime { height: u32, reason: &'static str },
    /// Hash linkage broken (previous-block hash, checkpoint, or claimed block hash).
    BadLink { height: u32, reason: &'static str },
    /// Data does not match what the verified header commits to.
    Mismatch { height: u32, what: &'static str },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(s) => write!(f, "malformed data: {s}"),
            Error::Unsupported(s) => write!(f, "not supported by this version: {s}"),
            Error::BadPow { height, reason } => {
                write!(f, "bad proof of work at {height:?}: {reason}")
            }
            Error::BadDifficulty {
                height,
                expected,
                got,
            } => {
                write!(
                    f,
                    "bad nBits at {height}: expected {expected:#010x}, got {got:#010x}"
                )
            }
            Error::BadTime { height, reason } => write!(f, "bad block time at {height}: {reason}"),
            Error::BadLink { height, reason } => {
                write!(f, "broken chain link at {height}: {reason}")
            }
            Error::Mismatch { height, what } => write!(f, "mismatch at {height}: {what}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
