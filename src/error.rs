//! The crate's error type.

use std::fmt;
use std::io;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong while reading a volume.
///
/// Note that most damage does **not** surface as an error: an unreadable
/// cluster inside a file becomes zeros plus an entry in
/// [`FileReader::damaged_ranges`](crate::FileReader::damaged_ranges), and an
/// unparsable directory or MFT record is counted in
/// [`ScanResult::damaged_records`](crate::ScanResult::damaged_records). Errors
/// are reserved for the cases where nothing useful can be returned.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The block device refused to read a range: a bad sector, an I/O
    /// failure, or a read past the end of the device.
    Read {
        /// Byte offset of the failed read.
        offset: u64,
        /// Length of the failed read in bytes.
        len: u64,
        /// What the device reported.
        source: io::Error,
    },
    /// An on-disk structure failed validation (bad signature, impossible
    /// field, checksum mismatch, truncated record).
    Corrupt(String),
    /// The structure is valid, but uses a feature this crate does not decode
    /// (for example an EFS-encrypted NTFS stream).
    Unsupported(String),
    /// Nothing recognisable was found where it was looked for: no file
    /// system, no partition table, no data stream.
    NotFound(String),
}

impl Error {
    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Error::Corrupt(msg.into())
    }

    pub(crate) fn unsupported(msg: impl Into<String>) -> Self {
        Error::Unsupported(msg.into())
    }

    pub(crate) fn not_found(msg: impl Into<String>) -> Self {
        Error::NotFound(msg.into())
    }

    pub(crate) fn read(offset: u64, len: usize, source: io::Error) -> Self {
        Error::Read {
            offset,
            len: len as u64,
            source,
        }
    }

    /// `true` when the device itself failed, as opposed to the data being
    /// readable but wrong.
    pub fn is_read_error(&self) -> bool {
        matches!(self, Error::Read { .. })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read {
                offset,
                len,
                source,
            } => write!(f, "cannot read {len} bytes at offset {offset}: {source}"),
            Error::Corrupt(msg) => write!(f, "corrupt structure: {msg}"),
            Error::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Error::NotFound(msg) => write!(f, "not found: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = match &e {
            Error::Read { source, .. } => source.kind(),
            Error::Corrupt(_) => io::ErrorKind::InvalidData,
            Error::Unsupported(_) => io::ErrorKind::Unsupported,
            Error::NotFound(_) => io::ErrorKind::NotFound,
        };
        io::Error::new(kind, e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_errors_keep_their_source_and_kind() {
        let e = Error::read(4096, 512, io::Error::from(io::ErrorKind::UnexpectedEof));
        assert!(e.is_read_error());
        assert!(std::error::Error::source(&e).is_some());
        assert!(e.to_string().contains("offset 4096"));
        let io: io::Error = e.into();
        assert_eq!(io.kind(), io::ErrorKind::UnexpectedEof);
        let io: io::Error = Error::corrupt("x").into();
        assert_eq!(io.kind(), io::ErrorKind::InvalidData);
    }
}
