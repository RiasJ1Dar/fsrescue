//! The byte-level layer every parser reads through.
//!
//! A raw disk usually refuses unaligned reads: both offset and length must be
//! multiples of the sector size. The NTFS parser, however, wants to read a
//! 48-byte attribute header at an arbitrary offset. [`BlockDevice`] hides that
//! difference ([`AlignedDevice`] does the widening), so everything above works
//! the same on a live disk and on an image file.
//!
//! Reads are allowed to fail per range. A failed read is never fatal for the
//! parsers in this crate: they record the hole and carry on.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;

/// A source of bytes at arbitrary offsets: a disk image, a raw device, a
/// partition inside either.
///
/// Implement this for your own raw-disk handle; wrap it in [`AlignedDevice`]
/// if the handle only accepts sector-aligned reads.
pub trait BlockDevice {
    /// Fill `buf` with the bytes starting at `offset`, or fail without a
    /// partial result.
    ///
    /// Failing is expected on damaged media: the caller treats the range as
    /// unreadable and moves on, so return an error rather than retrying
    /// forever.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Total size in bytes.
    fn len(&self) -> u64;

    /// Sector size reads are aligned to. Defaults to 512.
    fn sector_size(&self) -> u32 {
        512
    }

    /// `true` when the device has no bytes at all.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Convenience: read exactly `n` bytes at `offset` into a new buffer.
    fn read_vec(&mut self, offset: u64, n: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; n];
        self.read_at(offset, &mut buf)?;
        Ok(buf)
    }
}

/// Lets the source be chosen at run time (image or live disk).
impl BlockDevice for Box<dyn BlockDevice> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        (**self).len()
    }

    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }
}

/// Lets a device be borrowed, e.g. to open several partitions of one disk in turn.
impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        (**self).len()
    }

    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }
}

/// Any `Read + Seek` — typically a disk image file — as a [`BlockDevice`].
#[derive(Debug)]
pub struct IoDevice<R> {
    inner: R,
    len: u64,
    sector_size: u32,
}

/// An image file opened for reading.
pub type FileDevice = IoDevice<File>;

impl<R: Read + Seek> IoDevice<R> {
    /// Wrap `inner`; its length is taken by seeking to the end.
    pub fn new(mut inner: R) -> io::Result<Self> {
        let len = inner.seek(SeekFrom::End(0))?;
        Ok(Self {
            inner,
            len,
            sector_size: 512,
        })
    }

    /// Override the assumed sector size (512 by default). Zero is ignored.
    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        if sector_size > 0 {
            self.sector_size = sector_size;
        }
        self
    }

    /// Give back the wrapped reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl IoDevice<File> {
    /// Open an image file read-only.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(File::open(path)?)
    }
}

impl<R: Read + Seek> BlockDevice for IoDevice<R> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64);
        if end.is_none_or(|end| end > self.len) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past the end of the device",
            ));
        }
        self.inner.seek(SeekFrom::Start(offset))?;
        self.inner.read_exact(buf)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }
}

/// An in-memory device, mainly for tests: it can simulate bad sectors.
///
/// ```
/// use fsrescue::{BlockDevice, MemDevice};
///
/// let mut dev = MemDevice::new(vec![7u8; 4096]).with_unreadable(512..1024);
/// let mut buf = [0u8; 16];
/// assert!(dev.read_at(0, &mut buf).is_ok());
/// assert!(dev.read_at(1000, &mut buf).is_err()); // touches the bad range
/// ```
#[derive(Debug, Clone, Default)]
pub struct MemDevice {
    data: Vec<u8>,
    sector_size: u32,
    unreadable: Vec<Range<u64>>,
}

impl MemDevice {
    /// A device holding `data`, with 512-byte sectors and no bad ranges.
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            sector_size: 512,
            unreadable: Vec::new(),
        }
    }

    /// Make every read that touches `range` fail, like a bad sector would.
    pub fn with_unreadable(mut self, range: Range<u64>) -> Self {
        self.unreadable.push(range);
        self
    }

    /// Override the reported sector size. Zero is ignored.
    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        if sector_size > 0 {
            self.sector_size = sector_size;
        }
        self
    }

    /// The bytes behind the device.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

impl BlockDevice for MemDevice {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= self.data.len() as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "read past the end of the device",
                )
            })?;
        if self
            .unreadable
            .iter()
            .any(|bad| bad.start < end && offset < bad.end)
        {
            return Err(io::Error::other("simulated unreadable sector"));
        }
        buf.copy_from_slice(&self.data[offset as usize..end as usize]);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }
}

/// Wrapper for a device that only tolerates sector-aligned reads.
///
/// A request is widened to the sectors that cover it, read, and trimmed back
/// to what the caller asked for.
#[derive(Debug)]
pub struct AlignedDevice<D: BlockDevice> {
    inner: D,
    scratch: Vec<u8>,
}

impl<D: BlockDevice> AlignedDevice<D> {
    /// Wrap `inner`.
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            scratch: Vec::new(),
        }
    }

    /// Give back the wrapped device.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: BlockDevice> BlockDevice for AlignedDevice<D> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let overflow = || io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow");
        let sector = self.inner.sector_size().max(1) as u64;
        let start = offset - (offset % sector);
        let end_unaligned = offset.checked_add(buf.len() as u64).ok_or_else(overflow)?;
        let end = end_unaligned
            .div_ceil(sector)
            .checked_mul(sector)
            .ok_or_else(overflow)?;
        let span = usize::try_from(end - start).map_err(|_| overflow())?;

        if self.scratch.len() < span {
            self.scratch.resize(span, 0);
        }
        self.inner.read_at(start, &mut self.scratch[..span])?;

        let from = (offset - start) as usize;
        buf.copy_from_slice(&self.scratch[from..from + buf.len()]);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
}

/// A window of a device at a fixed offset — a partition inside a disk image.
#[derive(Debug)]
pub struct SubDevice<D: BlockDevice> {
    inner: D,
    base: u64,
    len: u64,
}

impl<D: BlockDevice> SubDevice<D> {
    /// The `len` bytes of `inner` starting at `base`.
    pub fn new(inner: D, base: u64, len: u64) -> Self {
        Self { inner, base, len }
    }

    /// Offset of the window inside the wrapped device.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Give back the wrapped device.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: BlockDevice> BlockDevice for SubDevice<D> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.saturating_add(buf.len() as u64);
        if end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "reading {} bytes at offset {} runs past the end of the partition ({} bytes)",
                    buf.len(),
                    offset,
                    self.len
                ),
            ));
        }
        let at = self.base.checked_add(offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "partition offset overflow")
        })?;
        self.inner.read_at(at, buf)
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
}

/// Little-endian readers used by every on-disk structure parser.
///
/// Callers check bounds first; these index directly.
pub(crate) fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

pub(crate) fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

pub(crate) fn u64_at(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn io_device_reads_and_refuses_past_the_end() {
        let mut dev = IoDevice::new(Cursor::new((0..=255u8).collect::<Vec<_>>())).unwrap();
        assert_eq!(dev.len(), 256);
        assert_eq!(dev.read_vec(10, 3).unwrap(), vec![10, 11, 12]);
        assert!(dev.read_vec(250, 10).is_err());
        assert!(dev.read_vec(u64::MAX, 2).is_err());
    }

    #[test]
    fn aligned_device_widens_unaligned_reads() {
        struct Strict(MemDevice);
        impl BlockDevice for Strict {
            fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
                if offset % 512 != 0 || buf.len() % 512 != 0 {
                    return Err(io::Error::other("unaligned"));
                }
                self.0.read_at(offset, buf)
            }
            fn len(&self) -> u64 {
                self.0.len()
            }
        }
        let data: Vec<u8> = (0..2048u32).map(|i| i as u8).collect();
        let mut dev = AlignedDevice::new(Strict(MemDevice::new(data)));
        assert_eq!(dev.read_vec(510, 4).unwrap(), vec![254, 255, 0, 1]);
        assert!(dev.read_vec(u64::MAX - 1, 4).is_err());
    }

    #[test]
    fn sub_device_stays_inside_its_window() {
        let data: Vec<u8> = (0..100u8).collect();
        let mut sub = SubDevice::new(MemDevice::new(data), 10, 20);
        assert_eq!(sub.read_vec(0, 2).unwrap(), vec![10, 11]);
        assert!(sub.read_vec(19, 2).is_err());
        assert!(sub.read_vec(u64::MAX, 1).is_err());
    }
}
