//! Streaming file content out of a volume, holes and all.
//!
//! A cluster that cannot be read (or, for a deleted file, already belongs to
//! another file) is replaced with zeros so the rest of the file stays at its
//! offsets. The loss is reported through [`FileReader::lost_bytes`] and
//! [`FileReader::damaged_ranges`] — never hidden, never an I/O error.

use std::io::{self, Read};
use std::ops::Range;

use crate::error::{Error, Result};
use crate::files::{DataAttribute, DataRun, FileEntry};
use crate::ntfs::lznt1;

/// What a volume offers the reader: cluster geometry and raw reads.
pub(crate) trait ClusterSource {
    /// Cluster size in bytes.
    fn cluster_size(&self) -> u64;
    /// Byte offset of cluster `lcn`, or `None` when it lies outside the volume.
    fn cluster_offset(&self, lcn: u64) -> Option<u64>;
    /// Whether cluster `lcn` is known to belong to some other file now.
    fn is_claimed(&self, lcn: u64) -> bool;
    /// Raw read from the volume.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// One cluster position in a runlist.
#[derive(Clone, Copy)]
enum Vcn {
    /// Sparse: reads as zeros, not a loss.
    Sparse,
    Cluster(u64),
    /// A cluster number that does not fit (overflowing runlist): unreadable.
    Invalid,
}

/// Walks a runlist one cluster at a time without expanding it.
struct RunCursor {
    runs: Vec<DataRun>,
    run: usize,
    index: u64,
}

impl RunCursor {
    fn next(&mut self) -> Option<Vcn> {
        loop {
            let run = self.runs.get(self.run)?;
            if self.index < run.length_clusters {
                let i = self.index;
                self.index += 1;
                return Some(match run.lcn {
                    None => Vcn::Sparse,
                    Some(lcn) => u64::try_from(lcn)
                        .ok()
                        .and_then(|lcn| lcn.checked_add(i))
                        .map_or(Vcn::Invalid, Vcn::Cluster),
                });
            }
            self.run += 1;
            self.index = 0;
        }
    }
}

enum Mode {
    Resident(Vec<u8>),
    Plain,
    /// NTFS compression: units of `1 << unit_log` clusters.
    Compressed {
        unit_log: u8,
    },
}

/// Reads the content of one [`FileEntry`] as a byte stream.
///
/// Implements [`std::io::Read`]; reads never fail because of bad sectors —
/// unreadable parts come out as zeros and are recorded in
/// [`damaged_ranges`](Self::damaged_ranges). Obtain one with
/// [`Volume::file_reader`](crate::Volume::file_reader).
pub struct FileReader<'a> {
    src: &'a mut dyn ClusterSource,
    mode: Mode,
    size: u64,
    /// Bytes actually written; past this the file is zeros by definition.
    valid: u64,
    check_claimed: bool,
    cursor: RunCursor,
    /// File offset of the end of the current block.
    produced: u64,
    block: Vec<u8>,
    block_pos: usize,
    scratch: Vec<u8>,
    lost: u64,
    damaged: Vec<Range<u64>>,
}

impl<'a> FileReader<'a> {
    pub(crate) fn new(
        src: &'a mut dyn ClusterSource,
        entry: &FileEntry,
        check_claimed: bool,
    ) -> Result<Self> {
        let data = entry.data.as_ref().ok_or_else(|| {
            Error::not_found(
                "entry has no data stream (a directory, or an NTFS record without unnamed $DATA)",
            )
        })?;
        if let Some(why) = data.unsupported_encoding() {
            return Err(Error::unsupported(why));
        }
        let (mode, size, valid, runs) = match data {
            DataAttribute::Resident { bytes } => {
                let n = bytes.len() as u64;
                (Mode::Resident(bytes.clone()), n, n, Vec::new())
            }
            DataAttribute::NonResident {
                real_size,
                initialized_size,
                runs,
                compression_unit,
                ..
            } => {
                let mode = if data.is_compressed() {
                    Mode::Compressed {
                        unit_log: *compression_unit,
                    }
                } else {
                    Mode::Plain
                };
                (
                    mode,
                    *real_size,
                    (*initialized_size).min(*real_size),
                    runs.clone(),
                )
            }
        };
        Ok(Self {
            src,
            mode,
            size,
            valid,
            check_claimed,
            cursor: RunCursor {
                runs,
                run: 0,
                index: 0,
            },
            produced: 0,
            block: Vec::new(),
            block_pos: 0,
            scratch: Vec::new(),
            lost: 0,
            damaged: Vec::new(),
        })
    }

    /// Logical size of the file.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Bytes replaced with zeros so far because they could not be read.
    pub fn lost_bytes(&self) -> u64 {
        self.lost
    }

    /// File offsets of the zero-filled holes so far, merged and in order.
    pub fn damaged_ranges(&self) -> &[Range<u64>] {
        &self.damaged
    }

    /// Read the whole file into memory.
    ///
    /// Refuses (with [`Error::Corrupt`]) a size larger than the volume itself,
    /// which only a corrupt entry can claim.
    pub fn read_all(mut self, volume_len: u64) -> Result<FileData> {
        if self.size > volume_len && !matches!(self.mode, Mode::Resident(_)) {
            return Err(Error::corrupt(format!(
                "file claims {} bytes on a {volume_len}-byte volume",
                self.size
            )));
        }
        let mut bytes = Vec::with_capacity(self.size.min(64 << 20) as usize);
        self.read_to_end(&mut bytes)
            .map_err(|e| Error::corrupt(format!("reading file content: {e}")))?;
        Ok(FileData {
            bytes,
            lost_bytes: self.lost,
            damaged: self.damaged,
        })
    }

    fn mark_lost(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.lost += len;
        match self.damaged.last_mut() {
            Some(last) if last.end == start => last.end = start + len,
            _ => self.damaged.push(start..start + len),
        }
    }

    /// Read one cluster into `scratch`; `false` if it cannot be used.
    fn load_cluster(&mut self, vcn: Vcn) -> bool {
        let cs = self.src.cluster_size() as usize;
        self.scratch.resize(cs, 0);
        let Vcn::Cluster(c) = vcn else {
            return false;
        };
        if self.check_claimed && self.src.is_claimed(c) {
            return false;
        }
        match self.src.cluster_offset(c) {
            Some(offset) => self.src.read_at(offset, &mut self.scratch).is_ok(),
            None => false,
        }
    }

    /// Produce the next block; `false` at the end of the file.
    fn fill_block(&mut self) -> bool {
        if self.produced >= self.size {
            return false;
        }
        self.block.clear();
        self.block_pos = 0;
        match self.mode {
            Mode::Resident(ref mut bytes) => {
                self.block = std::mem::take(bytes);
                self.produced = self.size;
            }
            Mode::Plain => self.fill_plain(),
            Mode::Compressed { unit_log } => self.fill_compressed(unit_log),
        }
        true
    }

    fn fill_plain(&mut self) {
        let cs = self.src.cluster_size();
        let start = self.produced;
        let take = cs.min(self.size - start) as usize;
        if start >= self.valid {
            // Past the written data: zeros by definition, not a loss.
            self.block.resize(take, 0);
        } else {
            let lost_here = (take as u64).min(self.valid - start);
            match self.cursor.next() {
                Some(Vcn::Sparse) => self.block.resize(take, 0),
                Some(vcn) if self.load_cluster(vcn) => {
                    self.block.extend_from_slice(&self.scratch[..take]);
                }
                // Unreadable, claimed, out of range — or the runlist ended
                // before the recorded size.
                _ => {
                    self.block.resize(take, 0);
                    self.mark_lost(start, lost_here);
                }
            }
            // The tail of the last written cluster may hold stale bytes.
            if start + take as u64 > self.valid {
                let keep = (self.valid - start) as usize;
                self.block[keep..].fill(0);
            }
        }
        self.produced = start + take as u64;
    }

    /// A compressed stream is stored in units of `1 << unit_log` clusters. A
    /// unit with every cluster present is not compressed; one whose tail is a
    /// sparse hole is LZNT1-compressed in its leading clusters; an all-sparse
    /// unit is zeros.
    ///
    /// A compressed unit that cannot be read or decompressed is lost as a
    /// whole: half a compressed stream is not half a file.
    fn fill_compressed(&mut self, unit_log: u8) {
        let cs = self.src.cluster_size() as usize;
        let per_unit = 1usize << unit_log;
        let unit = per_unit * cs;
        let start = self.produced;
        let take = (unit as u64).min(self.size - start) as usize;
        self.produced = start + take as u64;

        let mut group: Vec<Vcn> = Vec::with_capacity(per_unit);
        while group.len() < per_unit {
            match self.cursor.next() {
                Some(v) => group.push(v),
                None => break,
            }
        }
        if group.is_empty() {
            // The runlist is shorter than the recorded size.
            self.block.resize(take, 0);
            self.mark_lost(start, take as u64);
            return;
        }
        let stored = group
            .iter()
            .take_while(|v| !matches!(v, Vcn::Sparse))
            .count();
        if stored == 0 {
            self.block.resize(take, 0);
            return;
        }

        let mut raw = vec![0u8; stored * cs];
        let mut unreadable: Vec<usize> = Vec::new();
        for (k, &vcn) in group[..stored].iter().enumerate() {
            if self.load_cluster(vcn) {
                raw[k * cs..(k + 1) * cs].copy_from_slice(&self.scratch);
            } else {
                unreadable.push(k);
            }
        }

        if stored == group.len() {
            // Not compressed: plain clusters.
            self.block.extend_from_slice(&raw[..take.min(raw.len())]);
            self.block.resize(take, 0);
            for k in unreadable {
                let from = (k * cs).min(take) as u64;
                let to = ((k + 1) * cs).min(take) as u64;
                self.mark_lost(start + from, to - from);
            }
            return;
        }
        let piece = if unreadable.is_empty() {
            lznt1::decompress(&raw, unit).ok()
        } else {
            None
        };
        match piece {
            Some(piece) => self.block.extend_from_slice(&piece[..take]),
            None => {
                self.block.resize(take, 0);
                self.mark_lost(start, take as u64);
            }
        }
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.block_pos >= self.block.len() {
            if !self.fill_block() {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.block.len() - self.block_pos);
        buf[..n].copy_from_slice(&self.block[self.block_pos..self.block_pos + n]);
        self.block_pos += n;
        Ok(n)
    }
}

/// A whole file read into memory, with an honest account of what is missing.
#[derive(Debug, Clone)]
pub struct FileData {
    /// The content; unreadable parts are zeros.
    pub bytes: Vec<u8>,
    /// How many bytes are zeros because they could not be read.
    pub lost_bytes: u64,
    /// Where those zeros are.
    pub damaged: Vec<Range<u64>>,
}

impl FileData {
    /// `true` when some of the content could not be read.
    pub fn is_partial(&self) -> bool {
        self.lost_bytes > 0
    }

    /// `true` when the content is non-empty and entirely zeros.
    ///
    /// For a deleted file this almost certainly means the medium already
    /// wiped the freed clusters (TRIM on SSDs and many flash drives) or they
    /// were overwritten: saving it would pass emptiness off as a recovered
    /// file.
    pub fn is_all_zero(&self) -> bool {
        !self.bytes.is_empty() && self.bytes.iter().all(|&b| b == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{BlockDevice, MemDevice};

    /// Clusters numbered from 0 at offset 0, as on NTFS.
    struct Flat {
        dev: MemDevice,
        cs: u64,
        claimed: Vec<u64>,
    }

    impl ClusterSource for Flat {
        fn cluster_size(&self) -> u64 {
            self.cs
        }
        fn cluster_offset(&self, lcn: u64) -> Option<u64> {
            lcn.checked_mul(self.cs)
        }
        fn is_claimed(&self, lcn: u64) -> bool {
            self.claimed.contains(&lcn)
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            self.dev.read_at(offset, buf)
        }
    }

    fn span(start: u64, end: u64) -> Range<u64> {
        Range { start, end }
    }

    fn entry(data: DataAttribute) -> FileEntry {
        FileEntry {
            record_number: 1,
            sequence: 0,
            parent_number: 0,
            name: "f".into(),
            is_directory: false,
            in_use: true,
            size: data.size(),
            data: Some(data),
            timestamps: None,
            named_streams: Vec::new(),
            caveat: None,
        }
    }

    fn plain(size: u64, valid: u64, runs: Vec<DataRun>) -> DataAttribute {
        DataAttribute::NonResident {
            real_size: size,
            allocated_size: 0,
            initialized_size: valid,
            runs,
            flags: 0,
            compression_unit: 0,
        }
    }

    fn run(lcn: Option<i64>, n: u64) -> DataRun {
        DataRun {
            lcn,
            length_clusters: n,
        }
    }

    #[test]
    fn holes_become_zeros_and_are_reported() {
        let mut disk = Vec::new();
        for v in 1..=4u8 {
            disk.extend(std::iter::repeat_n(v, 512));
        }
        let mut src = Flat {
            dev: MemDevice::new(disk).with_unreadable(1024..1536),
            cs: 512,
            claimed: vec![],
        };
        let e = entry(plain(2000, 2000, vec![run(Some(0), 4)]));
        let data = FileReader::new(&mut src, &e, false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(data.bytes.len(), 2000);
        assert_eq!(data.bytes[0], 1);
        assert_eq!(data.bytes[1100], 0);
        assert_eq!(data.bytes[1999], 4);
        assert_eq!(data.lost_bytes, 512);
        assert_eq!(data.damaged, vec![span(1024, 1536)]);
        assert!(data.is_partial());
    }

    #[test]
    fn sparse_runs_are_zeros_not_losses_and_short_runlists_are() {
        let mut src = Flat {
            dev: MemDevice::new(vec![9u8; 4096]),
            cs: 512,
            claimed: vec![],
        };
        let e = entry(plain(2048, 2048, vec![run(Some(0), 1), run(None, 1)]));
        let data = FileReader::new(&mut src, &e, false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(data.bytes[0], 9);
        assert_eq!(data.bytes[600], 0);
        // Clusters 3 and 4 are missing from the runlist.
        assert_eq!(data.lost_bytes, 1024);
        assert_eq!(data.damaged, vec![span(1024, 2048)]);
    }

    #[test]
    fn small_reads_stream_the_same_bytes() {
        let disk: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut src = Flat {
            dev: MemDevice::new(disk.clone()),
            cs: 512,
            claimed: vec![2],
        };
        let e = entry(plain(3000, 3000, vec![run(Some(0), 6)]));
        let mut r = FileReader::new(&mut src, &e, true).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            let n = r.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out.len(), 3000);
        assert_eq!(&out[..1024], &disk[..1024]);
        assert!(out[1024..1536].iter().all(|&b| b == 0)); // claimed by another file
        assert_eq!(&out[1536..], &disk[1536..3000]);
        assert_eq!(r.lost_bytes(), 512);
    }

    #[test]
    fn overflowing_runs_and_absurd_sizes_do_not_panic() {
        let mut src = Flat {
            dev: MemDevice::new(vec![0u8; 1024]),
            cs: 512,
            claimed: vec![],
        };
        let e = entry(plain(1024, 1024, vec![run(Some(i64::MAX), 2)]));
        let data = FileReader::new(&mut src, &e, false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(data.lost_bytes, 1024);

        let e = entry(plain(u64::MAX, u64::MAX, vec![run(Some(0), u64::MAX)]));
        let err = FileReader::new(&mut src, &e, false)
            .unwrap()
            .read_all(1024)
            .unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)));
    }

    #[test]
    fn directories_and_encrypted_streams_are_refused() {
        let mut src = Flat {
            dev: MemDevice::new(vec![]),
            cs: 512,
            claimed: vec![],
        };
        let mut dir = entry(plain(0, 0, vec![]));
        dir.data = None;
        assert!(matches!(
            FileReader::new(&mut src, &dir, false),
            Err(Error::NotFound(_))
        ));
        let mut enc = plain(10, 10, vec![]);
        if let DataAttribute::NonResident { flags, .. } = &mut enc {
            *flags = crate::files::ATTR_FLAG_ENCRYPTED;
        }
        assert!(matches!(
            FileReader::new(&mut src, &entry(enc), false),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn compressed_units_decompress_and_lose_whole_units() {
        // One unit of 16 clusters × 512 B: 1 stored cluster with LZNT1 data,
        // then a 15-cluster sparse tail.
        let mut disk = vec![0u8; 2048];
        let chunk = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
        disk[..chunk.len()].copy_from_slice(&chunk);
        let mut comp = DataAttribute::NonResident {
            real_size: 12,
            allocated_size: 0,
            initialized_size: 12,
            runs: vec![run(Some(0), 1), run(None, 15)],
            flags: crate::files::ATTR_FLAG_COMPRESSED,
            compression_unit: 4,
        };
        let mut src = Flat {
            dev: MemDevice::new(disk.clone()),
            cs: 512,
            claimed: vec![],
        };
        let data = FileReader::new(&mut src, &entry(comp.clone()), false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(&data.bytes, b"abcabcabcabc");
        assert_eq!(data.lost_bytes, 0);

        let mut bad = Flat {
            dev: MemDevice::new(disk).with_unreadable(0..512),
            cs: 512,
            claimed: vec![],
        };
        let data = FileReader::new(&mut bad, &entry(comp.clone()), false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(data.lost_bytes, 12);
        assert!(data.is_all_zero());

        if let DataAttribute::NonResident { real_size, .. } = &mut comp {
            *real_size = 9000; // second unit absent from the runlist
        }
        let data = FileReader::new(&mut src, &entry(comp), false)
            .unwrap()
            .read_all(1 << 20)
            .unwrap();
        assert_eq!(data.damaged, vec![span(8192, 9000)]);
    }
}
