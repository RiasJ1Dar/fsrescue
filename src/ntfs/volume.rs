//! Reading a whole NTFS volume: find the MFT and list the files.
//!
//! There are two ways. The normal one follows the runlist of `$MFT` itself.
//! When that does not read — as happens on a disk that turned "RAW" — the
//! volume is swept for `FILE` signatures, which also finds records a broken
//! MFT no longer points to. Either way the directory tree is rebuilt from
//! the parent references.

use std::collections::HashMap;
use std::io;
use std::ops::ControlFlow;

use super::record::MftRecord;
use super::{MFT_RECORD_MFT, MFT_RECORD_ROOT, NtfsBoot, read_boot};
use crate::device::BlockDevice;
use crate::error::{Error, Result};
use crate::files::{
    BootSource, DataAttribute, FileEntry, Filesystem, Progress, ScanMethod, ScanMode, ScanProgress,
    ScanResult,
};
use crate::read::{ClusterSource, FileData, FileReader};

/// A file or directory from one MFT record.
fn entry_from_record(rec: &MftRecord) -> Option<FileEntry> {
    let name_attr = rec.file_name()?;
    let data = rec.data_attribute();
    Some(FileEntry {
        record_number: rec.record_number,
        sequence: rec.sequence,
        parent_number: name_attr.parent.number(),
        name: name_attr.name,
        is_directory: rec.is_directory,
        in_use: rec.in_use,
        size: data.as_ref().map(|d| d.size()).unwrap_or(0),
        data,
        timestamps: rec.timestamps(),
        named_streams: rec.named_streams(),
        caveat: None,
    })
}

/// An NTFS volume opened for reading.
pub struct NtfsVolume<D: BlockDevice> {
    dev: D,
    boot: NtfsBoot,
    boot_source: BootSource,
}

impl<D: BlockDevice> NtfsVolume<D> {
    /// Open the NTFS volume that starts at byte 0 of `dev`, accepting the
    /// backup boot sector when the primary is gone.
    pub fn open(mut dev: D) -> Result<Self> {
        let (boot, boot_source) = read_boot(&mut dev)?;
        Ok(Self {
            dev,
            boot,
            boot_source,
        })
    }

    /// The parsed boot record.
    pub fn boot(&self) -> &NtfsBoot {
        &self.boot
    }

    /// Which boot sector copy was used.
    pub fn boot_source(&self) -> BootSource {
        self.boot_source
    }

    /// Size of the underlying device in bytes.
    pub fn len(&self) -> u64 {
        self.dev.len()
    }

    /// `true` for an empty device (never the case for an opened volume).
    pub fn is_empty(&self) -> bool {
        self.dev.is_empty()
    }

    fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        lcn.checked_mul(self.boot.cluster_size as u64)
    }

    /// Read the MFT record at a byte offset.
    pub fn read_record_at(&mut self, offset: u64) -> Result<MftRecord> {
        let size = self.boot.mft_record_size as usize;
        let buf = self
            .dev
            .read_vec(offset, size)
            .map_err(|e| Error::read(offset, size, e))?;
        MftRecord::parse(buf, self.boot.bytes_per_sector)
    }

    /// Every byte range the MFT occupies.
    ///
    /// `None` when record 0 (`$MFT`) does not read from either the MFT or
    /// its mirror, or has no usable `$DATA` runlist — the signal to fall
    /// back to a signature sweep.
    fn mft_extents(&mut self) -> Option<Vec<(u64, u64)>> {
        let record = match self.read_record_at(self.boot.mft_offset()) {
            Ok(r) => r,
            Err(_primary) => self.read_record_at(self.boot.mft_mirror_offset()).ok()?,
        };

        if record.record_number != MFT_RECORD_MFT {
            // Not $MFT: the boot record points to the wrong place.
            return None;
        }

        match record.data_attribute()? {
            DataAttribute::NonResident { runs, .. } => {
                let cluster = self.boot.cluster_size as u64;
                let mut extents = Vec::new();
                for run in runs {
                    let lcn = u64::try_from(run.lcn?).ok()?; // a sparse $MFT makes no sense
                    extents.push((
                        self.cluster_offset(lcn)?,
                        run.length_clusters.saturating_mul(cluster),
                    ));
                }
                if extents.is_empty() {
                    None
                } else {
                    Some(extents)
                }
            }
            DataAttribute::Resident { .. } => None,
        }
    }

    /// List files.
    ///
    /// [`ScanMode::Normal`] follows `$MFT` and falls back to a signature
    /// sweep (reported as [`ScanMethod::SignatureSweep`]) when `$MFT` is
    /// unusable. [`ScanMode::Deep`] always sweeps, which also catches records
    /// a partly intact MFT runlist no longer covers.
    pub fn scan(
        &mut self,
        mode: ScanMode,
        progress: &mut dyn FnMut(ScanProgress) -> ControlFlow<()>,
    ) -> Result<ScanResult> {
        let mut progress = Progress::new(progress);
        let whole = vec![(0, self.dev.len())];
        let (extents, method) = match mode {
            ScanMode::Deep => (whole, ScanMethod::SignatureSweep),
            ScanMode::Normal => match self.mft_extents() {
                Some(extents) => (extents, ScanMethod::MftRunlist),
                None => (whole, ScanMethod::SignatureSweep),
            },
        };
        Ok(self.scan_extents(extents, method, &mut progress))
    }

    fn scan_extents(
        &mut self,
        extents: Vec<(u64, u64)>,
        method: ScanMethod,
        progress: &mut Progress<'_, '_>,
    ) -> ScanResult {
        let rec_size = self.boot.mft_record_size as u64;
        let volume_len = self.dev.len();
        // Records sit on boundaries of their own size; the sweep steps by two
        // sectors so it finds even a shifted MFT.
        let step = match method {
            ScanMethod::SignatureSweep => rec_size.min(self.boot.bytes_per_sector as u64 * 2),
            _ => rec_size,
        };

        let total: u64 = extents
            .iter()
            .map(|(_, len)| *len)
            .fold(0, u64::saturating_add);
        let mut entries: Vec<FileEntry> = Vec::new();
        let mut seen: HashMap<u64, usize> = HashMap::new();
        let mut records_examined = 0u64;
        let mut damaged_records = 0u64;
        let mut nameless_records = 0u64;
        let mut unreadable_reads = 0u64;
        let mut cancelled = false;
        let mut signature = [0u8; 4];

        'outer: for (base, len) in extents {
            let mut at = base;
            let end = base.saturating_add(len).min(volume_len);
            while at.saturating_add(rec_size) <= end {
                if records_examined % 512 == 0
                    && progress.report(ScanProgress {
                        records_examined,
                        entries_found: entries.len() as u64,
                        offset: at,
                        total,
                    })
                {
                    cancelled = true;
                    break 'outer;
                }
                records_examined += 1;

                // A cheap signature check before reading the whole record.
                if self.dev.read_at(at, &mut signature).is_err() {
                    unreadable_reads += 1;
                    at += step;
                    continue;
                }
                if &signature != b"FILE" {
                    at += step;
                    continue;
                }

                match self.read_record_at(at) {
                    Ok(rec) => {
                        // Extension records describe attributes of a base record.
                        if rec.base_record.number() != 0 {
                            at += step;
                            continue;
                        }
                        match entry_from_record(&rec) {
                            Some(entry) => {
                                // A sweep can hit the same record twice; the
                                // copy in use wins.
                                match seen.get(&entry.record_number) {
                                    Some(&idx) => {
                                        if entry.in_use && !entries[idx].in_use {
                                            entries[idx] = entry;
                                        }
                                    }
                                    None => {
                                        seen.insert(entry.record_number, entries.len());
                                        entries.push(entry);
                                    }
                                }
                            }
                            None => nameless_records += 1,
                        }
                    }
                    Err(Error::Read { .. }) => unreadable_reads += 1,
                    Err(_) => damaged_records += 1,
                }

                at += step;
            }
        }

        progress.finish(ScanProgress {
            records_examined,
            entries_found: entries.len() as u64,
            offset: total,
            total,
        });

        ScanResult {
            filesystem: Filesystem::Ntfs,
            boot_source: self.boot_source,
            method,
            root: MFT_RECORD_ROOT,
            entries,
            damaged_records,
            nameless_records,
            unreadable_reads,
            cancelled,
        }
    }

    /// Stream the content of `entry` (which must come from this volume's
    /// scan), decompressing LZNT1 and filling sparse runs with zeros.
    ///
    /// EFS-encrypted streams return [`Error::Unsupported`] rather than
    /// ciphertext dressed up as a file.
    pub fn file_reader(&mut self, entry: &FileEntry) -> Result<FileReader<'_>> {
        FileReader::new(self, entry, false)
    }

    /// Read the whole content of `entry` into memory.
    pub fn read_file(&mut self, entry: &FileEntry) -> Result<FileData> {
        let len = self.dev.len();
        self.file_reader(entry)?.read_all(len)
    }
}

impl<D: BlockDevice> ClusterSource for NtfsVolume<D> {
    fn cluster_size(&self) -> u64 {
        self.boot.cluster_size as u64
    }

    fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        NtfsVolume::cluster_offset(self, lcn)
    }

    fn is_claimed(&self, _lcn: u64) -> bool {
        // The $Bitmap is not consulted; deleted NTFS files are read as their
        // runlist says.
        false
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.dev.read_at(offset, buf)
    }
}
