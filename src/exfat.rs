//! exFAT — the file system of flash drives and memory cards above 32 GiB.
//!
//! The layout resembles FAT32: a FAT and a cluster heap. Directories,
//! however, consist of entry sets: a file entry (`0x85`), a stream entry
//! (`0xC0`) with the first cluster and size, and name entries (`0xC1`). A set
//! is protected by a checksum, which makes it easy to recognise in raw bytes.
//! Deleting only clears the high bit of each type (`0x85` → `0x05`);
//! everything else stays.
//!
//! Files stored contiguously carry a "no FAT chain" flag, so their content is
//! found even after deletion or after the FAT is lost. A separate allocation
//! bitmap says which clusters are in use; it is used to check whether a
//! deleted file's content has been given to another file.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::ops::ControlFlow;

use crate::cluster::{
    BAD, END, FatTable, Found, Geometry, ROOT_ID, assemble, contiguous_runs, data_attribute,
    read_clusters, runs_from_clusters,
};
use crate::device::{BlockDevice, u16_at, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::files::{
    BootSource, Caveat, DataRun, FileEntry, Filesystem, Progress, ScanMethod, ScanMode,
    ScanProgress, ScanResult, Timestamps,
};
use crate::read::{ClusterSource, FileData, FileReader};
use crate::time::civil_to_filetime;

/// An exFAT directory may hold up to 256 MiB of entries, but real ones on
/// flash drives are far smaller; past this a chain is considered corrupt.
const MAX_DIR_BYTES: u64 = 32 << 20;

const TYPE_BITMAP: u8 = 0x81;
const TYPE_FILE: u8 = 0x85;
const TYPE_STREAM: u8 = 0xC0;
const TYPE_NAME: u8 = 0xC1;
/// High bit of the type: "entry in use".
const IN_USE: u8 = 0x80;

const FLAG_NO_FAT_CHAIN: u8 = 0x02;
const ATTR_DIRECTORY: u16 = 0x10;

/// The exFAT boot sector.
#[derive(Debug, Clone)]
pub struct ExFatBoot {
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Cluster size in bytes.
    pub cluster_size: u64,
    /// Byte offset of the first FAT.
    pub fat_offset: u64,
    /// Size of one FAT in bytes.
    pub fat_length: u64,
    /// Byte offset of the cluster heap (cluster 2).
    pub heap_offset: u64,
    /// Number of clusters in the heap.
    pub cluster_count: u32,
    /// First cluster of the root directory.
    pub root_cluster: u32,
    /// Number of FATs (1, or 2 for TexFAT).
    pub num_fats: u32,
    /// Volume size in bytes.
    pub volume_length: u64,
}

impl ExFatBoot {
    /// Parse a boot sector, rejecting anything that does not look like exFAT.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let bad = |msg: &'static str| Error::corrupt(msg);
        if buf.len() < 512 {
            return Err(bad("boot sector buffer shorter than 512 bytes"));
        }
        if &buf[3..11] != b"EXFAT   " {
            return Err(bad("no EXFAT signature at offset 3"));
        }
        if buf[510] != 0x55 || buf[511] != 0xAA {
            return Err(bad("no 0x55AA signature"));
        }
        // In exFAT the legacy BPB fields must be zero — that is how it differs from FAT.
        if buf[0x0B..0x40].iter().any(|&b| b != 0) {
            return Err(bad("legacy BPB fields are not zero — not exFAT"));
        }
        let bps_shift = buf[0x6C] as u32;
        let spc_shift = buf[0x6D] as u32;
        if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
            return Err(bad("implausible sector or cluster size"));
        }
        let bytes_per_sector = 1u32 << bps_shift;
        let sector = bytes_per_sector as u64;
        let num_fats = buf[0x6E] as u32;
        if !(1..=2).contains(&num_fats) {
            return Err(bad("implausible FAT count"));
        }
        let cluster_count = u32_at(buf, 0x5C);
        let root_cluster = u32_at(buf, 0x60);
        if cluster_count == 0
            || cluster_count > 0xFFFF_FFF5
            || root_cluster < 2
            || root_cluster as u64 >= cluster_count as u64 + 2
        {
            return Err(bad("implausible cluster count or root cluster"));
        }
        Ok(Self {
            bytes_per_sector,
            cluster_size: sector << spc_shift,
            fat_offset: u32_at(buf, 0x50) as u64 * sector,
            fat_length: u32_at(buf, 0x54) as u64 * sector,
            heap_offset: u32_at(buf, 0x58) as u64 * sector,
            cluster_count,
            root_cluster,
            num_fats,
            volume_length: u64_at(buf, 0x48).saturating_mul(sector),
        })
    }

    fn geometry(&self) -> Geometry {
        Geometry {
            heap_offset: self.heap_offset,
            cluster_size: self.cluster_size,
            cluster_count: self.cluster_count,
        }
    }

    fn decode_fat(&self, raw: &[u8]) -> Vec<u32> {
        let n = (self.cluster_count as usize + 2).min(raw.len() / 4);
        (0..n)
            .map(|i| match u32_at(raw, i * 4) {
                0xFFFF_FFF7 => BAD,
                v if v >= 0xFFFF_FFF8 => END,
                v => v,
            })
            .collect()
    }
}

/// The primary boot sector, or the backup in sector 12 when the primary is
/// damaged (exFAT keeps a full copy of the boot region).
pub fn read_boot<D: BlockDevice>(dev: &mut D) -> Result<(ExFatBoot, BootSource)> {
    let mut buf = vec![0u8; 512];
    let primary = match dev.read_at(0, &mut buf) {
        Ok(()) => match ExFatBoot::parse(&buf) {
            Ok(boot) => return Ok((boot, BootSource::Primary)),
            Err(e) => e.to_string(),
        },
        Err(e) => format!("unreadable: {e}"),
    };
    for sector in [512u64, 1024, 2048, 4096] {
        let offset = 12 * sector;
        if dev.read_at(offset, &mut buf).is_ok() {
            if let Ok(boot) = ExFatBoot::parse(&buf) {
                if boot.bytes_per_sector as u64 == sector {
                    return Ok((boot, BootSource::Backup { offset }));
                }
            }
        }
    }
    Err(Error::not_found(format!(
        "no usable exFAT boot sector (primary: {primary}; no valid backup in sector 12)"
    )))
}

/// Checksum of an entry set; bytes 2–3 of the first entry hold the sum itself.
fn set_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().fold(0u16, |sum, (i, &b)| {
        if i == 2 || i == 3 {
            sum
        } else {
            sum.rotate_right(1).wrapping_add(b as u16)
        }
    })
}

/// exFAT timestamp → FILETIME, converted to UTC when a zone is recorded.
fn exfat_time(stamp: u32, centis: u8, utc_offset: u8) -> Option<u64> {
    if stamp == 0 {
        return None;
    }
    let ft = civil_to_filetime(
        1980 + (stamp >> 25) as i64,
        (stamp >> 21) & 0x0F,
        (stamp >> 16) & 0x1F,
        (stamp >> 11) & 0x1F,
        (stamp >> 5) & 0x3F,
        (stamp & 0x1F) * 2 + centis as u32 / 100,
        centis as u32 % 100,
    )?;
    if utc_offset & 0x80 == 0 {
        return Some(ft); // no zone recorded — local time as is
    }
    // Seven signed bits, in steps of 15 minutes.
    let quarters = ((utc_offset << 1) as i8 >> 1) as i64;
    let shifted = ft as i64 - quarters * 15 * 60 * 10_000_000;
    u64::try_from(shifted).ok()
}

/// Whether the bitmap marks `cluster` allocated. Without a bitmap it is
/// unknown, and content is then not rejected.
fn is_allocated(bitmap: &Option<Vec<u8>>, cluster: u32) -> bool {
    match bitmap {
        Some(map) if cluster >= 2 => {
            let i = (cluster - 2) as usize;
            map.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
        }
        _ => false,
    }
}

/// One parsed file entry set.
struct EntrySet {
    offset: u64,
    name: String,
    is_dir: bool,
    deleted: bool,
    no_fat_chain: bool,
    first_cluster: u32,
    valid_length: u64,
    length: u64,
    timestamps: Option<Timestamps>,
}

/// Try to parse an entry set starting at `buf[at]`.
///
/// Returns the set, how many entries it spans, and its declared name length,
/// or `None` if this is not a whole set with a correct checksum.
fn parse_set(buf: &[u8], at: usize) -> Option<(EntrySet, usize, usize)> {
    let primary = buf.get(at..at + 32)?;
    let deleted = primary[0] & IN_USE == 0;
    if primary[0] | IN_USE != TYPE_FILE {
        return None;
    }
    let secondary = primary[1] as usize;
    if !(2..=18).contains(&secondary) {
        return None;
    }
    let len = (secondary + 1) * 32;
    if at + len > buf.len() {
        return None;
    }
    // The sum was computed while the set was live: restore the in-use bits.
    let mut set = buf[at..at + len].to_vec();
    for e in set.chunks_exact_mut(32) {
        if deleted {
            if e[0] & IN_USE != 0 {
                return None; // a live entry inside a deleted set belongs to someone else
            }
            e[0] |= IN_USE;
        } else if e[0] & IN_USE == 0 {
            return None;
        }
    }
    if set_checksum(&set) != u16_at(&set, 2) {
        return None;
    }

    let stream = &set[32..64];
    if stream[0] != TYPE_STREAM {
        return None;
    }
    let name_length = stream[3] as usize;
    let mut units: Vec<u16> = Vec::with_capacity(name_length);
    let mut name_entries = 0usize;
    for e in set[64..].chunks_exact(32) {
        if e[0] != TYPE_NAME {
            break; // optional vendor entries follow
        }
        name_entries += 1;
        for j in 0..15 {
            if units.len() < name_length {
                units.push(u16_at(e, 2 + j * 2));
            }
        }
    }
    if name_entries == 0 {
        return None;
    }

    let p = &set[..32];
    let modified = exfat_time(u32_at(p, 12), p[21], p[23]);
    Some((
        EntrySet {
            offset: 0,
            name: String::from_utf16_lossy(&units),
            is_dir: u16_at(p, 4) & ATTR_DIRECTORY != 0,
            deleted,
            no_fat_chain: stream[1] & FLAG_NO_FAT_CHAIN != 0,
            first_cluster: u32_at(stream, 20),
            valid_length: u64_at(stream, 8),
            length: u64_at(stream, 24),
            timestamps: modified.map(|m| Timestamps {
                created: exfat_time(u32_at(p, 8), p[20], p[22]).unwrap_or(0),
                modified: m,
                mft_changed: m,
                accessed: exfat_time(u32_at(p, 16), 0, p[24]).unwrap_or(0),
            }),
        },
        secondary + 1,
        name_length,
    ))
}

/// An exFAT volume opened for reading.
pub struct ExFatVolume<D: BlockDevice> {
    dev: D,
    boot: ExFatBoot,
    boot_source: BootSource,
    fat: FatTable,
    geo: Geometry,
    /// Allocation bitmap; `None` if it was not found or not readable.
    bitmap: Option<Vec<u8>>,
}

struct Walk {
    found: Vec<Found>,
    ids: HashSet<u64>,
    visited: HashSet<u32>,
    owner: HashMap<u32, u32>,
    queue: VecDeque<Dir>,
    damaged: u64,
    nameless: u64,
    unreadable: u64,
}

/// A directory still to be read.
#[derive(Clone, Copy)]
struct Dir {
    first: u32,
    length: u64,
    no_fat_chain: bool,
    live: bool,
}

impl<D: BlockDevice> ExFatVolume<D> {
    /// Open the exFAT volume that starts at byte 0 of `dev`.
    pub fn open(mut dev: D) -> Result<Self> {
        let (boot, boot_source) = read_boot(&mut dev)?;
        let copies: Vec<u64> = (0..boot.num_fats)
            .map(|i| boot.fat_offset.saturating_add(i as u64 * boot.fat_length))
            .collect();
        // Never allocate more than the device can hold, whatever the boot sector says.
        let fat_bytes = ((boot.cluster_count as u64 + 2) * 4)
            .min(boot.fat_length)
            .min(dev.len().saturating_sub(boot.fat_offset));
        let fat = FatTable::load(&mut dev, &copies, fat_bytes, |raw| boot.decode_fat(raw));
        let mut geo = boot.geometry();
        geo.clamp_to(dev.len());
        let mut vol = Self {
            dev,
            boot,
            boot_source,
            fat,
            geo,
            bitmap: None,
        };
        vol.bitmap = vol.load_bitmap();
        Ok(vol)
    }

    /// The parsed boot sector.
    pub fn boot(&self) -> &ExFatBoot {
        &self.boot
    }

    /// Which boot sector copy was used.
    pub fn boot_source(&self) -> BootSource {
        self.boot_source
    }

    /// FAT bytes that could not be read; fragmented files through them are broken.
    pub fn fat_unreadable_bytes(&self) -> u64 {
        self.fat.unreadable_bytes
    }

    /// Whether the allocation bitmap was found. Without it there is no way to
    /// tell whether a deleted file's clusters have been reused.
    pub fn has_allocation_bitmap(&self) -> bool {
        self.bitmap.is_some()
    }

    /// Size of the underlying device in bytes.
    pub fn len(&self) -> u64 {
        self.dev.len()
    }

    /// `true` for an empty device (never the case for an opened volume).
    pub fn is_empty(&self) -> bool {
        self.dev.is_empty()
    }

    /// A directory's clusters: by FAT, or consecutive when so flagged.
    fn dir_clusters(&self, dir: Dir) -> Vec<u32> {
        let limit = if dir.length > 0 {
            self.geo.clusters_for(dir.length.min(MAX_DIR_BYTES))
        } else {
            self.geo.clusters_for(MAX_DIR_BYTES)
        };
        if dir.no_fat_chain {
            return (0..limit)
                .map(|i| dir.first.saturating_add(i as u32))
                .take_while(|&c| self.geo.is_valid(c))
                .collect();
        }
        let chain = self.fat.chain(&self.geo, dir.first, limit);
        if dir.live || chain.complete {
            chain.clusters
        } else {
            vec![dir.first]
        }
    }

    /// Find the bitmap entry in the root and read the bitmap.
    fn load_bitmap(&mut self) -> Option<Vec<u8>> {
        let root = Dir {
            first: self.boot.root_cluster,
            length: 0,
            no_fat_chain: false,
            live: true,
        };
        let clusters = self.dir_clusters(root);
        // An unreadable root cluster reads as zeros, the bitmap entry is not
        // found, and that shows up as `has_allocation_bitmap() == false`.
        let (buf, _root_damaged) = read_clusters(&mut self.dev, &self.geo, &clusters);
        let e = buf
            .chunks_exact(32)
            .take_while(|e| e[0] != 0)
            .find(|e| e[0] == TYPE_BITMAP && e[1] & 1 == 0)?;
        let first = u32_at(e, 20);
        let length = u64_at(e, 24);
        if length < (self.geo.cluster_count as u64).div_ceil(8) || length > 64 << 20 {
            return None;
        }
        let needed = self.geo.clusters_for(length);
        let chain = self.fat.chain(&self.geo, first, needed);
        let clusters = if chain.complete && chain.clusters.len() as u64 == needed {
            chain.clusters
        } else {
            (0..needed)
                .map(|i| first.saturating_add(i as u32))
                .take_while(|&c| self.geo.is_valid(c))
                .collect()
        };
        let (mut bytes, damaged) = read_clusters(&mut self.dev, &self.geo, &clusters);
        // A partly unreadable bitmap would mark reused clusters free: refuse it.
        if damaged || (bytes.len() as u64) < length {
            return None;
        }
        bytes.truncate(length as usize);
        Some(bytes)
    }

    /// List files: walk the directory tree, and in [`ScanMode::Deep`] also
    /// sweep every cluster for entry sets with a correct checksum.
    pub fn scan(
        &mut self,
        mode: ScanMode,
        progress: &mut dyn FnMut(ScanProgress) -> ControlFlow<()>,
    ) -> Result<ScanResult> {
        let mut progress = Progress::new(progress);
        let sweep = mode == ScanMode::Deep;
        let mut w = Walk {
            found: Vec::new(),
            ids: HashSet::new(),
            visited: HashSet::new(),
            owner: HashMap::new(),
            queue: VecDeque::new(),
            damaged: 0,
            nameless: 0,
            unreadable: 0,
        };
        let total = self.dev.len();
        w.queue.push_back(Dir {
            first: self.boot.root_cluster,
            length: 0,
            no_fat_chain: false,
            live: true,
        });
        let mut cancelled = self.drain(&mut w, &mut progress, total);

        if sweep && !cancelled {
            let geo = self.geo;
            let mut buf = vec![0u8; geo.cluster_size as usize];
            for c in geo.clusters() {
                if c % 1024 == 0
                    && progress.report(ScanProgress {
                        records_examined: c as u64,
                        entries_found: w.found.len() as u64,
                        offset: geo.offset(c),
                        total,
                    })
                {
                    cancelled = true;
                    break;
                }
                if w.owner.contains_key(&c) {
                    continue;
                }
                if self.dev.read_at(geo.offset(c), &mut buf).is_err() {
                    w.unreadable += 1;
                    continue;
                }
                // Cheap filter: a directory cluster has at least one file entry.
                if !buf.chunks_exact(32).any(|e| e[0] | IN_USE == TYPE_FILE) {
                    continue;
                }
                let base = geo.offset(c);
                let before = w.found.len();
                self.take_sets(&mut w, &buf, &|i| base + i as u64, c, true, false);
                if w.found.len() > before && self.drain(&mut w, &mut progress, total) {
                    cancelled = true;
                    break;
                }
            }
        }

        progress.finish(ScanProgress {
            records_examined: w.found.len() as u64,
            entries_found: w.found.len() as u64,
            offset: total,
            total,
        });

        let owner = w.owner;
        let entries: Vec<FileEntry> =
            assemble(w.found, &|c| owner.get(&c).copied(), &HashMap::new());
        Ok(ScanResult {
            filesystem: Filesystem::ExFat,
            boot_source: self.boot_source,
            method: if sweep {
                ScanMethod::DirectorySweep
            } else {
                ScanMethod::DirectoryTree
            },
            root: ROOT_ID,
            entries,
            damaged_records: w.damaged,
            nameless_records: w.nameless,
            unreadable_reads: w.unreadable,
            cancelled,
        })
    }

    fn drain(&mut self, w: &mut Walk, progress: &mut Progress<'_, '_>, total: u64) -> bool {
        while let Some(dir) = w.queue.pop_front() {
            if !w.visited.insert(dir.first) {
                continue;
            }
            if progress.report(ScanProgress {
                records_examined: w.found.len() as u64,
                entries_found: w.found.len() as u64,
                offset: self.geo.offset(dir.first).min(total),
                total,
            }) {
                return true;
            }
            let clusters = self.dir_clusters(dir);
            let is_root = dir.first == self.boot.root_cluster;
            for &c in &clusters {
                w.owner
                    .entry(c)
                    .or_insert(if is_root { 0 } else { dir.first });
            }
            let (buf, damaged) = read_clusters(&mut self.dev, &self.geo, &clusters);
            w.damaged += damaged as u64;
            let geo = self.geo;
            let offset_of = |i: usize| {
                geo.offset(clusters[i / geo.cluster_size as usize]) + (i as u64 % geo.cluster_size)
            };
            let container = if is_root { 0 } else { dir.first };
            self.take_sets(w, &buf, &offset_of, container, dir.live, true);
        }
        false
    }

    /// Find entry sets in directory bytes and queue subdirectories.
    fn take_sets(
        &self,
        w: &mut Walk,
        buf: &[u8],
        offset_of: &dyn Fn(usize) -> u64,
        container: u32,
        parent_live: bool,
        // A type-0 entry marks the end of a directory. A cluster found by the
        // sweep is not necessarily the start of a directory, so it is read to the end.
        stop_at_end: bool,
    ) {
        let mut at = 0usize;
        while at + 32 <= buf.len() {
            if buf[at] == 0 && stop_at_end {
                break; // the rest of the directory was never used
            }
            if buf[at] | IN_USE != TYPE_FILE {
                at += 32;
                continue;
            }
            let Some((mut set, count, name_length)) = parse_set(buf, at) else {
                // In a real directory this is a broken set. In a cluster found
                // by the sweep, a 0x85 byte is most likely someone's file content.
                if buf[at] == TYPE_FILE && stop_at_end {
                    w.damaged += 1;
                }
                at += 32;
                continue;
            };
            set.offset = offset_of(at);
            at += count * 32;
            if name_length == 0 || set.name.is_empty() {
                w.nameless += 1;
                continue;
            }
            if !w.ids.insert(set.offset) {
                continue;
            }
            let deleted = set.deleted || !parent_live;
            if set.is_dir && self.geo.is_valid(set.first_cluster) {
                w.queue.push_back(Dir {
                    first: set.first_cluster,
                    length: set.length,
                    no_fat_chain: set.no_fat_chain,
                    live: !deleted,
                });
            }
            let (data, caveat) = if set.is_dir {
                (None, None)
            } else {
                let (runs, caveat) = self.file_runs(&set, deleted);
                (
                    Some(data_attribute(
                        set.length,
                        set.valid_length,
                        runs,
                        self.geo.cluster_size,
                    )),
                    caveat,
                )
            };
            w.found.push(Found {
                id: set.offset,
                container,
                name: set.name,
                is_dir: set.is_dir,
                deleted,
                size: set.length,
                first_cluster: set.first_cluster,
                data,
                timestamps: set.timestamps,
                caveat,
            });
        }
    }

    /// Where a file's content lives. One flagged "no FAT chain" is contiguous —
    /// that is knowledge, not a guess. Otherwise the FAT is followed; when the
    /// chain is gone, consecutive clusters are assumed.
    fn file_runs(&self, set: &EntrySet, deleted: bool) -> (Vec<DataRun>, Option<Caveat>) {
        // No file is larger than the heap; a corrupt length must not produce
        // an absurd runlist.
        let needed = self
            .geo
            .clusters_for(set.length)
            .min(self.geo.cluster_count as u64);
        if needed == 0 || !self.geo.is_valid(set.first_cluster) {
            return (Vec::new(), None);
        }
        if set.no_fat_chain {
            return (contiguous_runs(set.first_cluster, needed), None);
        }
        let chain = self.fat.chain(&self.geo, set.first_cluster, needed);
        if chain.complete && chain.clusters.len() as u64 == needed {
            return (runs_from_clusters(&chain.clusters), None);
        }
        if !deleted && chain.clusters.len() > 1 {
            return (runs_from_clusters(&chain.clusters), None);
        }
        (
            contiguous_runs(set.first_cluster, needed),
            Some(Caveat::ContiguousGuess),
        )
    }

    /// Stream the content of `entry` (which must come from this volume's scan).
    ///
    /// For a deleted file, clusters the allocation bitmap shows as in use now
    /// belong to another file and are treated as lost.
    pub fn file_reader(&mut self, entry: &FileEntry) -> Result<FileReader<'_>> {
        let check = !entry.in_use;
        FileReader::new(self, entry, check)
    }

    /// Read the whole content of `entry` into memory.
    pub fn read_file(&mut self, entry: &FileEntry) -> Result<FileData> {
        let len = self.dev.len();
        self.file_reader(entry)?.read_all(len)
    }
}

impl<D: BlockDevice> ClusterSource for ExFatVolume<D> {
    fn cluster_size(&self) -> u64 {
        self.geo.cluster_size
    }

    fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        let c = u32::try_from(lcn).ok()?;
        self.geo.is_valid(c).then(|| self.geo.offset(c))
    }

    fn is_claimed(&self, lcn: u64) -> bool {
        u32::try_from(lcn).is_ok_and(|c| is_allocated(&self.bitmap, c))
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.dev.read_at(offset, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::format_filetime;

    #[test]
    fn checksum_skips_its_own_bytes() {
        let mut set = vec![0u8; 96];
        set[0] = TYPE_FILE;
        set[1] = 2;
        set[32] = TYPE_STREAM;
        set[64] = TYPE_NAME;
        let sum = set_checksum(&set);
        set[2..4].copy_from_slice(&sum.to_le_bytes());
        assert_eq!(set_checksum(&set), sum);
    }

    pub(crate) fn file_set(name: &str, deleted: bool) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_entries = units.len().div_ceil(15);
        let mut set = vec![0u8; (2 + name_entries) * 32];
        set[0] = TYPE_FILE;
        set[1] = (1 + name_entries) as u8;
        set[32] = TYPE_STREAM;
        set[33] = 0x01 | FLAG_NO_FAT_CHAIN;
        set[35] = units.len() as u8;
        set[40..48].copy_from_slice(&1000u64.to_le_bytes());
        set[52..56].copy_from_slice(&7u32.to_le_bytes());
        set[56..64].copy_from_slice(&1000u64.to_le_bytes());
        for (k, u) in units.iter().enumerate() {
            let e = 64 + (k / 15) * 32;
            set[e] = TYPE_NAME;
            let at = e + 2 + (k % 15) * 2;
            set[at..at + 2].copy_from_slice(&u.to_le_bytes());
        }
        let sum = set_checksum(&set);
        set[2..4].copy_from_slice(&sum.to_le_bytes());
        if deleted {
            for e in set.chunks_exact_mut(32) {
                e[0] &= !IN_USE;
            }
        }
        set
    }

    #[test]
    fn parses_live_and_deleted_sets() {
        let name = "дуже довга назва файлу для exFAT.jpg";
        let (set, count, _) = parse_set(&file_set(name, false), 0).unwrap();
        assert_eq!(set.name, name);
        assert!(!set.deleted);
        assert!(set.no_fat_chain);
        assert_eq!(set.first_cluster, 7);
        assert_eq!(count, 2 + name.encode_utf16().count().div_ceil(15));

        let (gone, _, _) = parse_set(&file_set(name, true), 0).unwrap();
        assert!(gone.deleted);
        assert_eq!(gone.name, name);

        let mut broken = file_set(name, false);
        broken[70] ^= 0xFF;
        assert!(parse_set(&broken, 0).is_none());
        // A truncated buffer is rejected, not indexed out of bounds.
        assert!(parse_set(&file_set(name, false)[..40], 0).is_none());
    }

    #[test]
    fn timestamps_apply_the_utc_offset() {
        // 2026-11-06 12:00:00, zone +02:00 (8 quarter hours) → 10:00 UTC.
        let stamp = (46u32 << 25) | (11 << 21) | (6 << 16) | (12 << 11);
        let ft = exfat_time(stamp, 0, 0x80 | 8).unwrap();
        assert_eq!(format_filetime(ft), "2026-11-06 10:00:00");
        // -03:00 → 15:00 UTC
        let ft = exfat_time(stamp, 0, 0x80 | (-12i8 as u8 & 0x7F)).unwrap();
        assert_eq!(format_filetime(ft), "2026-11-06 15:00:00");
    }
}
