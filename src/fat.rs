//! FAT12, FAT16 and FAT32 — what most flash drives are formatted with.
//!
//! A volume is a boot sector, one or two copies of the FAT, (for FAT12/16) a
//! fixed-size root directory, and the data area. A directory is an array of
//! 32-byte entries; a long name is stored in the LFN entries that precede the
//! 8.3 short entry, which holds the first cluster and the size.
//!
//! What this module rescues:
//! - a damaged FAT32 boot sector — the backup in sector 6 is used;
//! - an unreadable first FAT copy — the second one is read;
//! - deleted files (first name byte `0xE5`): the content is taken
//!   contiguously from the first cluster, because a deleted file's FAT chain
//!   is already wiped;
//! - directories after a quick format: root and FAT are empty, but the
//!   subdirectories still sit in the data area and are recognised by their
//!   `.` and `..` entries ([`ScanMode::Deep`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::ops::ControlFlow;

use crate::cluster::{
    BAD, END, FREE, FatTable, Found, Geometry, ROOT_ID, assemble, contiguous_runs, data_attribute,
    read_clusters, runs_from_clusters,
};
use crate::device::{BlockDevice, u16_at, u32_at};
use crate::error::{Error, Result};
use crate::files::{
    BootSource, Caveat, DataRun, FileEntry, Filesystem, Progress, ScanMethod, ScanMode,
    ScanProgress, ScanResult, Timestamps,
};
use crate::read::{ClusterSource, FileData, FileReader};
use crate::time::civil_to_filetime;

/// Directory size beyond which a chain is considered corrupt: FAT allows at
/// most 65,536 entries of 32 bytes.
const MAX_DIR_BYTES: u64 = 65_536 * 32;

/// The boot sector (BPB) of a FAT volume.
#[derive(Debug, Clone)]
pub struct FatBoot {
    /// FAT12, FAT16 or FAT32 — decided by the cluster count.
    pub kind: Filesystem,
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Sectors per cluster.
    pub sectors_per_cluster: u32,
    /// Cluster size in bytes.
    pub cluster_size: u32,
    /// Sectors before the first FAT.
    pub reserved_sectors: u32,
    /// Number of FAT copies.
    pub num_fats: u32,
    /// Root directory entries (FAT12/16; 0 on FAT32).
    pub root_entries: u32,
    /// Volume size in sectors.
    pub total_sectors: u64,
    /// Size of one FAT copy in sectors.
    pub fat_sectors: u64,
    /// First cluster of the root directory (FAT32 only).
    pub root_cluster: u32,
    /// Number of data clusters.
    pub cluster_count: u32,
}

impl FatBoot {
    /// Parse a boot sector, rejecting anything that does not look like FAT.
    ///
    /// There are many checks on purpose: the same parser is used to find
    /// volumes in raw bytes, and a random sector must not pass for FAT.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 512 {
            return Err(bad("boot sector buffer shorter than 512 bytes"));
        }
        if buf[510] != 0x55 || buf[511] != 0xAA {
            return Err(bad("no 0x55AA signature"));
        }
        if !matches!(buf[0], 0xEB | 0xE9) {
            return Err(bad("no jump instruction at the start of the sector"));
        }
        if &buf[3..11] == b"NTFS    " || &buf[3..11] == b"EXFAT   " {
            return Err(bad("not FAT"));
        }

        let bytes_per_sector = u16_at(buf, 0x0B) as u32;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(bad(format!("implausible sector size {bytes_per_sector}")));
        }
        let sectors_per_cluster = buf[0x0D] as u32;
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return Err(bad(format!(
                "implausible sectors per cluster {sectors_per_cluster}"
            )));
        }
        let reserved_sectors = u16_at(buf, 0x0E) as u32;
        let num_fats = buf[0x10] as u32;
        if reserved_sectors == 0 || !(1..=2).contains(&num_fats) {
            return Err(bad("implausible reserved sectors or FAT count"));
        }
        let media = buf[0x15];
        if media != 0xF0 && media < 0xF8 {
            return Err(bad(format!("unknown media type {media:#04x}")));
        }

        let root_entries = u16_at(buf, 0x11) as u32;
        let total16 = u16_at(buf, 0x13) as u64;
        let fat16 = u16_at(buf, 0x16) as u64;
        let total_sectors = if total16 != 0 {
            total16
        } else {
            u32_at(buf, 0x20) as u64
        };
        let fat_sectors = if fat16 != 0 {
            fat16
        } else {
            u32_at(buf, 0x24) as u64
        };
        if total_sectors == 0 || fat_sectors == 0 {
            return Err(bad("zero volume or FAT size"));
        }

        let root_dir_sectors = (root_entries as u64 * 32).div_ceil(bytes_per_sector as u64);
        let data_start = reserved_sectors as u64 + num_fats as u64 * fat_sectors + root_dir_sectors;
        if data_start >= total_sectors {
            return Err(bad("data area starts past the end of the volume"));
        }
        let cluster_count =
            ((total_sectors - data_start) / sectors_per_cluster as u64).min(0x0FFF_FFF5) as u32;

        // Per Microsoft's specification only the cluster count decides the FAT type.
        let kind = if cluster_count < 4085 {
            Filesystem::Fat12
        } else if cluster_count < 65_525 {
            Filesystem::Fat16
        } else {
            Filesystem::Fat32
        };
        let root_cluster = if kind == Filesystem::Fat32 {
            if root_entries != 0 || fat16 != 0 {
                return Err(bad(
                    "FAT32 with a fixed-size root directory is contradictory",
                ));
            }
            u32_at(buf, 0x2C)
        } else {
            if root_entries == 0 {
                return Err(bad("FAT12/16 without a root directory"));
            }
            0
        };

        if fat_sectors * bytes_per_sector as u64 * 8
            < (cluster_count as u64 + 2) * kind_entry_bits(kind)
        {
            return Err(bad("FAT too small for this many clusters"));
        }

        Ok(Self {
            kind,
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size: bytes_per_sector * sectors_per_cluster,
            reserved_sectors,
            num_fats,
            root_entries,
            total_sectors,
            fat_sectors,
            root_cluster,
            cluster_count,
        })
    }

    fn fat_offset(&self, copy: u32) -> u64 {
        (self.reserved_sectors as u64 + copy as u64 * self.fat_sectors)
            * self.bytes_per_sector as u64
    }

    /// Offset of the FAT12/16 root directory.
    fn root_dir_offset(&self) -> u64 {
        self.fat_offset(self.num_fats)
    }

    fn geometry(&self) -> Geometry {
        let root_bytes = (self.root_entries as u64 * 32).div_ceil(self.bytes_per_sector as u64)
            * self.bytes_per_sector as u64;
        Geometry {
            heap_offset: self.root_dir_offset() + root_bytes,
            cluster_size: self.cluster_size as u64,
            cluster_count: self.cluster_count,
        }
    }

    /// Bytes of one FAT copy that actually describe clusters.
    fn fat_bytes_needed(&self) -> u64 {
        ((self.cluster_count as u64 + 2) * kind_entry_bits(self.kind))
            .div_ceil(8)
            .min(self.fat_sectors * self.bytes_per_sector as u64)
    }

    /// Decode the table into 32-bit values with end and bad markers.
    fn decode_fat(&self, raw: &[u8]) -> Vec<u32> {
        let n = (self.cluster_count as usize + 2)
            .min(raw.len() * 8 / kind_entry_bits(self.kind) as usize + 1);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let (v, bad_mark, end_from) = match self.kind {
                Filesystem::Fat12 => {
                    let at = i * 3 / 2;
                    if at + 1 >= raw.len() {
                        break;
                    }
                    let pair = u16_at(raw, at) as u32;
                    let v = if i % 2 == 0 { pair & 0x0FFF } else { pair >> 4 };
                    (v, 0xFF7, 0xFF8)
                }
                Filesystem::Fat16 => {
                    if i * 2 + 1 >= raw.len() {
                        break;
                    }
                    (u16_at(raw, i * 2) as u32, 0xFFF7, 0xFFF8)
                }
                _ => {
                    if i * 4 + 3 >= raw.len() {
                        break;
                    }
                    (u32_at(raw, i * 4) & 0x0FFF_FFFF, 0x0FFF_FFF7, 0x0FFF_FFF8)
                }
            };
            out.push(if v >= end_from {
                END
            } else if v == bad_mark {
                BAD
            } else {
                v
            });
        }
        out
    }
}

fn bad(msg: impl Into<String>) -> Error {
    Error::corrupt(msg)
}

fn kind_entry_bits(kind: Filesystem) -> u64 {
    match kind {
        Filesystem::Fat12 => 12,
        Filesystem::Fat16 => 16,
        _ => 32,
    }
}

/// Read the boot sector, or the FAT32 backup in sector 6 when the primary is
/// damaged. FAT12/16 have no backup.
pub fn read_boot<D: BlockDevice>(dev: &mut D) -> Result<(FatBoot, BootSource)> {
    let mut buf = vec![0u8; 512];
    let primary = match dev.read_at(0, &mut buf) {
        Ok(()) => match FatBoot::parse(&buf) {
            Ok(boot) => return Ok((boot, BootSource::Primary)),
            Err(e) => e.to_string(),
        },
        Err(e) => format!("unreadable: {e}"),
    };
    for sector in [512u64, 1024, 2048, 4096] {
        let offset = 6 * sector;
        if dev.read_at(offset, &mut buf).is_ok() {
            if let Ok(boot) = FatBoot::parse(&buf) {
                if boot.kind == Filesystem::Fat32 && boot.bytes_per_sector as u64 == sector {
                    return Ok((boot, BootSource::Backup { offset }));
                }
            }
        }
    }
    Err(Error::not_found(format!(
        "no usable FAT boot sector (primary: {primary}; no valid FAT32 backup in sector 6)"
    )))
}

/// Short 8.3 names are stored in an OEM code page. This crate decodes the
/// upper half as CP866 (Cyrillic DOS), the default for Ukrainian/Russian
/// Windows; ASCII names are unaffected.
const CP866_HIGH: &str = "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмноп\
░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀\
рстуфхцчшщъыьэюяЁёЄєЇїЎў°∙·√№¤■\u{A0}";

fn oem_char(b: u8) -> char {
    if b < 0x80 {
        b as char
    } else {
        CP866_HIGH.chars().nth(b as usize - 0x80).unwrap_or('_')
    }
}

/// Checksum of the short name that binds LFN entries to their file.
fn lfn_checksum(short: &[u8]) -> u8 {
    short[..11]
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// The 8.3 name, honouring the lower-case flags Windows NT sets.
fn short_name(raw: &[u8], nt_flags: u8, first: u8) -> String {
    let decode = |bytes: &[u8], lower: bool| -> String {
        let s: String = bytes.iter().map(|&b| oem_char(b)).collect();
        let s = s.trim_end().to_string();
        if lower { s.to_lowercase() } else { s }
    };
    let mut base_bytes = raw[..8].to_vec();
    base_bytes[0] = first;
    let base = decode(&base_bytes, nt_flags & 0x08 != 0);
    let ext = decode(&raw[8..11], nt_flags & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// The piece of a long name carried by one LFN entry.
struct LfnPart {
    order: u8,
    checksum: u8,
    chars: [u16; 13],
}

impl LfnPart {
    fn parse(e: &[u8]) -> Self {
        let mut chars = [0u16; 13];
        let spans = [(1usize, 5usize), (14, 6), (28, 2)];
        let mut k = 0;
        for (start, count) in spans {
            for j in 0..count {
                chars[k] = u16_at(e, start + j * 2);
                k += 1;
            }
        }
        Self {
            order: e[0],
            checksum: e[13],
            chars,
        }
    }
}

/// Assemble a long name from the parts preceding a short entry.
///
/// For a live file the parts must run from the last (`0x40 | N`) to the
/// first, and the checksum must match the short name. For a deleted one the
/// order bytes are overwritten with `0xE5` and the short name's first letter
/// is unknown, so the checksum is verified by trying every first byte.
fn assemble_lfn(parts: &[LfnPart], short_raw: &[u8], deleted: bool) -> Option<String> {
    if parts.is_empty() || parts.len() > 20 {
        return None;
    }
    let checksum = parts[0].checksum;
    if parts.iter().any(|p| p.checksum != checksum) {
        return None;
    }
    if deleted {
        if parts.iter().any(|p| p.order != 0xE5) {
            return None;
        }
        let mut probe = short_raw[..11].to_vec();
        let matches = (0u8..=255).any(|c| {
            probe[0] = c;
            lfn_checksum(&probe) == checksum
        });
        if !matches {
            return None;
        }
    } else {
        let n = parts.len() as u8;
        if parts[0].order != (0x40 | n) {
            return None;
        }
        for (i, p) in parts.iter().enumerate().skip(1) {
            if p.order != n - i as u8 {
                return None;
            }
        }
        if lfn_checksum(short_raw) != checksum {
            return None;
        }
    }

    let mut units: Vec<u16> = Vec::new();
    for p in parts.iter().rev() {
        for &u in &p.chars {
            if u == 0x0000 || u == 0xFFFF {
                break;
            }
            units.push(u);
        }
    }
    let name = String::from_utf16_lossy(&units);
    (!name.is_empty()).then_some(name)
}

/// DOS date and time → FILETIME. FAT stores local time without a zone, so it
/// is returned as is.
fn dos_time(date: u16, time: u16, centis: u8) -> Option<u64> {
    if date == 0 {
        return None;
    }
    civil_to_filetime(
        1980 + (date >> 9) as i64,
        ((date >> 5) & 0x0F) as u32,
        (date & 0x1F) as u32,
        (time >> 11) as u32,
        ((time >> 5) & 0x3F) as u32,
        (time & 0x1F) as u32 * 2 + centis as u32 / 100,
        centis as u32 % 100,
    )
}

/// A short directory entry together with its long name, if intact.
struct DirItem {
    offset: u64,
    name: String,
    attr: u8,
    first_cluster: u32,
    size: u64,
    deleted: bool,
    timestamps: Option<Timestamps>,
}

/// Whether this is a `.` or `..` entry.
fn is_dot_entry(e: &[u8]) -> bool {
    e[0] == b'.' && (&e[1..11] == b"          " || &e[1..11] == b".         ")
}

fn first_cluster(e: &[u8], kind: Filesystem) -> u32 {
    let lo = u16_at(e, 26) as u32;
    if kind == Filesystem::Fat32 {
        ((u16_at(e, 20) as u32) << 16) | lo
    } else {
        lo
    }
}

/// Parse directory bytes. `offset_of` maps a position in `buf` to an offset
/// from the volume start: a directory's clusters are not necessarily
/// contiguous.
fn parse_dir(
    buf: &[u8],
    offset_of: &dyn Fn(usize) -> u64,
    kind: Filesystem,
) -> (Vec<DirItem>, u64) {
    let mut items = Vec::new();
    let mut nameless = 0u64;
    let mut parts: Vec<LfnPart> = Vec::new();

    for (i, e) in buf.chunks_exact(32).enumerate() {
        if e[0] == 0x00 {
            break; // the rest of the directory was never used
        }
        let attr = e[11];
        if attr & 0x3F == 0x0F {
            parts.push(LfnPart::parse(e));
            continue;
        }
        let lfn = std::mem::take(&mut parts);
        if attr & 0x08 != 0 || is_dot_entry(e) {
            continue; // volume label, or `.` / `..`
        }

        let deleted = e[0] == 0xE5;
        let long = assemble_lfn(&lfn, e, deleted);
        let first = match e[0] {
            0x05 => 0xE5,
            0xE5 => b'_',
            b => b,
        };
        let short = short_name(&e[..11], e[12], first);
        let name = match long {
            Some(n) => n,
            None if short.trim_matches(['_', '.']).is_empty() => {
                nameless += 1;
                continue;
            }
            None => short,
        };

        let modified = dos_time(u16_at(e, 24), u16_at(e, 22), 0);
        items.push(DirItem {
            offset: offset_of(i * 32),
            name,
            attr,
            first_cluster: first_cluster(e, kind),
            size: u32_at(e, 28) as u64,
            deleted,
            timestamps: modified.map(|m| Timestamps {
                created: dos_time(u16_at(e, 16), u16_at(e, 14), e[13]).unwrap_or(0),
                modified: m,
                mft_changed: m,
                accessed: dos_time(u16_at(e, 18), 0, 0).unwrap_or(0),
            }),
        });
    }
    (items, nameless)
}

/// A FAT volume opened for reading.
pub struct FatVolume<D: BlockDevice> {
    dev: D,
    boot: FatBoot,
    boot_source: BootSource,
    fat: FatTable,
    geo: Geometry,
}

/// State of one scan: what was found and which directories were walked.
struct Walk {
    found: Vec<Found>,
    ids: HashSet<u64>,
    visited: HashSet<u32>,
    /// Cluster → first cluster of the directory it belongs to.
    owner: HashMap<u32, u32>,
    dotdot: HashMap<u32, u32>,
    queue: VecDeque<(u32, bool)>,
    damaged: u64,
    nameless: u64,
    unreadable: u64,
}

impl<D: BlockDevice> FatVolume<D> {
    /// Open the FAT volume that starts at byte 0 of `dev`.
    pub fn open(mut dev: D) -> Result<Self> {
        let (boot, boot_source) = read_boot(&mut dev)?;
        let copies: Vec<u64> = (0..boot.num_fats).map(|i| boot.fat_offset(i)).collect();
        // Never allocate more than the device can hold, whatever the BPB says.
        let fat_bytes = boot
            .fat_bytes_needed()
            .min(dev.len().saturating_sub(boot.fat_offset(0)));
        let fat = FatTable::load(&mut dev, &copies, fat_bytes, |raw| boot.decode_fat(raw));
        let mut geo = boot.geometry();
        geo.clamp_to(dev.len());
        Ok(Self {
            dev,
            boot,
            boot_source,
            fat,
            geo,
        })
    }

    /// The parsed boot sector.
    pub fn boot(&self) -> &FatBoot {
        &self.boot
    }

    /// Which boot sector copy was used.
    pub fn boot_source(&self) -> BootSource {
        self.boot_source
    }

    /// FAT bytes that could not be read from any copy; chains through them are broken.
    pub fn fat_unreadable_bytes(&self) -> u64 {
        self.fat.unreadable_bytes
    }

    /// Size of the underlying device in bytes.
    pub fn len(&self) -> u64 {
        self.dev.len()
    }

    /// `true` for an empty device (never the case for an opened volume).
    pub fn is_empty(&self) -> bool {
        self.dev.is_empty()
    }

    /// List files: walk the directory tree, and in [`ScanMode::Deep`] also
    /// sweep every cluster for directories nothing points to any more.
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
            dotdot: HashMap::new(),
            queue: VecDeque::new(),
            damaged: 0,
            nameless: 0,
            unreadable: 0,
        };
        let total = self.dev.len();

        self.read_root(&mut w);
        let mut cancelled = self.drain(&mut w, &mut progress, total);

        if sweep && !cancelled {
            // The first cluster of every subdirectory starts with `.` and `..`.
            let mut head = [0u8; 64];
            let geo = self.geo;
            for c in geo.clusters() {
                if c % 4096 == 0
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
                if w.visited.contains(&c) || w.owner.contains_key(&c) {
                    continue;
                }
                if self.dev.read_at(geo.offset(c), &mut head).is_err() {
                    w.unreadable += 1;
                    continue;
                }
                let (dot, dotdot) = (&head[..32], &head[32..]);
                if !(is_dot_entry(dot) && dot[1] == b' ' && dot[11] & 0x10 != 0)
                    || !(is_dot_entry(dotdot) && dotdot[1] == b'.' && dotdot[11] & 0x10 != 0)
                    || first_cluster(dot, self.boot.kind) & 0xFFFF != c & 0xFFFF
                {
                    continue;
                }
                w.dotdot.insert(c, first_cluster(dotdot, self.boot.kind));
                // Whether the directory is deleted is unknown here; its entries will tell.
                w.queue.push_back((c, true));
                if self.drain(&mut w, &mut progress, total) {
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
        let entries: Vec<FileEntry> = assemble(w.found, &|c| owner.get(&c).copied(), &w.dotdot);
        Ok(ScanResult {
            filesystem: self.boot.kind,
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

    fn read_root(&mut self, w: &mut Walk) {
        if self.boot.kind == Filesystem::Fat32 {
            let limit = self.geo.clusters_for(MAX_DIR_BYTES);
            let chain = self.fat.chain(&self.geo, self.boot.root_cluster, limit);
            for &c in &chain.clusters {
                w.owner.insert(c, 0);
            }
            w.visited.insert(self.boot.root_cluster);
            let (buf, damaged) = read_clusters(&mut self.dev, &self.geo, &chain.clusters);
            w.damaged += damaged as u64;
            let geo = self.geo;
            let clusters = chain.clusters;
            let offset_of = |i: usize| {
                geo.offset(clusters[i / geo.cluster_size as usize]) + (i as u64 % geo.cluster_size)
            };
            self.take_items(w, &buf, &offset_of, 0, true);
        } else {
            let base = self.boot.root_dir_offset();
            let len = self.boot.root_entries as usize * 32;
            let mut buf = vec![0u8; len];
            if self.dev.read_at(base, &mut buf).is_err() {
                // Read sector by sector so one bad sector does not take the whole root.
                let s = self.boot.bytes_per_sector as usize;
                for (i, chunk) in buf.chunks_mut(s).enumerate() {
                    if self.dev.read_at(base + (i * s) as u64, chunk).is_err() {
                        chunk.fill(0);
                        w.damaged += 1;
                    }
                }
            }
            self.take_items(w, &buf, &|i| base + i as u64, 0, true);
        }
    }

    /// Walk the queued directories; returns `true` if asked to stop.
    fn drain(&mut self, w: &mut Walk, progress: &mut Progress<'_, '_>, total: u64) -> bool {
        while let Some((dir, live)) = w.queue.pop_front() {
            if !w.visited.insert(dir) {
                continue;
            }
            if progress.report(ScanProgress {
                records_examined: w.found.len() as u64,
                entries_found: w.found.len() as u64,
                offset: self.geo.offset(dir).min(total),
                total,
            }) {
                return true;
            }

            let limit = self.geo.clusters_for(MAX_DIR_BYTES);
            let chain = self.fat.chain(&self.geo, dir, limit);
            // A deleted directory's chain is wiped and its clusters may have
            // gone to other files; only the first is taken — `.` verifies it.
            let clusters = if live && (chain.complete || chain.clusters.len() > 1) {
                chain.clusters
            } else {
                vec![dir]
            };
            let (buf, damaged) = read_clusters(&mut self.dev, &self.geo, &clusters);
            w.damaged += damaged as u64;
            // A directory's first cluster must start with `.`; otherwise it was overwritten.
            if buf.len() < 32 || !is_dot_entry(&buf[..32]) {
                continue;
            }
            for &c in &clusters {
                w.owner.entry(c).or_insert(dir);
            }
            let geo = self.geo;
            let offset_of = |i: usize| {
                geo.offset(clusters[i / geo.cluster_size as usize]) + (i as u64 % geo.cluster_size)
            };
            self.take_items(w, &buf, &offset_of, dir, live);
        }
        false
    }

    /// Turn directory entries into [`Found`] records and queue subdirectories.
    fn take_items(
        &self,
        w: &mut Walk,
        buf: &[u8],
        offset_of: &dyn Fn(usize) -> u64,
        container: u32,
        parent_live: bool,
    ) {
        let (items, nameless) = parse_dir(buf, offset_of, self.boot.kind);
        w.nameless += nameless;
        for item in items {
            if !w.ids.insert(item.offset) {
                continue;
            }
            let is_dir = item.attr & 0x10 != 0;
            let deleted = item.deleted || !parent_live;
            let (data, caveat) = if is_dir {
                (None, None)
            } else {
                let (runs, caveat) = self.file_runs(item.first_cluster, item.size, deleted);
                (
                    Some(data_attribute(
                        item.size,
                        item.size,
                        runs,
                        self.geo.cluster_size,
                    )),
                    caveat,
                )
            };
            if is_dir && self.geo.is_valid(item.first_cluster) {
                w.queue.push_back((item.first_cluster, !deleted));
            }
            w.found.push(Found {
                id: item.offset,
                container,
                name: item.name,
                is_dir,
                deleted,
                size: item.size,
                first_cluster: item.first_cluster,
                data,
                timestamps: item.timestamps,
                caveat,
            });
        }
    }

    /// Where a file's content lives.
    ///
    /// A live file follows its FAT chain. Without a chain (the file was
    /// deleted, or a format wiped the FAT) the content is taken contiguously
    /// from the first cluster: that is how files lie on an unfragmented drive.
    fn file_runs(&self, first: u32, size: u64, deleted: bool) -> (Vec<DataRun>, Option<Caveat>) {
        let needed = self.geo.clusters_for(size);
        if needed == 0 || !self.geo.is_valid(first) {
            return (Vec::new(), None);
        }
        if !deleted {
            let chain = self.fat.chain(&self.geo, first, needed);
            if chain.complete && chain.clusters.len() as u64 == needed {
                return (runs_from_clusters(&chain.clusters), None);
            }
            if self.fat.get(first) != FREE {
                // A chain exists but is broken: take what is there; reading counts the rest.
                return (runs_from_clusters(&chain.clusters), None);
            }
        }
        (
            contiguous_runs(first, needed),
            Some(Caveat::ContiguousGuess),
        )
    }

    /// Stream the content of `entry` (which must come from this volume's scan).
    ///
    /// When the location is a guess ([`Caveat::ContiguousGuess`]), clusters
    /// the FAT has since given to another file are treated as lost rather
    /// than returned as someone else's data.
    pub fn file_reader(&mut self, entry: &FileEntry) -> Result<FileReader<'_>> {
        let guessed = entry.caveat == Some(Caveat::ContiguousGuess);
        FileReader::new(self, entry, guessed)
    }

    /// Read the whole content of `entry` into memory.
    pub fn read_file(&mut self, entry: &FileEntry) -> Result<FileData> {
        let len = self.dev.len();
        self.file_reader(entry)?.read_all(len)
    }
}

impl<D: BlockDevice> ClusterSource for FatVolume<D> {
    fn cluster_size(&self) -> u64 {
        self.geo.cluster_size
    }

    fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        let c = u32::try_from(lcn).ok()?;
        self.geo.is_valid(c).then(|| self.geo.offset(c))
    }

    fn is_claimed(&self, lcn: u64) -> bool {
        u32::try_from(lcn).is_ok_and(|c| self.fat.get(c) != FREE)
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
    fn cp866_table_covers_the_upper_half() {
        assert_eq!(CP866_HIGH.chars().count(), 128);
        assert_eq!(oem_char(0x80), 'А');
        assert_eq!(oem_char(0xF4), 'Ї');
        assert_eq!(oem_char(0xFC), '№');
    }

    #[test]
    fn lfn_checksum_matches_the_specification_example() {
        // "FILE    TXT", computed by hand with the algorithm from the FAT specification.
        let mut sum = 0u8;
        for &b in b"FILE    TXT" {
            sum = (if sum & 1 != 0 { 0x80u8 } else { 0 })
                .wrapping_add(sum >> 1)
                .wrapping_add(b);
        }
        assert_eq!(lfn_checksum(b"FILE    TXT"), sum);
    }

    #[test]
    fn short_names_respect_nt_lowercase_flags() {
        assert_eq!(short_name(b"README  TXT", 0x18, b'R'), "readme.txt");
        assert_eq!(short_name(b"README  TXT", 0x00, b'R'), "README.TXT");
        assert_eq!(short_name(b"NOEXT      ", 0x00, b'N'), "NOEXT");
    }

    #[test]
    fn dos_dates_decode() {
        // 2026-11-06 17:45:30 → date (46<<9)|(11<<5)|6, time (17<<11)|(45<<5)|15
        let date = (46 << 9) | (11 << 5) | 6;
        let time = (17 << 11) | (45 << 5) | 15;
        let ft = dos_time(date, time, 0).unwrap();
        assert_eq!(format_filetime(ft), "2026-11-06 17:45:30");
        assert!(dos_time(0, 0, 0).is_none());
    }
}
