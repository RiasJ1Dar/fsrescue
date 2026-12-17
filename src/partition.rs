//! Finding the volumes inside an image of a whole disk.
//!
//! A physical disk image starts with a partition table, so the volume lies
//! somewhere further in. [`locate_volumes`] reads MBR and GPT (falling back
//! to the backup GPT at the end of the disk), and when there is no usable
//! table at all, searches for a boot record directly. Flash drives are often
//! formatted without a partition table; then the volume starts at byte 0.
//!
//! This is deliberately small: just enough to locate volumes, not a
//! partition editor.

use crate::device::{BlockDevice, u16_at, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::files::Filesystem;

/// One MBR partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbrPartition {
    /// Slot in the table (0–3).
    pub index: u8,
    /// Partition type byte.
    pub mbr_type: u8,
    /// Byte offset on the disk.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

impl MbrPartition {
    /// Partition types that may hold NTFS, FAT or exFAT.
    pub fn is_candidate(&self) -> bool {
        matches!(
            self.mbr_type,
            0x01 | 0x04
                | 0x06
                | 0x0B
                | 0x0C
                | 0x0E
                | 0x07
                | 0x11
                | 0x14
                | 0x16
                | 0x17
                | 0x1B
                | 0x1C
                | 0x1E
                | 0x27
        )
    }
}

/// Read the four primary MBR partition entries.
pub fn read_mbr<D: BlockDevice>(dev: &mut D) -> Result<Vec<MbrPartition>> {
    let mut buf = vec![0u8; 512];
    dev.read_at(0, &mut buf)
        .map_err(|e| Error::read(0, 512, e))?;
    if buf[510] != 0x55 || buf[511] != 0xAA {
        return Err(Error::not_found(
            "no 0x55AA signature — partition table absent or destroyed",
        ));
    }

    let sector = dev.sector_size().max(512) as u64;
    let mut parts = Vec::new();
    for i in 0..4u8 {
        let base = 446 + i as usize * 16;
        let mbr_type = buf[base + 4];
        if mbr_type == 0 {
            continue;
        }
        let start_lba = u32_at(&buf, base + 8) as u64;
        let sectors = u32_at(&buf, base + 12) as u64;
        if sectors == 0 {
            continue;
        }
        parts.push(MbrPartition {
            index: i,
            mbr_type,
            offset: start_lba * sector,
            len: sectors * sector,
        });
    }
    Ok(parts)
}

/// Purpose of a GPT partition, by type GUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GptKind {
    /// "Basic data" — an ordinary Windows partition: NTFS, FAT or exFAT.
    BasicData,
    /// EFI system partition (FAT, but no user files).
    EfiSystem,
    /// Windows recovery environment.
    WindowsRecovery,
    /// Microsoft Reserved — has no file system.
    MicrosoftReserved,
    /// Anything else.
    Other,
}

impl GptKind {
    fn from_guid(guid: &[u8]) -> Self {
        match guid_to_string(guid).as_str() {
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => GptKind::BasicData,
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => GptKind::EfiSystem,
            "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => GptKind::WindowsRecovery,
            "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => GptKind::MicrosoftReserved,
            _ => GptKind::Other,
        }
    }
}

/// A GUID in its usual notation: the first three fields are little-endian.
fn guid_to_string(g: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        u32_at(g, 0),
        u16_at(g, 4),
        u16_at(g, 6),
        g[8],
        g[9],
        g[10..16]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    )
}

/// One partition from a GPT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartition {
    /// Slot in the entry array.
    pub index: u32,
    /// Purpose by type GUID.
    pub kind: GptKind,
    /// Partition name.
    pub name: String,
    /// Byte offset on the disk.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

/// A parsed GPT.
#[derive(Debug, Clone)]
pub struct Gpt {
    /// Partitions with a non-zero type GUID.
    pub partitions: Vec<GptPartition>,
    /// Logical block size the table was read with.
    pub sector: u64,
    /// Why the primary header or entry array failed validation, when the
    /// backup copy from the end of the disk had to be used.
    pub primary_damage: Option<String>,
}

/// CRC32 (IEEE), which GPT uses to protect the header and the entry array.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Why one GPT copy could not be used.
enum CopyError {
    /// No `EFI PART` signature: there is no GPT here at all.
    Absent,
    /// The header block itself does not read.
    Unreadable(String),
    /// A GPT is there but fails validation.
    Invalid(String),
}

impl CopyError {
    fn describe(&self) -> String {
        match self {
            CopyError::Absent => "no \"EFI PART\" signature".to_string(),
            CopyError::Unreadable(e) => format!("header unreadable: {e}"),
            CopyError::Invalid(e) => e.clone(),
        }
    }
}

/// Read and validate the GPT header in block `lba` together with its entry array.
fn read_gpt_copy<D: BlockDevice>(
    dev: &mut D,
    lba: u64,
    sector: u64,
) -> std::result::Result<Vec<GptPartition>, CopyError> {
    let invalid = |m: String| CopyError::Invalid(m);
    let mut hdr = vec![0u8; sector as usize];
    let at = lba
        .checked_mul(sector)
        .ok_or_else(|| invalid("header offset overflows".into()))?;
    dev.read_at(at, &mut hdr)
        .map_err(|e| CopyError::Unreadable(e.to_string()))?;
    if &hdr[0..8] != b"EFI PART" {
        return Err(CopyError::Absent);
    }
    let header_size = u32_at(&hdr, 12) as usize;
    if !(92..=sector as usize).contains(&header_size) {
        return Err(invalid(format!("bad header size {header_size}")));
    }
    let stored = u32_at(&hdr, 16);
    let mut copy = hdr[..header_size].to_vec();
    copy[16..20].fill(0);
    if crc32(&copy) != stored {
        return Err(invalid("header checksum mismatch".into()));
    }
    if u64_at(&hdr, 24) != lba {
        return Err(invalid("header claims a different location".into()));
    }
    let entries_lba = u64_at(&hdr, 72);
    let count = u32_at(&hdr, 80) as usize;
    let entry_size = u32_at(&hdr, 84) as usize;
    if count == 0 || count > 4096 || !(128..=4096).contains(&entry_size) || entry_size % 8 != 0 {
        return Err(invalid(format!(
            "implausible entry array: {count} × {entry_size} B"
        )));
    }
    let mut table = vec![0u8; count * entry_size];
    let table_at = entries_lba
        .checked_mul(sector)
        .ok_or_else(|| invalid("entry array offset overflows".into()))?;
    dev.read_at(table_at, &mut table)
        .map_err(|e| invalid(format!("entry array unreadable: {e}")))?;
    if crc32(&table) != u32_at(&hdr, 88) {
        return Err(invalid("entry array checksum mismatch".into()));
    }

    let blocks = dev.len() / sector;
    let mut parts = Vec::new();
    for (i, e) in table.chunks_exact(entry_size).enumerate() {
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64_at(e, 32);
        // A partition running past the end of the image is cut at the end.
        let last = u64_at(e, 40).min(blocks.saturating_sub(1));
        if last < first || first >= blocks {
            continue;
        }
        let name = crate::ntfs::record::utf16le_to_string(&e[56..128])
            .trim_end_matches('\0')
            .to_string();
        parts.push(GptPartition {
            index: i as u32,
            kind: GptKind::from_guid(&e[0..16]),
            name,
            offset: first * sector,
            len: (last - first + 1) * sector,
        });
    }
    Ok(parts)
}

/// Read the GPT: the primary copy, or the backup from the last block when
/// the primary is damaged.
///
/// Returns [`Error::NotFound`] when the disk has no GPT at all and
/// [`Error::Corrupt`] when both copies are present but unusable.
pub fn read_gpt<D: BlockDevice>(dev: &mut D) -> Result<Gpt> {
    let mut sectors = vec![dev.sector_size().max(512) as u64];
    for s in [512, 4096] {
        if !sectors.contains(&s) {
            sectors.push(s);
        }
    }
    let mut failures = Vec::new();
    for sector in sectors {
        let primary = match read_gpt_copy(dev, 1, sector) {
            Ok(partitions) => {
                return Ok(Gpt {
                    partitions,
                    sector,
                    primary_damage: None,
                });
            }
            Err(e) => e,
        };
        let blocks = dev.len() / sector;
        if blocks < 3 {
            continue;
        }
        match read_gpt_copy(dev, blocks - 1, sector) {
            Ok(partitions) => {
                return Ok(Gpt {
                    partitions,
                    sector,
                    primary_damage: Some(primary.describe()),
                });
            }
            Err(backup) => {
                // No signature in either copy: simply not a GPT disk. An
                // unreadable last block without a primary proves nothing either.
                let backup_present = matches!(backup, CopyError::Invalid(_));
                if !matches!(primary, CopyError::Absent) || backup_present {
                    failures.push(format!(
                        "{sector}-byte blocks: primary — {}; backup — {}",
                        primary.describe(),
                        backup.describe()
                    ));
                }
            }
        }
    }
    if failures.is_empty() {
        Err(Error::not_found("no GPT"))
    } else {
        Err(Error::corrupt(format!(
            "GPT damaged: {}",
            failures.join("; ")
        )))
    }
}

/// Which file system a single boot sector describes.
pub fn identify_boot_sector(buf: &[u8]) -> Option<Filesystem> {
    if crate::ntfs::NtfsBoot::parse(buf).is_ok() {
        return Some(Filesystem::Ntfs);
    }
    if crate::exfat::ExFatBoot::parse(buf).is_ok() {
        return Some(Filesystem::ExFat);
    }
    crate::fat::FatBoot::parse(buf).ok().map(|b| b.kind)
}

/// Identify the file system of the volume starting at `base` — by its boot
/// sector or, when that is destroyed, by the backup copies: NTFS keeps one
/// at the end of the volume, FAT32 in sector 6, exFAT in sector 12.
pub fn probe_filesystem<D: BlockDevice>(dev: &mut D, base: u64, len: u64) -> Option<Filesystem> {
    let limit = base.saturating_add(len);
    let mut buf = vec![0u8; 512];
    let mut at = |offset: u64, buf: &mut Vec<u8>| -> Option<Filesystem> {
        if offset.saturating_add(512) > limit || dev.read_at(offset, buf).is_err() {
            return None;
        }
        identify_boot_sector(buf)
    };
    if let Some(fs) = at(base, &mut buf) {
        return Some(fs);
    }
    if len >= 1024 {
        for backup in [limit - 512, limit - 1024] {
            if at(backup, &mut buf) == Some(Filesystem::Ntfs) {
                return Some(Filesystem::Ntfs);
            }
        }
    }
    for sector in [512u64, 1024, 2048, 4096] {
        if at(base.saturating_add(12 * sector), &mut buf) == Some(Filesystem::ExFat) {
            return Some(Filesystem::ExFat);
        }
        if at(base.saturating_add(6 * sector), &mut buf) == Some(Filesystem::Fat32) {
            return Some(Filesystem::Fat32);
        }
    }
    None
}

/// How a volume was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationSource {
    /// The volume starts at byte 0: a volume image, or a medium without a
    /// partition table.
    VolumeImage,
    /// From an MBR entry.
    Mbr {
        /// Slot in the table (0–3).
        index: u8,
        /// Partition type byte.
        mbr_type: u8,
    },
    /// From a GPT entry.
    Gpt {
        /// Slot in the entry array.
        index: u32,
        /// Purpose by type GUID.
        kind: GptKind,
        /// The primary GPT was damaged and the backup copy was used.
        from_backup: bool,
    },
    /// Found by searching for a boot record: no partition table pointed here.
    SignatureSearch,
}

/// A volume found on a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeLocation {
    /// Byte offset of the volume on the disk.
    pub offset: u64,
    /// Length in bytes (clamped to the disk).
    pub len: u64,
    /// File system, as identified by the (possibly backup) boot sector.
    pub filesystem: Filesystem,
    /// How it was found.
    pub source: LocationSource,
}

/// Find every volume on a disk (or confirm that `dev` is a volume image).
///
/// Tries, in order: a volume at offset 0 (a volume image or a medium without
/// a partition table); the MBR and GPT partitions (GPT data partitions first,
/// Microsoft Reserved skipped); backup boot sectors at offset 0; and finally
/// a search of the first 256 MiB for a boot record, which rescues disks whose
/// partition table was destroyed. The first element is the best guess.
///
/// Returns [`Error::NotFound`] when nothing is found.
pub fn locate_volumes<D: BlockDevice>(dev: &mut D) -> Result<Vec<VolumeLocation>> {
    let total = dev.len();

    // A volume's boot sector also ends in 0x55AA, so a volume at offset 0 is
    // checked before its bytes are mistaken for a partition table.
    let mut probe = vec![0u8; 512];
    if dev.read_at(0, &mut probe).is_ok() {
        if let Some(filesystem) = identify_boot_sector(&probe) {
            return Ok(vec![VolumeLocation {
                offset: 0,
                len: total,
                filesystem,
                source: LocationSource::VolumeImage,
            }]);
        }
    }

    let mut candidates: Vec<(u64, u64, LocationSource)> = Vec::new();
    let mut table_problems: Vec<String> = Vec::new();
    match read_mbr(dev) {
        Ok(parts) => {
            for p in parts.iter().filter(|p| p.is_candidate()) {
                let source = LocationSource::Mbr {
                    index: p.index,
                    mbr_type: p.mbr_type,
                };
                candidates.push((p.offset, p.len, source));
            }
        }
        Err(e) => table_problems.push(format!("MBR: {e}")),
    }
    match read_gpt(dev) {
        Ok(gpt) => {
            // Data partitions first: the EFI system partition is FAT32 too,
            // but holds no user files.
            let from_backup = gpt.primary_damage.is_some();
            let mut parts = gpt.partitions;
            parts.retain(|p| p.kind != GptKind::MicrosoftReserved);
            parts.sort_by_key(|p| p.kind != GptKind::BasicData);
            for p in parts {
                let source = LocationSource::Gpt {
                    index: p.index,
                    kind: p.kind,
                    from_backup,
                };
                candidates.push((p.offset, p.len, source));
            }
        }
        Err(Error::NotFound(_)) => {}
        Err(e) => table_problems.push(e.to_string()),
    }

    let mut found = Vec::new();
    for (offset, len, source) in candidates {
        let len = len.min(total.saturating_sub(offset));
        if found.iter().any(|v: &VolumeLocation| v.offset == offset) {
            continue; // a hybrid MBR repeats GPT partitions
        }
        if let Some(filesystem) = probe_filesystem(dev, offset, len) {
            found.push(VolumeLocation {
                offset,
                len,
                filesystem,
                source,
            });
        }
    }
    if !found.is_empty() {
        return Ok(found);
    }
    // A table exists but no partition was recognised — searching is still worth it.

    // Backup boot sectors at offset 0: a volume without a partition table
    // whose first sector is destroyed.
    if let Some(filesystem) = probe_filesystem(dev, 0, total) {
        return Ok(vec![VolumeLocation {
            offset: 0,
            len: total,
            filesystem,
            source: LocationSource::VolumeImage,
        }]);
    }

    // Search the first 256 MiB on sector boundaries for a boot record.
    let sector = dev.sector_size().max(512) as u64;
    let limit = (256u64 << 20).min(total);
    let mut at = sector;
    while at + 512 <= limit {
        if dev.read_at(at, &mut probe).is_ok() {
            if let Some(filesystem) = identify_boot_sector(&probe) {
                return Ok(vec![VolumeLocation {
                    offset: at,
                    len: total - at,
                    filesystem,
                    source: LocationSource::SignatureSearch,
                }]);
            }
        }
        at += sector;
    }

    let mut message = "no NTFS, FAT or exFAT boot record at offset 0, in the partition \
                       table, or in the first 256 MiB — signature carving is what is left"
        .to_string();
    for problem in table_problems {
        message.push_str("; ");
        message.push_str(&problem);
    }
    Err(Error::not_found(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::MemDevice;

    const BASIC_DATA: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];

    /// One GPT copy: header in block `lba`, entries from block `entries_lba`.
    fn put_gpt(disk: &mut [u8], lba: u64, entries_lba: u64) {
        let mut table = vec![0u8; 128 * 128];
        table[0..16].copy_from_slice(&BASIC_DATA);
        table[32..40].copy_from_slice(&34u64.to_le_bytes());
        table[40..48].copy_from_slice(&60u64.to_le_bytes());
        for (i, u) in "Дані".encode_utf16().enumerate() {
            table[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let at = entries_lba as usize * 512;
        disk[at..at + table.len()].copy_from_slice(&table);

        let mut hdr = vec![0u8; 92];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&lba.to_le_bytes());
        hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&crc32(&table).to_le_bytes());
        let crc = crc32(&hdr);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        let at = lba as usize * 512;
        disk[at..at + 92].copy_from_slice(&hdr);
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn guid_is_printed_mixed_endian() {
        assert_eq!(
            guid_to_string(&BASIC_DATA),
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
        );
    }

    #[test]
    fn reads_the_primary_gpt() {
        let mut disk = vec![0u8; 64 * 512];
        put_gpt(&mut disk, 1, 2);
        let gpt = read_gpt(&mut MemDevice::new(disk)).unwrap();
        assert!(gpt.primary_damage.is_none());
        assert_eq!(gpt.partitions.len(), 1);
        let p = &gpt.partitions[0];
        assert_eq!(
            (p.kind, p.offset, p.len),
            (GptKind::BasicData, 34 * 512, 27 * 512)
        );
        assert_eq!(p.name, "Дані");
    }

    #[test]
    fn falls_back_to_the_backup_gpt_and_says_so() {
        let mut disk = vec![0u8; 64 * 512];
        put_gpt(&mut disk, 1, 2);
        put_gpt(&mut disk, 63, 30);
        disk[512 + 40] ^= 0xFF; // corrupt the primary header
        let gpt = read_gpt(&mut MemDevice::new(disk)).unwrap();
        assert!(gpt.primary_damage.unwrap().contains("checksum"));
        assert_eq!(gpt.partitions[0].offset, 34 * 512);
    }

    #[test]
    fn a_disk_without_gpt_is_not_found_rather_than_damaged() {
        let err = read_gpt(&mut MemDevice::new(vec![0u8; 64 * 512])).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)));
    }

    #[test]
    fn both_gpt_copies_damaged_is_reported() {
        let mut disk = vec![0u8; 64 * 512];
        put_gpt(&mut disk, 1, 2);
        disk[2 * 512] ^= 0xFF; // corrupt the entry array
        let err = read_gpt(&mut MemDevice::new(disk)).unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)));
        assert!(err.to_string().contains("entry array"));
    }

    #[test]
    fn an_empty_disk_is_not_found() {
        let err = locate_volumes(&mut MemDevice::new(vec![0u8; 8192])).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)));
        let err = locate_volumes(&mut MemDevice::new(Vec::new())).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)));
    }
}
