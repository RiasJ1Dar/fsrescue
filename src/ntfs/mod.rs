//! NTFS on-disk structures — exactly as much as it takes to lift a damaged
//! volume.
//!
//! The usual three layers: the boot record says where the MFT is; each MFT
//! record describes one file; the record's attributes hold the name, the
//! parent directory, and either the data itself or a runlist saying where it
//! is.

pub mod lznt1;
pub mod record;
mod volume;

pub use volume::NtfsVolume;

use std::path::Path;

use crate::device::{BlockDevice, u16_at, u64_at};
use crate::error::{Error, Result};
use crate::files::BootSource;

/// Largest cluster NTFS allows (2 MiB).
const MAX_CLUSTER: u64 = 2 << 20;
/// Largest plausible MFT or index record (real ones are 1 or 4 KiB).
const MAX_RECORD: u64 = 64 << 10;

/// The `$Boot` record at the start of an NTFS volume.
#[derive(Debug, Clone)]
pub struct NtfsBoot {
    /// Bytes per sector.
    pub bytes_per_sector: u32,
    /// Sectors per cluster.
    pub sectors_per_cluster: u32,
    /// Cluster size in bytes.
    pub cluster_size: u32,
    /// Volume size in sectors.
    pub total_sectors: u64,
    /// First cluster of `$MFT`.
    pub mft_lcn: u64,
    /// First cluster of `$MFTMirr`.
    pub mft_mirror_lcn: u64,
    /// MFT record size in bytes.
    pub mft_record_size: u32,
    /// Index record size in bytes (0 when the boot record's code is implausible).
    pub index_record_size: u32,
    /// Volume serial number.
    pub volume_serial: u64,
}

impl NtfsBoot {
    /// Parse a boot sector, rejecting anything that does not look like NTFS.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 512 {
            return Err(bad("boot sector buffer shorter than 512 bytes"));
        }
        if &buf[3..11] != b"NTFS    " {
            return Err(bad(
                "no NTFS signature at offset 3 — not an NTFS volume, or the boot sector is destroyed",
            ));
        }

        let bytes_per_sector = u16_at(buf, 0x0B) as u32;
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(bad(format!("implausible sector size {bytes_per_sector}")));
        }

        // A value of 0x80 or more encodes 2^(256 - value) sectors per cluster.
        let raw_spc = buf[0x0D] as u32;
        let sectors_per_cluster = if raw_spc >= 0x80 {
            let shift = 256 - raw_spc;
            if shift > 20 {
                return Err(bad(format!(
                    "implausible sectors per cluster code {raw_spc:#04x}"
                )));
            }
            1u32 << shift
        } else {
            raw_spc
        };
        if sectors_per_cluster == 0 {
            return Err(bad("zero sectors per cluster"));
        }
        let cluster_size = bytes_per_sector as u64 * sectors_per_cluster as u64;
        if cluster_size > MAX_CLUSTER {
            return Err(bad(format!("implausible cluster size {cluster_size}")));
        }

        // Likewise a negative size means a power of two in bytes.
        let decode_size = |raw: u8| -> Option<u64> {
            let signed = raw as i8;
            let size = if signed < 0 {
                let shift = signed.unsigned_abs() as u32;
                if shift >= 32 {
                    return None;
                }
                1u64 << shift
            } else {
                signed as u64 * cluster_size
            };
            (size > 0 && size <= MAX_RECORD).then_some(size)
        };

        let mft_record_size = decode_size(buf[0x40])
            .filter(|size| size % bytes_per_sector as u64 == 0)
            .ok_or_else(|| {
                bad(format!(
                    "implausible MFT record size code {:#04x}",
                    buf[0x40]
                ))
            })?;
        // Index records are not used by this crate; an odd code is not worth
        // rejecting an otherwise good volume over, so it is reported as 0.
        let index_record_size = decode_size(buf[0x44]).unwrap_or(0);

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size: cluster_size as u32,
            total_sectors: u64_at(buf, 0x28),
            mft_lcn: u64_at(buf, 0x30),
            mft_mirror_lcn: u64_at(buf, 0x38),
            mft_record_size: mft_record_size as u32,
            index_record_size: index_record_size as u32,
            volume_serial: u64_at(buf, 0x48),
        })
    }

    /// Byte offset of the first MFT record (saturates on a corrupt value).
    pub fn mft_offset(&self) -> u64 {
        self.mft_lcn.saturating_mul(self.cluster_size as u64)
    }

    /// Byte offset of the MFT mirror — the fallback when `$MFT` itself does
    /// not read.
    pub fn mft_mirror_offset(&self) -> u64 {
        self.mft_mirror_lcn.saturating_mul(self.cluster_size as u64)
    }

    /// Volume size in bytes according to the boot record.
    pub fn volume_size(&self) -> u64 {
        self.total_sectors
            .saturating_mul(self.bytes_per_sector as u64)
    }
}

fn bad(msg: impl Into<String>) -> Error {
    Error::corrupt(msg)
}

/// Read the boot record, or the backup copy in the last sector of the volume
/// when the primary is damaged.
///
/// NTFS keeps that copy for exactly this case, and a volume that turned "RAW"
/// very often has only its first sector damaged.
pub fn read_boot<D: BlockDevice>(dev: &mut D) -> Result<(NtfsBoot, BootSource)> {
    let mut buf = vec![0u8; 512];
    let primary = match dev.read_at(0, &mut buf) {
        Ok(()) => match NtfsBoot::parse(&buf) {
            Ok(boot) => return Ok((boot, BootSource::Primary)),
            Err(e) => e.to_string(),
        },
        Err(e) => format!("unreadable: {e}"),
    };

    // The backup lives in the last sector of the partition.
    let len = dev.len();
    if len >= 1024 {
        for candidate in [len - 512, len - 1024] {
            if dev.read_at(candidate, &mut buf).is_ok() {
                if let Ok(boot) = NtfsBoot::parse(&buf) {
                    return Ok((boot, BootSource::Backup { offset: candidate }));
                }
            }
        }
    }

    Err(Error::not_found(format!(
        "no usable NTFS boot sector (primary: {primary}; no valid backup at the end of the volume)"
    )))
}

/// A 64-bit MFT reference: 48 bits of record number, 16 bits of sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MftRef(pub u64);

impl MftRef {
    /// Record number.
    pub fn number(&self) -> u64 {
        self.0 & 0x0000_FFFF_FFFF_FFFF
    }

    /// Sequence number.
    pub fn sequence(&self) -> u16 {
        (self.0 >> 48) as u16
    }
}

/// Record number of `$MFT`.
pub const MFT_RECORD_MFT: u64 = 0;
/// Record number of the root directory.
pub const MFT_RECORD_ROOT: u64 = 5;
/// Records below this number are NTFS metadata files (`$MFT`, `$LogFile`, ...).
pub const FIRST_USER_RECORD: u64 = 16;

/// Whether an entry is an NTFS metadata file rather than user data.
///
/// The record number is not enough: `$Extend\$RmMetadata\$TxfLog\...` have
/// numbers above 16 yet belong to the file system. So anything whose first
/// path component starts with `$` also counts — in the root of a volume only
/// NTFS uses such names.
pub fn is_ntfs_metadata(record_number: u64, path: &Path) -> bool {
    record_number < FIRST_USER_RECORD
        || path
            .components()
            .next()
            .is_some_and(|c| c.as_os_str().to_string_lossy().starts_with('$'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_boot() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        b[0x0D] = 8; // 4 KiB clusters
        b[0x28..0x30].copy_from_slice(&30_310_399u64.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&786_432u64.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        b[0x40] = 0xF6; // -10 => 1024-byte records
        b[0x44] = 0x01;
        b[510] = 0x55;
        b[511] = 0xAA;
        b
    }

    #[test]
    fn parses_a_normal_boot_record() {
        let boot = NtfsBoot::parse(&synthetic_boot()).unwrap();
        assert_eq!(boot.cluster_size, 4096);
        assert_eq!(boot.mft_record_size, 1024);
        assert_eq!(boot.mft_offset(), 786_432 * 4096);
    }

    #[test]
    fn rejects_a_non_ntfs_sector() {
        let mut b = synthetic_boot();
        b[3..11].copy_from_slice(b"MSDOS5.0");
        assert!(NtfsBoot::parse(&b).is_err());
    }

    #[test]
    fn rejects_overflowing_size_codes_without_panicking() {
        for spc in [0x80u8, 0x81, 0xFF, 0x00] {
            for rec in [0x80u8, 0x81, 0xE0, 0x7F, 0x00] {
                let mut b = synthetic_boot();
                b[0x0D] = spc;
                b[0x40] = rec;
                b[0x44] = rec;
                // Must not panic; most of these are rejected.
                let parsed = NtfsBoot::parse(&b);
                if let Ok(boot) = parsed {
                    assert!(boot.mft_record_size as u64 <= MAX_RECORD);
                }
            }
        }
        let mut b = synthetic_boot();
        b[0x30..0x38].copy_from_slice(&u64::MAX.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        let boot = NtfsBoot::parse(&b).unwrap();
        assert_eq!(boot.mft_offset(), u64::MAX);
        assert_eq!(boot.volume_size(), u64::MAX);
    }

    #[test]
    fn mft_reference_splits_into_number_and_sequence() {
        let r = MftRef(0x0001_0000_0000_0005);
        assert_eq!(r.number(), 5);
        assert_eq!(r.sequence(), 1);
    }

    #[test]
    fn metadata_is_recognised_by_number_and_by_path() {
        assert!(is_ntfs_metadata(0, Path::new("$MFT")));
        assert!(is_ntfs_metadata(
            40,
            Path::new(r"$Extend\$RmMetadata\$TxfLog\$TxfLogContainer00000000000000000001")
        ));
        assert!(!is_ntfs_metadata(40, Path::new(r"all\scripts\trace.log")));
        // `$` inside the path rather than at the root is an ordinary user file.
        assert!(!is_ntfs_metadata(40, Path::new(r"reports\$draft.docx")));
    }
}
