//! Read-only FAT12/16/32, exFAT and NTFS parsing for **data recovery**.
//!
//! `fsrescue` reads a volume from any [`BlockDevice`] — a disk image, a raw
//! device handle you wrap yourself, a partition inside either — and is built
//! for media that are failing or have been messed with:
//!
//! - **Unreadable sectors are holes, not errors.** A bad cluster inside a
//!   file comes back as zeros, and [`FileReader::damaged_ranges`] says
//!   exactly where. Bad directory clusters and MFT records are counted in
//!   [`ScanResult`], and the scan goes on.
//! - **Deleted files are listed and read.** FAT entries marked `0xE5`, exFAT
//!   entry sets with the in-use bit cleared, NTFS MFT records no longer in
//!   use — all show up with [`FileEntry::in_use`] `== false`.
//! - **Damaged metadata has fallbacks.** Backup boot sectors (NTFS at the end
//!   of the volume, FAT32 sector 6, exFAT sector 12), the second FAT copy,
//!   `$MFTMirr`, a signature sweep for MFT records when `$MFT` is gone, a
//!   cluster sweep for orphaned FAT/exFAT directories after a quick format,
//!   and the backup GPT.
//! - **NTFS data is resolved fully**: runlists, sparse runs, initialised
//!   size, and LZNT1-compressed streams.
//! - **Nothing is ever written** to the device, and corrupt input does not
//!   panic.
//!
//! One API covers all three file systems: [`Volume::open`] →
//! [`Volume::scan`] → [`Volume::file_reader`] / [`Volume::read_file`].
//!
//! # Example
//!
//! List deleted files on a volume image and read them back:
//!
//! ```
//! use fsrescue::{MemDevice, ScanMode, Volume};
//!
//! # fn set12(fat: &mut [u8], i: usize, v: u16) {
//! #     let at = i * 3 / 2;
//! #     let mut pair = u16::from_le_bytes([fat[at], fat[at + 1]]);
//! #     pair = if i % 2 == 0 { (pair & 0xF000) | v } else { (pair & 0x000F) | (v << 4) };
//! #     fat[at..at + 2].copy_from_slice(&pair.to_le_bytes());
//! # }
//! # fn tiny_fat12() -> Vec<u8> {
//! #     // 64 sectors: boot, 2 FATs, a one-sector root directory, 60 clusters.
//! #     let mut img = vec![0u8; 64 * 512];
//! #     img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
//! #     img[3..11].copy_from_slice(b"MSDOS5.0");
//! #     img[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
//! #     img[0x0D] = 1;
//! #     img[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes());
//! #     img[0x10] = 2;
//! #     img[0x11..0x13].copy_from_slice(&16u16.to_le_bytes());
//! #     img[0x13..0x15].copy_from_slice(&64u16.to_le_bytes());
//! #     img[0x15] = 0xF8;
//! #     img[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
//! #     img[510] = 0x55;
//! #     img[511] = 0xAA;
//! #     for fat in [512, 1024] {
//! #         set12(&mut img[fat..fat + 512], 0, 0xFF8);
//! #         set12(&mut img[fat..fat + 512], 1, 0xFFF);
//! #         set12(&mut img[fat..fat + 512], 2, 0xFFF);
//! #     }
//! #     let root = 1536;
//! #     img[root..root + 11].copy_from_slice(b"LIVE    TXT");
//! #     img[root + 11] = 0x20;
//! #     img[root + 26..root + 28].copy_from_slice(&2u16.to_le_bytes());
//! #     img[root + 28..root + 32].copy_from_slice(&5u32.to_le_bytes());
//! #     img[root + 32..root + 43].copy_from_slice(b"\xE5ONE    TXT");
//! #     img[root + 43] = 0x20;
//! #     img[root + 58..root + 60].copy_from_slice(&3u16.to_le_bytes());
//! #     img[root + 60..root + 64].copy_from_slice(&11u32.to_le_bytes());
//! #     img[2048..2053].copy_from_slice(b"alive");
//! #     img[2560..2571].copy_from_slice(b"still here!");
//! #     img
//! # }
//! # let image = tiny_fat12();
//! // With a real image: `let dev = fsrescue::FileDevice::open("disk.img")?;`
//! let dev = MemDevice::new(image);
//! let mut volume = Volume::open(dev)?;
//! let scan = volume.scan(ScanMode::Normal)?;
//!
//! for entry in scan.deleted_files() {
//!     let data = volume.read_file(entry)?;
//!     println!(
//!         "{}: {} bytes, {} unreadable{}",
//!         entry.name,
//!         data.bytes.len(),
//!         data.lost_bytes,
//!         entry.note().map(|n| format!(" ({n})")).unwrap_or_default(),
//!     );
//!     # assert_eq!(entry.name, "_ONE.TXT");
//!     # assert_eq!(data.bytes, b"still here!");
//! }
//! # assert_eq!(scan.deleted_files().count(), 1);
//! # Ok::<(), fsrescue::Error>(())
//! ```
//!
//! For a whole-disk image (MBR or GPT) use [`Volume::open_disk`], or
//! [`locate_volumes`] to see every volume on it.
//!
//! # What is not here
//!
//! Opening raw physical disks is platform code and is left to the caller:
//! implement [`BlockDevice`] for your handle and wrap it in
//! [`AlignedDevice`] if it only accepts sector-aligned reads. The
//! [flashrec](https://github.com/RiasJ1Dar/flashrec) application, which this
//! crate was extracted from, has Windows raw-disk access and a
//! bad-sector-aware imager built on top of it.
//!
//! # Features
//!
//! - `carve` — signature carving (the `fsrescue::carve` module) for when no
//!   file system metadata survived at all. Off by default.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod cluster;
mod device;
mod error;
mod files;
mod read;
mod volume;

#[cfg(feature = "carve")]
pub mod carve;
pub mod exfat;
pub mod fat;
pub mod ntfs;
pub mod partition;
pub mod time;

pub use device::{AlignedDevice, BlockDevice, FileDevice, IoDevice, MemDevice, SubDevice};
pub use error::{Error, Result};
pub use files::{
    BootSource, Caveat, DataAttribute, DataRun, FileEntry, FileFilter, Filesystem, LOOP_DIR,
    ORPHAN_DIR, ScanMethod, ScanMode, ScanProgress, ScanResult, Timestamps, sanitize_component,
};
pub use partition::{LocationSource, VolumeLocation, locate_volumes};
pub use read::{FileData, FileReader};
pub use volume::Volume;
