//! One API over the three file systems.

use std::ops::ControlFlow;

use crate::device::{BlockDevice, SubDevice};
use crate::error::{Error, Result};
use crate::exfat::ExFatVolume;
use crate::fat::FatVolume;
use crate::files::{BootSource, FileEntry, Filesystem, ScanMode, ScanProgress, ScanResult};
use crate::ntfs::NtfsVolume;
use crate::partition::{VolumeLocation, locate_volumes, probe_filesystem};
use crate::read::{FileData, FileReader};

/// An opened volume of any supported file system.
///
/// All three file systems produce the same [`ScanResult`] and read content
/// through the same [`FileReader`], so callers rarely need to match on the
/// variant; it is public for file-system-specific details (boot sector
/// fields, FAT health, the exFAT allocation bitmap).
pub enum Volume<D: BlockDevice> {
    /// NTFS.
    Ntfs(NtfsVolume<D>),
    /// FAT12, FAT16 or FAT32.
    Fat(FatVolume<D>),
    /// exFAT.
    ExFat(ExFatVolume<D>),
}

impl<D: BlockDevice> Volume<D> {
    /// Open the volume that starts at byte 0 of `dev`, detecting the file
    /// system from the boot sector or, when that is destroyed, from its
    /// backup copies.
    ///
    /// For a whole-disk image use [`Volume::open_disk`] or
    /// [`locate_volumes`](crate::locate_volumes).
    pub fn open(mut dev: D) -> Result<Self> {
        let len = dev.len();
        let fs = probe_filesystem(&mut dev, 0, len).ok_or_else(|| {
            Error::not_found(
                "no NTFS, FAT or exFAT boot record at offset 0 (neither primary nor backup)",
            )
        })?;
        Self::open_as(dev, fs)
    }

    /// Open the volume at byte 0 of `dev` as file system `fs`.
    pub fn open_as(dev: D, fs: Filesystem) -> Result<Self> {
        Ok(match fs {
            Filesystem::Ntfs => Volume::Ntfs(NtfsVolume::open(dev)?),
            Filesystem::Fat12 | Filesystem::Fat16 | Filesystem::Fat32 => {
                Volume::Fat(FatVolume::open(dev)?)
            }
            Filesystem::ExFat => Volume::ExFat(ExFatVolume::open(dev)?),
        })
    }

    /// File system of the volume.
    pub fn filesystem(&self) -> Filesystem {
        match self {
            Volume::Ntfs(_) => Filesystem::Ntfs,
            Volume::Fat(v) => v.boot().kind,
            Volume::ExFat(_) => Filesystem::ExFat,
        }
    }

    /// Which boot sector copy was used.
    pub fn boot_source(&self) -> BootSource {
        match self {
            Volume::Ntfs(v) => v.boot_source(),
            Volume::Fat(v) => v.boot_source(),
            Volume::ExFat(v) => v.boot_source(),
        }
    }

    /// Size of the underlying device in bytes.
    pub fn len(&self) -> u64 {
        match self {
            Volume::Ntfs(v) => v.len(),
            Volume::Fat(v) => v.len(),
            Volume::ExFat(v) => v.len(),
        }
    }

    /// `true` for an empty device (never the case for an opened volume).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// List every file and directory the volume still knows about, live and
    /// deleted.
    pub fn scan(&mut self, mode: ScanMode) -> Result<ScanResult> {
        self.scan_with_progress(mode, &mut |_| ControlFlow::Continue(()))
    }

    /// [`scan`](Self::scan) with a progress callback. Returning
    /// [`ControlFlow::Break`] stops the scan; the result then has
    /// `cancelled == true` and holds what was found so far.
    pub fn scan_with_progress(
        &mut self,
        mode: ScanMode,
        progress: &mut dyn FnMut(ScanProgress) -> ControlFlow<()>,
    ) -> Result<ScanResult> {
        match self {
            Volume::Ntfs(v) => v.scan(mode, progress),
            Volume::Fat(v) => v.scan(mode, progress),
            Volume::ExFat(v) => v.scan(mode, progress),
        }
    }

    /// Stream the content of `entry`, which must come from a scan of this
    /// volume. Unreadable clusters come out as zeros and are listed in
    /// [`FileReader::damaged_ranges`].
    pub fn file_reader(&mut self, entry: &FileEntry) -> Result<FileReader<'_>> {
        match self {
            Volume::Ntfs(v) => v.file_reader(entry),
            Volume::Fat(v) => v.file_reader(entry),
            Volume::ExFat(v) => v.file_reader(entry),
        }
    }

    /// Read the whole content of `entry` into memory.
    pub fn read_file(&mut self, entry: &FileEntry) -> Result<FileData> {
        match self {
            Volume::Ntfs(v) => v.read_file(entry),
            Volume::Fat(v) => v.read_file(entry),
            Volume::ExFat(v) => v.read_file(entry),
        }
    }
}

impl<D: BlockDevice> Volume<SubDevice<D>> {
    /// Find the volumes on a whole-disk image (or a volume image) and open
    /// the best one: see [`locate_volumes`](crate::locate_volumes) for the
    /// search order. Returns the volume and where it was found.
    pub fn open_disk(mut dev: D) -> Result<(Self, VolumeLocation)> {
        let location = locate_volumes(&mut dev)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::not_found("no volume on the disk"))?;
        let sub = SubDevice::new(dev, location.offset, location.len);
        let volume = Self::open_as(sub, location.filesystem)?;
        Ok((volume, location))
    }
}
