//! What a scan finds, the same for every file system.
//!
//! Each file system ([`crate::ntfs`], [`crate::fat`], [`crate::exfat`]) parses
//! its own structures but returns the same [`ScanResult`]: a flat list of
//! [`FileEntry`] values that point at their parent directories. Paths,
//! filters and content reading work the same from there on.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

/// NTFS attribute flag: the stream is LZNT1-compressed.
pub(crate) const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
/// NTFS attribute flag: the stream is EFS-encrypted.
pub(crate) const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;

/// File system of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Filesystem {
    /// NTFS.
    Ntfs,
    /// FAT12 (fewer than 4085 clusters).
    Fat12,
    /// FAT16 (fewer than 65525 clusters).
    Fat16,
    /// FAT32.
    Fat32,
    /// exFAT.
    ExFat,
}

impl Filesystem {
    /// Conventional name: `NTFS`, `FAT32`, `exFAT`, ...
    pub fn name(&self) -> &'static str {
        match self {
            Filesystem::Ntfs => "NTFS",
            Filesystem::Fat12 => "FAT12",
            Filesystem::Fat16 => "FAT16",
            Filesystem::Fat32 => "FAT32",
            Filesystem::ExFat => "exFAT",
        }
    }

    /// `true` for FAT12, FAT16 and FAT32.
    pub fn is_fat(&self) -> bool {
        matches!(
            self,
            Filesystem::Fat12 | Filesystem::Fat16 | Filesystem::Fat32
        )
    }
}

impl fmt::Display for Filesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which copy of the boot record turned out to be usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSource {
    /// The boot sector at the start of the volume.
    Primary,
    /// The primary copy was unreadable or invalid; this backup was used.
    Backup {
        /// Byte offset of the backup copy inside the volume.
        offset: u64,
    },
}

/// Something the caller should know about a file before trusting its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Caveat {
    /// The cluster chain is gone (a deleted FAT/exFAT file, or a wiped FAT),
    /// so the content was assumed to lie contiguously from the first cluster.
    /// Correct for unfragmented files, garbage for fragmented ones.
    ContiguousGuess,
}

impl Caveat {
    /// Short English explanation.
    pub fn describe(&self) -> &'static str {
        match self {
            Caveat::ContiguousGuess => {
                "no cluster chain: content read contiguously from the first cluster"
            }
        }
    }
}

/// One fragment of a file: `length_clusters` clusters starting at `lcn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRun {
    /// First cluster, or `None` for a sparse run (a hole that reads as zeros).
    pub lcn: Option<i64>,
    /// Length in clusters.
    pub length_clusters: u64,
}

/// Where a file's content lives: inline in the record, or in clusters.
#[derive(Debug, Clone)]
pub enum DataAttribute {
    /// Small NTFS files stored inside the MFT record itself.
    Resident {
        /// The content.
        bytes: Vec<u8>,
    },
    /// Content stored in clusters described by a runlist.
    NonResident {
        /// Logical file size.
        real_size: u64,
        /// Bytes allocated on disk.
        allocated_size: u64,
        /// Bytes actually written; everything after reads as zeros.
        initialized_size: u64,
        /// Cluster runs, in the numbering of the file system that found the file.
        runs: Vec<DataRun>,
        /// NTFS attribute flags (compressed, encrypted, sparse). Zero for FAT/exFAT.
        flags: u16,
        /// log2 of clusters per compression unit; 0 when not compressed.
        compression_unit: u8,
    },
}

impl DataAttribute {
    /// Logical size of the content.
    pub fn size(&self) -> u64 {
        match self {
            DataAttribute::Resident { bytes } => bytes.len() as u64,
            DataAttribute::NonResident { real_size, .. } => *real_size,
        }
    }

    /// Why the content cannot be decoded, if it cannot: EFS encryption, or
    /// NTFS compression with a non-standard unit. Reading such a stream
    /// returns [`Error::Unsupported`](crate::Error::Unsupported) rather than
    /// garbage.
    pub fn unsupported_encoding(&self) -> Option<&'static str> {
        match self {
            DataAttribute::NonResident {
                flags,
                compression_unit,
                ..
            } => {
                if flags & ATTR_FLAG_ENCRYPTED != 0 {
                    Some("EFS-encrypted stream")
                } else if flags & ATTR_FLAG_COMPRESSED != 0 && *compression_unit != 4 {
                    Some("NTFS-compressed stream with a non-standard compression unit")
                } else {
                    None
                }
            }
            DataAttribute::Resident { .. } => None,
        }
    }

    /// Whether the stream is LZNT1-compressed and has to be decompressed.
    pub fn is_compressed(&self) -> bool {
        matches!(self, DataAttribute::NonResident { flags, .. } if flags & ATTR_FLAG_COMPRESSED != 0)
    }
}

/// File times as Windows FILETIME values (0 = unknown).
///
/// See [`crate::time::format_filetime`] to print them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamps {
    /// Creation time.
    pub created: u64,
    /// Last content modification.
    pub modified: u64,
    /// Last metadata change (NTFS); equals `modified` on FAT/exFAT.
    pub mft_changed: u64,
    /// Last access.
    pub accessed: u64,
}

/// One file or directory found by a scan.
///
/// `record_number` is a stable id within one scan: the MFT record number for
/// NTFS, the byte offset of the directory entry for FAT and exFAT.
/// `parent_number` points at the containing directory; the volume root is
/// [`ScanResult::root`].
#[derive(Debug, Clone)]
pub struct FileEntry {
    /// Stable id within one scan.
    pub record_number: u64,
    /// NTFS sequence number (0 on FAT/exFAT).
    pub sequence: u16,
    /// Id of the containing directory.
    pub parent_number: u64,
    /// Name as stored on disk (UTF-16 decoded lossily). Not sanitised: use
    /// [`ScanResult::paths`] or [`sanitize_component`] before touching a file system.
    pub name: String,
    /// Directory rather than file.
    pub is_directory: bool,
    /// `false` for a deleted file whose entry has not been reused yet.
    pub in_use: bool,
    /// Logical size in bytes (0 for directories).
    pub size: u64,
    /// Where the content lives; `None` for directories.
    pub data: Option<DataAttribute>,
    /// File times, when the entry has them.
    pub timestamps: Option<Timestamps>,
    /// Names of NTFS alternate data streams (not read by this crate).
    pub named_streams: Vec<String>,
    /// Something to show next to the file, e.g. that its location is a guess.
    pub caveat: Option<Caveat>,
}

impl FileEntry {
    /// `true` for a deleted file or directory.
    pub fn is_deleted(&self) -> bool {
        !self.in_use
    }

    /// Why the file will not come back whole, or what is worth knowing about
    /// it, in English.
    pub fn note(&self) -> Option<&'static str> {
        self.data
            .as_ref()
            .and_then(|d| d.unsupported_encoding())
            .or(self.caveat.map(|c| c.describe()))
    }
}

/// How the entries were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMethod {
    /// NTFS: following the `$DATA` runlist of `$MFT` — the healthy-volume path.
    MftRunlist,
    /// NTFS: sweeping the whole volume for `FILE` record signatures.
    SignatureSweep,
    /// FAT/exFAT: walking the directory tree from the root.
    DirectoryTree,
    /// FAT/exFAT: walking the tree and sweeping every cluster for directories
    /// no longer reachable from the root.
    DirectorySweep,
}

/// How hard to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanMode {
    /// NTFS: follow `$MFT` (falls back to a signature sweep if `$MFT` is
    /// unusable). FAT/exFAT: walk the directory tree.
    #[default]
    Normal,
    /// NTFS: always sweep the whole volume for MFT records. FAT/exFAT: also
    /// sweep every cluster for orphaned directories (after a quick format or
    /// a destroyed root). Slow: reads the whole volume.
    Deep,
}

/// What a scan found and what it could not make sense of.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// File system of the volume.
    pub filesystem: Filesystem,
    /// Which boot record copy was used.
    pub boot_source: BootSource,
    /// How the entries were found.
    pub method: ScanMethod,
    /// Id of the root directory, where path building stops.
    pub root: u64,
    /// Everything found, live and deleted, files and directories.
    pub entries: Vec<FileEntry>,
    /// Records that could not be parsed (MFT record, directory, exFAT entry set).
    pub damaged_records: u64,
    /// Parsed records without a usable name.
    pub nameless_records: u64,
    /// Reads that failed during the scan itself (not counting file content).
    pub unreadable_reads: u64,
    /// The progress callback asked to stop before the scan finished.
    pub cancelled: bool,
}

/// Synthetic path component for an entry whose parent is unknown.
pub const ORPHAN_DIR: &str = "_orphaned";
/// Synthetic path component used when parent links form a loop.
pub const LOOP_DIR: &str = "_dir_loop";

impl ScanResult {
    /// Files only (no directories), live and deleted.
    pub fn files(&self) -> impl Iterator<Item = &FileEntry> {
        self.entries.iter().filter(|e| !e.is_directory)
    }

    /// Deleted files only.
    pub fn deleted_files(&self) -> impl Iterator<Item = &FileEntry> {
        self.files().filter(|e| !e.in_use)
    }

    /// Whether this is a file system metadata file rather than user data.
    /// Only NTFS has such files; FAT and exFAT metadata are not files.
    pub fn is_metadata(&self, entry: &FileEntry, path: &Path) -> bool {
        self.filesystem == Filesystem::Ntfs
            && crate::ntfs::is_ntfs_metadata(entry.record_number, path)
    }

    /// Rebuild a relative path for every entry by following parent links.
    ///
    /// Every component is passed through [`sanitize_component`], so the
    /// result is safe to join onto a destination directory. Entries whose
    /// parent is missing land under [`ORPHAN_DIR`]; parent loops (possible in
    /// corrupt structures) end in [`LOOP_DIR`].
    pub fn paths(&self) -> HashMap<u64, PathBuf> {
        let by_number: HashMap<u64, &FileEntry> =
            self.entries.iter().map(|e| (e.record_number, e)).collect();

        let mut paths: HashMap<u64, PathBuf> = HashMap::new();
        for entry in &self.entries {
            let mut components: Vec<String> = Vec::new();
            let mut current = entry;
            let mut guard = 0;

            loop {
                components.push(sanitize_component(&current.name));
                if current.parent_number == self.root
                    || current.parent_number == current.record_number
                {
                    break;
                }
                guard += 1;
                // Corrupt structures may contain parent loops.
                if guard > 64 {
                    components.push(LOOP_DIR.to_string());
                    break;
                }
                match by_number.get(&current.parent_number) {
                    Some(parent) if parent.is_directory => current = parent,
                    _ => {
                        components.push(ORPHAN_DIR.to_string());
                        break;
                    }
                }
            }

            components.reverse();
            paths.insert(entry.record_number, components.iter().collect());
        }
        paths
    }
}

/// Progress of a scan, passed to the callback of
/// [`Volume::scan_with_progress`](crate::Volume::scan_with_progress).
#[derive(Debug, Clone, Copy)]
pub struct ScanProgress {
    /// Records, directories or clusters looked at so far.
    pub records_examined: u64,
    /// Entries found so far.
    pub entries_found: u64,
    /// Current byte offset in the volume.
    pub offset: u64,
    /// Bytes to go through in total.
    pub total: u64,
}

/// Calls the progress callback and remembers whether it asked to stop.
pub(crate) struct Progress<'a, 'b> {
    f: &'a mut (dyn FnMut(ScanProgress) -> ControlFlow<()> + 'b),
}

impl<'a, 'b> Progress<'a, 'b> {
    pub(crate) fn new(f: &'a mut (dyn FnMut(ScanProgress) -> ControlFlow<()> + 'b)) -> Self {
        Self { f }
    }

    /// Report; `true` means stop.
    pub(crate) fn report(&mut self, p: ScanProgress) -> bool {
        (self.f)(p).is_break()
    }

    /// The last report of a finished scan: there is nothing left to stop, so
    /// the callback's answer does not matter.
    pub(crate) fn finish(&mut self, p: ScanProgress) {
        match (self.f)(p) {
            ControlFlow::Continue(()) | ControlFlow::Break(()) => {}
        }
    }
}

/// A simple entry filter, e.g. for choosing what to recover.
#[derive(Debug, Clone)]
pub struct FileFilter {
    /// Accept deleted files.
    pub include_deleted: bool,
    /// Accept live (not deleted) files.
    pub include_live: bool,
    /// Minimum size in bytes.
    pub min_size: u64,
    /// Maximum size in bytes.
    pub max_size: Option<u64>,
    /// Accept only names ending in one of these extensions (lower case,
    /// without the dot). Empty = any.
    pub extensions: Vec<String>,
    /// Accept only these record numbers. Directories are not affected by
    /// filtering, so paths keep working.
    pub only_records: Option<HashSet<u64>>,
}

impl Default for FileFilter {
    fn default() -> Self {
        Self {
            include_deleted: true,
            include_live: true,
            min_size: 1,
            max_size: None,
            extensions: Vec::new(),
            only_records: None,
        }
    }
}

impl FileFilter {
    /// Whether `entry` passes. Directories never do.
    pub fn accepts(&self, entry: &FileEntry) -> bool {
        if entry.is_directory {
            return false;
        }
        if let Some(only) = &self.only_records {
            if !only.contains(&entry.record_number) {
                return false;
            }
        }
        if (!self.include_deleted && !entry.in_use) || (!self.include_live && entry.in_use) {
            return false;
        }
        if entry.size < self.min_size || self.max_size.is_some_and(|max| entry.size > max) {
            return false;
        }
        if !self.extensions.is_empty() {
            let name = entry.name.to_lowercase();
            if !self
                .extensions
                .iter()
                .any(|ext| name.ends_with(&format!(".{ext}")))
            {
                return false;
            }
        }
        true
    }
}

/// Make one path component safe to create on Windows (and therefore anywhere).
///
/// Forbidden characters and trailing dots/spaces are replaced; a name that
/// would collide with a device name (`CON`, `NUL`, ...) gets a `_` prefix; an
/// empty name becomes `_unnamed`.
pub fn sanitize_component(name: &str) -> String {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    let mut out: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 0x20 => '_',
            c => c,
        })
        .collect();

    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("_unnamed");
    }

    let stem = out.split('.').next().unwrap_or("").to_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        out.insert(0, '_');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(record_number: u64, name: &str, in_use: bool) -> FileEntry {
        FileEntry {
            record_number,
            sequence: 1,
            parent_number: 5,
            name: name.into(),
            is_directory: false,
            in_use,
            size: 1024,
            data: None,
            timestamps: None,
            named_streams: Vec::new(),
            caveat: None,
        }
    }

    #[test]
    fn sanitizes_windows_hostile_names() {
        assert_eq!(sanitize_component("a:b"), "a_b");
        assert_eq!(sanitize_component("report."), "report");
        assert_eq!(sanitize_component("NUL"), "_NUL");
        assert_eq!(sanitize_component("con.txt"), "_con.txt");
        assert_eq!(sanitize_component(""), "_unnamed");
        // No component can climb out of the destination directory.
        assert_eq!(sanitize_component("../x"), ".._x");
        assert_eq!(sanitize_component(".."), "_unnamed");
        assert_eq!(sanitize_component("."), "_unnamed");
        assert_eq!(
            sanitize_component("нормальна назва.jpg"),
            "нормальна назва.jpg"
        );
    }

    #[test]
    fn filters_reject_what_they_should() {
        let entry = entry(100, "photo.jpg", false);

        let mut filter = FileFilter::default();
        assert!(filter.accepts(&entry));

        filter.include_deleted = false;
        assert!(!filter.accepts(&entry));

        filter.include_deleted = true;
        filter.extensions = vec!["png".into()];
        assert!(!filter.accepts(&entry));
        filter.extensions = vec!["jpg".into()];
        assert!(filter.accepts(&entry));

        filter.extensions.clear();
        filter.min_size = 2048;
        assert!(!filter.accepts(&entry));

        filter.min_size = 1;
        filter.only_records = Some(HashSet::from([7]));
        assert!(!filter.accepts(&entry));
        filter.only_records = Some(HashSet::from([100]));
        assert!(filter.accepts(&entry));

        filter.include_live = false;
        assert!(filter.accepts(&entry));
        assert!(!filter.accepts(&super::tests::entry(101, "x.jpg", true)));
    }

    fn result(filesystem: Filesystem, entries: Vec<FileEntry>) -> ScanResult {
        ScanResult {
            filesystem,
            boot_source: BootSource::Primary,
            method: ScanMethod::DirectoryTree,
            root: 5,
            entries,
            damaged_records: 0,
            nameless_records: 0,
            unreadable_reads: 0,
            cancelled: false,
        }
    }

    #[test]
    fn only_ntfs_has_metadata_files() {
        let mft = entry(0, "$MFT", true);
        let ntfs = result(Filesystem::Ntfs, vec![mft.clone()]);
        assert!(ntfs.is_metadata(&mft, Path::new("$MFT")));
        // On FAT a name starting with `$` is an ordinary user file.
        let fat = result(Filesystem::Fat32, vec![mft.clone()]);
        assert!(!fat.is_metadata(&mft, Path::new("$MFT")));
    }

    #[test]
    fn paths_follow_parents_up_to_the_root() {
        let mut dir = entry(10, "Фото", true);
        dir.is_directory = true;
        let mut file = entry(20, "кіт.jpg", true);
        file.parent_number = 10;
        let mut orphan = entry(30, "сирота.txt", true);
        orphan.parent_number = 999;
        let mut hostile = entry(40, "a/b:c", true);
        hostile.parent_number = 10;
        let paths = result(Filesystem::Fat32, vec![dir, file, orphan, hostile]).paths();
        assert_eq!(paths[&20], PathBuf::from("Фото").join("кіт.jpg"));
        assert_eq!(paths[&30], PathBuf::from(ORPHAN_DIR).join("сирота.txt"));
        assert_eq!(paths[&40], PathBuf::from("Фото").join("a_b_c"));
    }

    #[test]
    fn parent_loops_terminate() {
        let mut a = entry(10, "a", true);
        a.is_directory = true;
        a.parent_number = 11;
        let mut b = entry(11, "b", true);
        b.is_directory = true;
        b.parent_number = 10;
        let paths = result(Filesystem::Fat32, vec![a, b]).paths();
        assert!(paths[&10].starts_with(LOOP_DIR));
    }
}
