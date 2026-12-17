//! Shared by FAT and exFAT: the FAT table, cluster chains, and assembling the
//! found entries into a directory tree.
//!
//! Both file systems split the data area into clusters numbered from 2 and
//! keep a table holding, for each cluster, the next one. They differ in their
//! directory entries; [`crate::fat`] and [`crate::exfat`] parse those and hand
//! over the same [`Found`] records.

use std::collections::{HashMap, HashSet};

use crate::device::BlockDevice;
use crate::files::{Caveat, DataAttribute, DataRun, FileEntry, Timestamps};

/// Normalised table value: free cluster.
pub(crate) const FREE: u32 = 0;
/// End of chain.
pub(crate) const END: u32 = u32::MAX;
/// Cluster marked bad.
pub(crate) const BAD: u32 = u32::MAX - 1;

/// Id of the root in [`FileEntry::parent_number`]. Zero can never be the
/// offset of a directory entry: the boot sector is there.
pub(crate) const ROOT_ID: u64 = 0;
/// Parent directory entirely unknown — the path starts with the orphan marker.
const LOST_ID: u64 = u64::MAX;
/// Marks ids of directories rebuilt from a cluster alone, without their own entry.
const SYNTHETIC_BIT: u64 = 1 << 62;

/// Layout of the data area.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Geometry {
    /// Offset of cluster 2 from the start of the volume.
    pub heap_offset: u64,
    pub cluster_size: u64,
    pub cluster_count: u32,
}

impl Geometry {
    pub fn is_valid(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster as u64) < self.cluster_count as u64 + 2
    }

    /// Byte offset of `cluster`; callers pass clusters `>= 2`.
    pub fn offset(&self, cluster: u32) -> u64 {
        self.heap_offset
            .saturating_add((cluster as u64).saturating_sub(2) * self.cluster_size)
    }

    /// How many clusters `bytes` occupy.
    pub fn clusters_for(&self, bytes: u64) -> u64 {
        bytes.div_ceil(self.cluster_size)
    }

    /// Clamp the cluster count to what fits on the device. Clusters past the
    /// end are unreadable anyway, and a corrupt boot sector must not make a
    /// sweep loop over billions of them.
    pub fn clamp_to(&mut self, device_len: u64) {
        let fits = device_len.saturating_sub(self.heap_offset) / self.cluster_size;
        self.cluster_count = self.cluster_count.min(fits.min(u32::MAX as u64 - 2) as u32);
    }

    /// Every cluster number of the data area.
    pub fn clusters(&self) -> impl Iterator<Item = u32> {
        2..(self.cluster_count as u64 + 2).min(u32::MAX as u64) as u32
    }
}

/// The FAT, already converted to 32-bit values with [`FREE`], [`END`], [`BAD`].
pub(crate) struct FatTable {
    entries: Vec<u32>,
    /// Table bytes that could not be read from any copy.
    pub unreadable_bytes: u64,
}

/// A cluster chain and whether it reached the wanted length or its end.
pub(crate) struct Chain {
    pub clusters: Vec<u32>,
    pub complete: bool,
}

impl FatTable {
    /// Read the table in chunks: what does not read from the first copy is
    /// taken from the second; what is in neither stays zero and is counted.
    pub fn load<D: BlockDevice>(
        dev: &mut D,
        copies: &[u64],
        bytes: u64,
        decode: impl Fn(&[u8]) -> Vec<u32>,
    ) -> Self {
        const CHUNK: u64 = 64 << 10;
        let mut raw = vec![0u8; bytes as usize];
        let mut unreadable_bytes = 0u64;
        let mut at = 0u64;
        while at < bytes {
            let n = CHUNK.min(bytes - at) as usize;
            let slot = &mut raw[at as usize..at as usize + n];
            let ok = copies.iter().any(|&base| {
                base.checked_add(at)
                    .is_some_and(|offset| dev.read_at(offset, slot).is_ok())
            });
            if !ok {
                slot.fill(0);
                unreadable_bytes += n as u64;
            }
            at += n as u64;
        }
        Self {
            entries: decode(&raw),
            unreadable_bytes,
        }
    }

    #[cfg(test)]
    pub fn from_entries(entries: Vec<u32>) -> Self {
        Self {
            entries,
            unreadable_bytes: 0,
        }
    }

    pub fn get(&self, cluster: u32) -> u32 {
        self.entries.get(cluster as usize).copied().unwrap_or(BAD)
    }

    /// Follow the chain from `start`, but no further than `limit` clusters.
    ///
    /// `complete` means `limit` clusters were collected or the chain ended
    /// with an end marker. A free, bad or impossible cluster mid-chain is a
    /// break.
    pub fn chain(&self, geo: &Geometry, start: u32, limit: u64) -> Chain {
        // No real chain is longer than the volume; a looped one must stop.
        let limit = limit.min(geo.cluster_count as u64).max(1);
        let mut clusters = Vec::new();
        let mut current = start;
        loop {
            if !geo.is_valid(current) {
                return Chain {
                    clusters,
                    complete: false,
                };
            }
            clusters.push(current);
            if clusters.len() as u64 >= limit {
                return Chain {
                    clusters,
                    complete: true,
                };
            }
            match self.get(current) {
                END => {
                    return Chain {
                        clusters,
                        complete: true,
                    };
                }
                FREE | BAD => {
                    return Chain {
                        clusters,
                        complete: false,
                    };
                }
                next => current = next,
            }
        }
    }
}

/// Compress a cluster list into a runlist: neighbouring clusters form one run.
pub(crate) fn runs_from_clusters(clusters: &[u32]) -> Vec<DataRun> {
    let mut runs: Vec<DataRun> = Vec::new();
    for &c in clusters {
        if let Some(last) = runs.last_mut() {
            if last.lcn == Some(c as i64 - last.length_clusters as i64) {
                last.length_clusters += 1;
                continue;
            }
        }
        runs.push(DataRun {
            lcn: Some(c as i64),
            length_clusters: 1,
        });
    }
    runs
}

/// One run of `count` consecutive clusters from `first`.
pub(crate) fn contiguous_runs(first: u32, count: u64) -> Vec<DataRun> {
    if count == 0 {
        return Vec::new();
    }
    vec![DataRun {
        lcn: Some(first as i64),
        length_clusters: count,
    }]
}

/// Content description for [`FileEntry::data`]. `valid` is how many bytes
/// were actually written; the rest of the file is zeros by definition.
pub(crate) fn data_attribute(
    size: u64,
    valid: u64,
    runs: Vec<DataRun>,
    cluster_size: u64,
) -> DataAttribute {
    let allocated = runs
        .iter()
        .map(|r| r.length_clusters)
        .sum::<u64>()
        .saturating_mul(cluster_size);
    DataAttribute::NonResident {
        real_size: size,
        allocated_size: allocated,
        initialized_size: valid.min(size),
        runs,
        flags: 0,
        compression_unit: 0,
    }
}

/// A directory entry already parsed by its file system.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    /// Byte offset of the entry from the volume start — a stable, unique id.
    pub id: u64,
    /// First cluster of the directory holding the entry, or 0 for the root.
    /// During a cluster sweep it may be any cluster of the directory; `owner`
    /// maps it back.
    pub container: u32,
    pub name: String,
    pub is_dir: bool,
    pub deleted: bool,
    pub size: u64,
    pub first_cluster: u32,
    pub data: Option<DataAttribute>,
    pub timestamps: Option<Timestamps>,
    pub caveat: Option<Caveat>,
}

/// Turn found entries into [`FileEntry`] values linked to their parents.
///
/// `owner` says which directory (by first cluster) a cluster holding an
/// entry belongs to. `dotdot` holds the parents known from `..` entries for
/// directories whose own entry is lost.
pub(crate) fn assemble(
    found: Vec<Found>,
    owner: &dyn Fn(u32) -> Option<u32>,
    dotdot: &HashMap<u32, u32>,
) -> Vec<FileEntry> {
    // Directory by first cluster; a live entry outweighs a deleted one.
    let mut dir_ids: HashMap<u32, (u64, bool)> = HashMap::new();
    for f in found.iter().filter(|f| f.is_dir && f.first_cluster >= 2) {
        let live = !f.deleted;
        match dir_ids.get(&f.first_cluster) {
            Some(&(_, existing_live)) if existing_live || !live => {}
            _ => {
                dir_ids.insert(f.first_cluster, (f.id, live));
            }
        }
    }

    let container_of = |raw: u32| -> u32 {
        if raw == 0 {
            0
        } else {
            owner(raw).unwrap_or(raw)
        }
    };

    // Directories whose content was found but not their own entry: rebuild them.
    let mut synthetic: Vec<u32> = Vec::new();
    let mut synthetic_set: HashSet<u32> = HashSet::new();
    for f in &found {
        let c = container_of(f.container);
        if c != 0 && !dir_ids.contains_key(&c) && synthetic_set.insert(c) {
            synthetic.push(c);
        }
    }
    let mut i = 0;
    while i < synthetic.len() {
        if let Some(&p) = dotdot.get(&synthetic[i]) {
            if p != 0 && !dir_ids.contains_key(&p) && synthetic_set.insert(p) {
                synthetic.push(p);
            }
        }
        i += 1;
    }

    let id_of_dir = |c: u32| -> u64 {
        if c == 0 {
            ROOT_ID
        } else if let Some(&(id, _)) = dir_ids.get(&c) {
            id
        } else if synthetic_set.contains(&c) {
            SYNTHETIC_BIT | c as u64
        } else {
            LOST_ID
        }
    };

    // Everything inside a deleted directory is deleted, whatever its entry says.
    let deleted_dirs: HashSet<u64> = found
        .iter()
        .filter(|f| f.is_dir && f.deleted)
        .map(|f| f.id)
        .collect();

    let mut entries: Vec<FileEntry> = found
        .into_iter()
        .map(|f| {
            let parent = id_of_dir(container_of(f.container));
            FileEntry {
                record_number: f.id,
                sequence: 0,
                parent_number: parent,
                name: f.name,
                is_directory: f.is_dir,
                in_use: !f.deleted && !deleted_dirs.contains(&parent),
                size: if f.is_dir { 0 } else { f.size },
                data: f.data,
                timestamps: f.timestamps,
                named_streams: Vec::new(),
                caveat: f.caveat,
            }
        })
        .collect();

    for c in synthetic {
        let parent = match dotdot.get(&c) {
            Some(&p) => id_of_dir(p),
            None => LOST_ID,
        };
        entries.push(FileEntry {
            record_number: SYNTHETIC_BIT | c as u64,
            sequence: 0,
            parent_number: parent,
            name: format!("_dir_cluster_{c}"),
            is_directory: true,
            in_use: true,
            size: 0,
            data: None,
            timestamps: None,
            named_streams: Vec::new(),
            caveat: None,
        });
    }
    entries
}

/// Read a directory by clusters; unreadable ones become zeros (an "end of
/// directory" marker) and set the returned flag.
pub(crate) fn read_clusters<D: BlockDevice>(
    dev: &mut D,
    geo: &Geometry,
    clusters: &[u32],
) -> (Vec<u8>, bool) {
    let cs = geo.cluster_size as usize;
    let mut out = vec![0u8; clusters.len() * cs];
    let mut damaged = false;
    for (i, &c) in clusters.iter().enumerate() {
        let slot = &mut out[i * cs..(i + 1) * cs];
        if dev.read_at(geo.offset(c), slot).is_err() {
            slot.fill(0);
            damaged = true;
        }
    }
    (out, damaged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{BootSource, Filesystem, ScanMethod, ScanResult};

    fn geo() -> Geometry {
        Geometry {
            heap_offset: 0,
            cluster_size: 512,
            cluster_count: 20,
        }
    }

    #[test]
    fn chains_stop_at_the_end_marker_and_report_breaks() {
        let mut t = vec![FREE; 22];
        t[2] = 3;
        t[3] = 7;
        t[7] = END;
        t[10] = 11; // 11 is free — a break
        let fat = FatTable::from_entries(t);
        let c = fat.chain(&geo(), 2, 100);
        assert_eq!(c.clusters, vec![2, 3, 7]);
        assert!(c.complete);
        let broken = fat.chain(&geo(), 10, 100);
        assert_eq!(broken.clusters, vec![10, 11]);
        assert!(!broken.complete);
        // A chain that loops is stopped by the limit.
        let mut looped = vec![FREE; 22];
        looped[4] = 5;
        looped[5] = 4;
        assert_eq!(
            FatTable::from_entries(looped)
                .chain(&geo(), 4, 6)
                .clusters
                .len(),
            6
        );
        // ...and by the cluster count when the limit is absurd.
        let mut looped = vec![FREE; 22];
        looped[4] = 5;
        looped[5] = 4;
        assert_eq!(
            FatTable::from_entries(looped)
                .chain(&geo(), 4, u64::MAX)
                .clusters
                .len(),
            20
        );
    }

    #[test]
    fn neighbouring_clusters_merge_into_one_run() {
        let runs = runs_from_clusters(&[5, 6, 7, 10, 11, 3]);
        let got: Vec<_> = runs.iter().map(|r| (r.lcn, r.length_clusters)).collect();
        assert_eq!(got, vec![(Some(5), 3), (Some(10), 2), (Some(3), 1)]);
    }

    fn found(id: u64, container: u32, name: &str, dir_cluster: Option<u32>) -> Found {
        Found {
            id,
            container,
            name: name.into(),
            is_dir: dir_cluster.is_some(),
            deleted: false,
            size: 10,
            first_cluster: dir_cluster.unwrap_or(0),
            data: None,
            timestamps: None,
            caveat: None,
        }
    }

    #[test]
    fn orphaned_directories_are_recreated_from_their_clusters() {
        let items = vec![
            found(100, 0, "Документи", Some(5)),
            found(200, 5, "лист.txt", None),
            // The directory in cluster 9 lost its entry, but `..` says it lives in 5.
            found(300, 9, "фото.jpg", None),
        ];
        let dotdot = HashMap::from([(9u32, 5u32)]);
        let entries = assemble(items, &|_| None, &dotdot);
        let result = ScanResult {
            filesystem: Filesystem::Fat32,
            boot_source: BootSource::Primary,
            method: ScanMethod::DirectorySweep,
            root: ROOT_ID,
            entries,
            damaged_records: 0,
            nameless_records: 0,
            unreadable_reads: 0,
            cancelled: false,
        };
        let paths = result.paths();
        assert_eq!(
            paths[&200],
            std::path::PathBuf::from("Документи").join("лист.txt")
        );
        assert_eq!(
            paths[&300],
            std::path::PathBuf::from("Документи")
                .join("_dir_cluster_9")
                .join("фото.jpg")
        );
    }

    #[test]
    fn geometry_is_clamped_to_the_device() {
        let mut g = Geometry {
            heap_offset: 1024,
            cluster_size: 512,
            cluster_count: u32::MAX,
        };
        g.clamp_to(1024 + 512 * 10);
        assert_eq!(g.cluster_count, 10);
        assert_eq!(g.clusters().count(), 10);
        g.clamp_to(0);
        assert_eq!(g.cluster_count, 0);
        assert_eq!(g.clusters().count(), 0);
    }
}
