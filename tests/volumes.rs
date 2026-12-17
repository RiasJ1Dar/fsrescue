//! End-to-end tests on synthetic FAT12, FAT32, exFAT and NTFS images,
//! including bad sectors, destroyed boot sectors and deleted files.

mod common;

use std::collections::HashMap;
use std::io::Read;
use std::ops::{ControlFlow, Range};
use std::path::PathBuf;

use common::*;
use fsrescue::{
    BootSource, Caveat, Error, FileEntry, Filesystem, LocationSource, MemDevice, ScanMethod,
    ScanMode, ScanResult, Volume, locate_volumes,
};

fn by_name<'a>(scan: &'a ScanResult, name: &str) -> &'a FileEntry {
    scan.entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not found in {:?}", names(scan)))
}

fn names(scan: &ScanResult) -> Vec<&str> {
    scan.entries.iter().map(|e| e.name.as_str()).collect()
}

fn span(start: u64, end: u64) -> Range<u64> {
    Range { start, end }
}

#[test]
fn fat12_lists_live_and_deleted_files_with_long_names() {
    let mut vol = Volume::open(MemDevice::new(standard_fat12().img)).unwrap();
    assert_eq!(vol.filesystem(), Filesystem::Fat12);
    assert_eq!(vol.boot_source(), BootSource::Primary);
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(scan.method, ScanMethod::DirectoryTree);
    assert_eq!(scan.damaged_records, 0);

    let paths = scan.paths();
    let letter = by_name(&scan, "лист.txt");
    assert_eq!(
        paths[&letter.record_number],
        PathBuf::from("Документи").join("лист.txt")
    );
    assert!(letter.in_use);
    let data = vol.read_file(letter).unwrap();
    assert_eq!(data.bytes.len(), 600);
    assert!(data.bytes[..512].iter().all(|&b| b == b'L'));
    assert!(data.bytes[512..].iter().all(|&b| b == b'M'));
    assert_eq!(data.lost_bytes, 0);

    assert_eq!(
        vol.read_file(by_name(&scan, "LIVE.TXT")).unwrap().bytes,
        b"alive"
    );

    let deleted: Vec<&str> = scan.deleted_files().map(|e| e.name.as_str()).collect();
    assert_eq!(deleted, vec!["_ONE.TXT", "_LASH.TXT"]);
    let one = by_name(&scan, "_ONE.TXT");
    assert_eq!(one.caveat, Some(Caveat::ContiguousGuess));
    assert!(one.note().is_some());
    assert_eq!(vol.read_file(one).unwrap().bytes, b"still here!");
}

#[test]
fn fat_deleted_file_whose_cluster_was_reused_is_reported_lost() {
    let mut vol = Volume::open(MemDevice::new(standard_fat12().img)).unwrap();
    let scan = vol.scan(ScanMode::Normal).unwrap();
    // Cluster 5 now belongs to лист.txt: returning it would hand out someone
    // else's data as the deleted file.
    let data = vol.read_file(by_name(&scan, "_LASH.TXT")).unwrap();
    assert_eq!(data.lost_bytes, 20);
    assert!(data.is_all_zero());
}

#[test]
fn fat_bad_sector_inside_a_file_becomes_a_reported_hole() {
    let f = standard_fat12();
    let bad = Fat12::cluster_offset(6);
    let dev = MemDevice::new(f.img).with_unreadable(bad..bad + 512);
    let mut vol = Volume::open(dev).unwrap();
    let scan = vol.scan(ScanMode::Normal).unwrap();
    let letter = by_name(&scan, "лист.txt");

    let mut reader = vol.file_reader(letter).unwrap();
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 600);
    assert!(bytes[..512].iter().all(|&b| b == b'L'));
    assert!(bytes[512..].iter().all(|&b| b == 0));
    assert_eq!(reader.lost_bytes(), 88);
    assert_eq!(reader.damaged_ranges(), &[span(512, 600)]);
}

#[test]
fn fat_unreadable_directory_cluster_is_counted_not_fatal() {
    let f = standard_fat12();
    let bad = Fat12::cluster_offset(4);
    let dev = MemDevice::new(f.img).with_unreadable(bad..bad + 512);
    let mut vol = Volume::open(dev).unwrap();
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(scan.damaged_records, 1);
    assert!(scan.entries.iter().any(|e| e.name == "LIVE.TXT"));
    assert!(!scan.entries.iter().any(|e| e.name == "лист.txt"));
}

#[test]
fn fat_deep_scan_finds_directories_after_a_quick_format() {
    let mut f = standard_fat12();
    // Quick format: root directory and FAT wiped, data area untouched.
    let root = Fat12::ROOT;
    f.img[root..root + 512].fill(0);
    f.img[512..1536].fill(0);
    f.set_fat(0, 0xFF8);
    f.set_fat(1, 0xFFF);

    let mut vol = Volume::open(MemDevice::new(f.img)).unwrap();
    let normal = vol.scan(ScanMode::Normal).unwrap();
    assert!(normal.files().next().is_none());

    let deep = vol.scan(ScanMode::Deep).unwrap();
    assert_eq!(deep.method, ScanMethod::DirectorySweep);
    let letter = by_name(&deep, "лист.txt");
    assert_eq!(
        deep.paths()[&letter.record_number],
        PathBuf::from("_dir_cluster_4").join("лист.txt")
    );
    // The FAT is gone, so the content is a contiguous guess — right here.
    assert_eq!(letter.caveat, Some(Caveat::ContiguousGuess));
    let data = vol.read_file(letter).unwrap();
    assert!(data.bytes[..512].iter().all(|&b| b == b'L'));
    assert!(data.bytes[512..].iter().all(|&b| b == b'M'));
}

#[test]
fn fat32_falls_back_to_the_backup_boot_sector() {
    let mut img = fat32();
    img[..512].fill(0);
    let mut vol = Volume::open(MemDevice::new(img)).unwrap();
    assert_eq!(vol.filesystem(), Filesystem::Fat32);
    assert_eq!(vol.boot_source(), BootSource::Backup { offset: 3072 });
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(
        vol.read_file(by_name(&scan, "ROOT.TXT")).unwrap().bytes,
        b"root"
    );
}

#[test]
fn a_volume_inside_an_mbr_disk_is_located_and_opened() {
    let disk = mbr_disk(&standard_fat12().img, 8, 0x01);
    let found = locate_volumes(&mut MemDevice::new(disk.clone())).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].offset, 8 * 512);
    assert_eq!(
        found[0].source,
        LocationSource::Mbr {
            index: 0,
            mbr_type: 0x01
        }
    );

    let (mut vol, location) = Volume::open_disk(MemDevice::new(disk)).unwrap();
    assert_eq!(location.filesystem, Filesystem::Fat12);
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(
        vol.read_file(by_name(&scan, "LIVE.TXT")).unwrap().bytes,
        b"alive"
    );
}

#[test]
fn exfat_reads_live_deleted_and_partially_written_files() {
    let mut vol = Volume::open(MemDevice::new(exfat())).unwrap();
    assert_eq!(vol.filesystem(), Filesystem::ExFat);
    if let Volume::ExFat(v) = &vol {
        assert!(v.has_allocation_bitmap());
    }
    let scan = vol.scan(ScanMode::Normal).unwrap();

    let live = vol.read_file(by_name(&scan, "live.txt")).unwrap();
    assert_eq!(live.bytes.len(), 600);
    assert!(live.bytes[..512].iter().all(|&b| b == b'5'));
    assert!(live.bytes[512..].iter().all(|&b| b == b'6'));

    // Past the valid length the file is zeros by definition — not a loss.
    let half = vol.read_file(by_name(&scan, "half.bin")).unwrap();
    assert!(half.bytes[..100].iter().all(|&b| b == b'7'));
    assert!(half.bytes[100..].iter().all(|&b| b == 0));
    assert_eq!(half.lost_bytes, 0);

    let gone = by_name(&scan, "gone.txt");
    assert!(gone.is_deleted());
    assert_eq!(gone.caveat, None); // no-FAT-chain: the location is known, not guessed
    assert_eq!(vol.read_file(gone).unwrap().bytes, vec![b'9'; 100]);

    // The bitmap says cluster 5 is in use again.
    let clash = vol.read_file(by_name(&scan, "clash.txt")).unwrap();
    assert_eq!(clash.lost_bytes, 50);
}

#[test]
fn exfat_falls_back_to_the_backup_boot_sector() {
    let mut img = exfat();
    img[..512].fill(0xFF);
    let mut vol = Volume::open(MemDevice::new(img)).unwrap();
    assert_eq!(vol.boot_source(), BootSource::Backup { offset: 6144 });
    let scan = vol.scan(ScanMode::Deep).unwrap();
    assert_eq!(scan.method, ScanMethod::DirectorySweep);
    assert_eq!(scan.deleted_files().count(), 2);
}

fn ntfs_files(scan: &ScanResult) -> HashMap<String, PathBuf> {
    let paths = scan.paths();
    scan.entries
        .iter()
        .map(|e| (e.name.clone(), paths[&e.record_number].clone()))
        .collect()
}

#[test]
fn ntfs_follows_the_mft_and_reads_every_kind_of_stream() {
    let img = ntfs();
    let bad = 71 * 512;
    let mut vol = Volume::open(MemDevice::new(img).with_unreadable(bad..bad + 512)).unwrap();
    assert_eq!(vol.filesystem(), Filesystem::Ntfs);
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(scan.method, ScanMethod::MftRunlist);
    assert_eq!(scan.damaged_records, 0);

    let files = ntfs_files(&scan);
    assert_eq!(files["inner.txt"], PathBuf::from("sub").join("inner.txt"));

    let mft = by_name(&scan, "$MFT");
    assert!(scan.is_metadata(mft, &files["$MFT"]));

    let hello = vol.read_file(by_name(&scan, "hello.txt")).unwrap();
    assert_eq!(hello.bytes, b"hello world");

    let big = vol.read_file(by_name(&scan, "big.bin")).unwrap();
    assert_eq!(big.bytes.len(), 1500);
    assert!(big.bytes[..512].iter().all(|&b| b == b'A'));
    assert!(big.bytes[512..1024].iter().all(|&b| b == 0));
    assert!(big.bytes[1024..].iter().all(|&b| b == b'C'));
    assert_eq!(big.damaged, vec![span(512, 1024)]);

    let gone = by_name(&scan, "gone.txt");
    assert!(gone.is_deleted());
    assert_eq!(vol.read_file(gone).unwrap().bytes, vec![b'G'; 100]);

    let packed = vol.read_file(by_name(&scan, "packed.txt")).unwrap();
    assert_eq!(packed.bytes, b"abcabcabcabc");

    assert!(matches!(
        vol.read_file(by_name(&scan, "sub")),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn ntfs_survives_a_destroyed_boot_sector_and_mft_record_zero() {
    let mut img = ntfs();
    img[..512].fill(0);
    let vol = Volume::open(MemDevice::new(img.clone())).unwrap();
    assert_eq!(vol.boot_source(), BootSource::Backup { offset: 127 * 512 });

    // $MFT record 0 and its mirror both destroyed: sweep for FILE records.
    img[NTFS_MFT..NTFS_MFT + 1024].fill(0);
    img[NTFS_MIRROR..NTFS_MIRROR + 1024].fill(0);
    let mut vol = Volume::open(MemDevice::new(img)).unwrap();
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(scan.method, ScanMethod::SignatureSweep);
    assert_eq!(
        vol.read_file(by_name(&scan, "hello.txt")).unwrap().bytes,
        b"hello world"
    );
    assert!(scan.entries.iter().any(|e| e.name == "gone.txt"));
}

#[test]
fn ntfs_mirror_is_used_when_the_mft_start_is_unreadable() {
    let img = ntfs();
    let dev = MemDevice::new(img).with_unreadable(NTFS_MFT as u64..NTFS_MFT as u64 + 1024);
    let mut vol = Volume::open(dev).unwrap();
    let scan = vol.scan(ScanMode::Normal).unwrap();
    assert_eq!(scan.method, ScanMethod::MftRunlist);
    // Record 0 itself is unreadable in the MFT proper; everything else is there.
    assert_eq!(scan.unreadable_reads, 1);
    assert!(scan.entries.iter().any(|e| e.name == "packed.txt"));
}

#[test]
fn a_progress_callback_can_stop_a_scan() {
    let mut vol = Volume::open(MemDevice::new(ntfs())).unwrap();
    let mut calls = 0;
    let scan = vol
        .scan_with_progress(ScanMode::Deep, &mut |_| {
            calls += 1;
            ControlFlow::Break(())
        })
        .unwrap();
    assert!(scan.cancelled);
    assert!(calls >= 1);
}

#[test]
fn nothing_recognisable_is_not_found() {
    let err = match Volume::open(MemDevice::new(vec![0u8; 4096])) {
        Err(e) => e,
        Ok(_) => panic!("zeros opened as a volume"),
    };
    assert!(matches!(err, Error::NotFound(_)));
}

#[test]
fn image_files_on_disk_are_read_through_file_device() {
    // Left in target/tmp so the `list_deleted` example can be tried on it.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("ntfs-in-mbr.img");
    std::fs::write(&path, mbr_disk(&ntfs(), 2048, 0x07)).unwrap();

    let (mut vol, location) =
        Volume::open_disk(fsrescue::FileDevice::open(&path).unwrap()).unwrap();
    assert_eq!(location.offset, 2048 * 512);
    assert_eq!(location.filesystem, Filesystem::Ntfs);
    let scan = vol.scan(ScanMode::Normal).unwrap();
    let gone = by_name(&scan, "gone.txt");
    assert_eq!(vol.read_file(gone).unwrap().bytes, vec![b'G'; 100]);
}
