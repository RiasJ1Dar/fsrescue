//! Fuzz-like robustness tests: corrupt, truncated and random input must
//! never panic, hang or allocate absurdly — only return errors or damage counts.

mod common;

use std::ops::ControlFlow;

use common::*;
use fsrescue::{MemDevice, ScanMode, Volume, locate_volumes};

/// What one exercise got through, so the tests can check they reach the
/// deeper parsers rather than bouncing off the boot sector every time.
#[derive(Default)]
struct Reached {
    opened: u64,
    files_read: u64,
}

/// Open, scan both ways and read every file; the outcome does not matter,
/// only that nothing panics or runs away.
fn exercise(img: Vec<u8>, reached: &mut Reached) {
    let mut dev = MemDevice::new(img.clone());
    if let Ok(found) = locate_volumes(&mut dev) {
        assert!(!found.is_empty());
    }
    let Ok(mut vol) = Volume::open(MemDevice::new(img)) else {
        return;
    };
    reached.opened += 1;
    for mode in [ScanMode::Normal, ScanMode::Deep] {
        let mut ticks = 0u64;
        let Ok(scan) = vol.scan_with_progress(mode, &mut |_| {
            ticks += 1;
            // A runaway scan on a tiny image would mean a loop bug.
            if ticks > 100_000 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        }) else {
            continue;
        };
        assert!(!scan.cancelled, "scan of a tiny image did not finish");
        scan.paths();
        for entry in scan.files() {
            if let Ok(data) = vol.read_file(entry) {
                assert_eq!(data.bytes.len() as u64, entry.size);
                reached.files_read += 1;
            }
        }
    }
}

fn images() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("fat12", standard_fat12().img),
        ("exfat", exfat()),
        ("ntfs", ntfs()),
    ]
}

#[test]
fn truncated_images_never_panic() {
    let mut reached = Reached::default();
    for (_, img) in images() {
        for len in [
            0, 1, 11, 100, 511, 512, 513, 1024, 1536, 2048, 4096, 8192, 12_345,
        ] {
            exercise(img[..len.min(img.len())].to_vec(), &mut reached);
        }
    }
    // NTFS opens from any prefix with its boot sector; FAT12 needs its FATs.
    assert!(reached.opened >= 15, "opened {}", reached.opened);
}

#[test]
fn corrupted_boot_sectors_never_panic() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let mut reached = Reached::default();
    for (_, img) in images() {
        for _ in 0..300 {
            let mut bad = img.clone();
            // Change a few bytes in the first sector, keeping the signatures
            // most of the time so the parsers get past the first checks.
            for _ in 0..1 + rng.below(6) {
                let at = 11 + rng.below(499) as usize;
                bad[at] = rng.next() as u8;
            }
            exercise(bad, &mut reached);
        }
    }
    assert!(reached.opened > 100, "opened {}", reached.opened);
    assert!(reached.files_read > 100, "read {}", reached.files_read);
}

#[test]
fn corrupted_metadata_never_panics() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    let mut reached = Reached::default();
    for (_, img) in images() {
        // Metadata lives in the first half of each test image.
        let span = img.len() as u64 / 2;
        for _ in 0..200 {
            let mut bad = img.clone();
            for _ in 0..1 + rng.below(40) {
                let at = 512 + rng.below(span - 512) as usize;
                bad[at] = rng.next() as u8;
            }
            exercise(bad, &mut reached);
        }
        // A random cut on top of the corruption.
        for _ in 0..50 {
            let mut bad = img.clone();
            for _ in 0..20 {
                let at = 512 + rng.below(span - 512) as usize;
                bad[at] = rng.next() as u8;
            }
            bad.truncate(512 + rng.below(img.len() as u64 - 512) as usize);
            exercise(bad, &mut reached);
        }
    }
    // The boot sector is intact, so every image opens.
    assert_eq!(reached.opened, 3 * 250);
    assert!(reached.files_read > 1000, "read {}", reached.files_read);
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut reached = Reached::default();
    let boots: Vec<Vec<u8>> = images()
        .into_iter()
        .map(|(_, img)| img[..512].to_vec())
        .collect();
    for round in 0..600 {
        let len = rng.below(70_000) as usize;
        let mut img: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Half of them get a real boot sector so the parsers reach the
        // random FATs, directories and MFT records behind it.
        if round % 2 == 0 && len >= 512 {
            img[..512].copy_from_slice(&boots[rng.below(3) as usize]);
        }
        exercise(img, &mut reached);
    }
    assert!(reached.opened > 100, "opened {}", reached.opened);
}
