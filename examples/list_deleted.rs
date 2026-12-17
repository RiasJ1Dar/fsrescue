//! List the deleted files on a disk or volume image.
//!
//! ```text
//! cargo run --example list_deleted -- <image> [--deep] [--read]
//! ```
//!
//! `--deep` sweeps the whole volume (MFT records / orphaned directories);
//! `--read` reads every deleted file and reports how much of it is readable.
//! Nothing is written anywhere.

use std::process::ExitCode;

use fsrescue::time::format_filetime;
use fsrescue::{FileDevice, ScanMode, Volume};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: list_deleted <image> [--deep] [--read]");
        return ExitCode::from(2);
    };
    let flags: Vec<String> = args.collect();
    let mode = if flags.iter().any(|f| f == "--deep") {
        ScanMode::Deep
    } else {
        ScanMode::Normal
    };
    let read = flags.iter().any(|f| f == "--read");

    match run(&path, mode, read) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str, mode: ScanMode, read: bool) -> Result<(), Box<dyn std::error::Error>> {
    let dev = FileDevice::open(path)?;
    let (mut volume, location) = Volume::open_disk(dev)?;
    println!(
        "{} volume at offset {} ({} bytes), found via {:?}, boot record: {:?}",
        location.filesystem,
        location.offset,
        location.len,
        location.source,
        volume.boot_source()
    );

    let scan = volume.scan(mode)?;
    println!(
        "{:?}: {} entries, {} damaged records, {} nameless, {} unreadable reads",
        scan.method,
        scan.entries.len(),
        scan.damaged_records,
        scan.nameless_records,
        scan.unreadable_reads
    );

    let paths = scan.paths();
    let mut count = 0;
    for entry in scan.deleted_files() {
        count += 1;
        let modified = entry
            .timestamps
            .map(|t| format_filetime(t.modified))
            .unwrap_or_else(|| "-".to_string());
        print!(
            "{:>12}  {modified}  {}",
            entry.size,
            paths[&entry.record_number].display()
        );
        if let Some(note) = entry.note() {
            print!("  [{note}]");
        }
        if read {
            match volume.read_file(entry) {
                Ok(data) if data.is_all_zero() => print!("  -> all zeros (wiped or TRIMmed)"),
                Ok(data) if data.is_partial() => {
                    print!("  -> {} bytes unreadable", data.lost_bytes)
                }
                Ok(_) => print!("  -> readable"),
                Err(e) => print!("  -> {e}"),
            }
        }
        println!();
    }
    println!("{count} deleted file(s)");
    Ok(())
}
