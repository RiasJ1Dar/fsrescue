# fsrescue

[Українською](README.md)

**Read-only** FAT12/16/32, exFAT and NTFS parsing for data recovery from
failing media and from images that something bad happened to.

- **Unreadable sectors are holes, not errors.** A bad cluster inside a file
  comes back as zeros, and `FileReader::damaged_ranges` says exactly where.
  Bad directory clusters and MFT records are counted in `ScanResult`, and the
  scan goes on.
- **Deleted files are listed and read**: FAT entries marked `0xE5`, exFAT
  entry sets with the in-use bit cleared, NTFS MFT records no longer in use.
- **Fallbacks for damaged metadata**: backup boot sectors (NTFS at the end of
  the volume, FAT32 sector 6, exFAT sector 12), the second FAT copy,
  `$MFTMirr`, a signature sweep for MFT records when `$MFT` is gone, a sweep
  for orphaned directories after a quick format, and the backup GPT.
- **Full NTFS data resolution**: runlists, sparse runs, initialized size,
  LZNT1 compression.
- **Nothing is ever written** to the device, and corrupt input does not
  panic. No dependencies, no `unsafe`.

One API for all three file systems: `Volume::open` → `Volume::scan` →
`Volume::file_reader` / `Volume::read_file`.

## How it differs from `ntfs`, `fatfs`, `exfat`

Those crates target **healthy** volumes: reading and writing live files.
`fsrescue` is the opposite: read-only, but it handles deleted, damaged and
partially unreadable data. If you just need a file from a healthy image, use
them.

## Install

```toml
[dependencies]
fsrescue = "0.1"
```

## Example

```rust
use fsrescue::{FileDevice, ScanMode, Volume};

let dev = FileDevice::open("disk.img")?;
let (mut volume, location) = Volume::open_disk(dev)?; // MBR/GPT or a bare volume
println!("{} at offset {}", location.filesystem, location.offset);

let scan = volume.scan(ScanMode::Normal)?;
for entry in scan.deleted_files() {
    let data = volume.read_file(entry)?;
    println!("{}: {} bytes, {} unreadable", entry.name, data.bytes.len(), data.lost_bytes);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Ready-made example: `cargo run --example list_deleted -- disk.img --deep --read`.

Opening raw physical disks is platform code and is left to the caller:
implement `BlockDevice` for your handle (and wrap it in `AlignedDevice` if it
only accepts sector-aligned reads).

## Features

- `carve` — signature carving (JPEG, PNG, PDF, ZIP, …) for when no file
  system metadata survived at all. Off by default.

## Origin

Extracted from [flashrec](https://github.com/RiasJ1Dar/flashrec), a tool for
recovering files from failing USB flash drives; it has Windows raw-disk access
and a bad-sector-aware imager.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)
at your option.
