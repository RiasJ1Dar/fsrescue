//! Signature carving — the last resort when no file system metadata survived.
//!
//! Carving finds file *content* by its magic bytes. It returns no names, no
//! directories and no timestamps, and recovers only files whose data happens
//! to be contiguous — so it belongs after a scan of the file system, not
//! instead of one.
//!
//! [`carve`] only locates candidates; nothing is written anywhere. Copy the
//! ones you want with [`copy_carved`] into any [`Write`].
//!
//! ```
//! use fsrescue::MemDevice;
//! use fsrescue::carve::{carve, copy_carved};
//! use std::ops::ControlFlow;
//!
//! let mut disk = vec![0u8; 8192];
//! disk[1024..1028].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]); // JPEG start
//! disk[2000..2002].copy_from_slice(&[0xFF, 0xD9]); // JPEG end
//! let mut dev = MemDevice::new(disk);
//!
//! let report = carve(&mut dev, &mut |_| ControlFlow::Continue(()));
//! let jpeg = &report.files[0];
//! assert_eq!((jpeg.extension, jpeg.offset, jpeg.len), ("jpg", 1024, 978));
//!
//! let mut out = Vec::new();
//! assert_eq!(copy_carved(&mut dev, jpeg, &mut out)?, 978);
//! # Ok::<(), std::io::Error>(())
//! ```

use std::io::{self, Write};
use std::ops::ControlFlow;

use crate::device::BlockDevice;

/// How to recognise one file type.
#[derive(Debug, Clone, Copy)]
pub struct Signature {
    /// Extension for files of this type (without the dot).
    pub extension: &'static str,
    /// Bytes the file starts with.
    pub magic: &'static [u8],
    /// Bytes that mark the end; `None` means "take `max_size`".
    pub footer: Option<&'static [u8]>,
    /// Whether the footer itself belongs to the file.
    pub footer_inclusive: bool,
    /// Largest plausible size; also the length used when no footer is found.
    pub max_size: u64,
}

/// The formats [`carve`] looks for.
pub const SIGNATURES: &[Signature] = &[
    Signature {
        extension: "jpg",
        magic: &[0xFF, 0xD8, 0xFF],
        footer: Some(&[0xFF, 0xD9]),
        footer_inclusive: true,
        max_size: 64 << 20,
    },
    Signature {
        extension: "png",
        magic: &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        footer: Some(b"IEND\xAE\x42\x60\x82"),
        footer_inclusive: true,
        max_size: 128 << 20,
    },
    Signature {
        extension: "gif",
        magic: b"GIF89a",
        footer: Some(&[0x00, 0x3B]),
        footer_inclusive: true,
        max_size: 32 << 20,
    },
    Signature {
        extension: "pdf",
        magic: b"%PDF-",
        footer: Some(b"%%EOF"),
        footer_inclusive: true,
        max_size: 256 << 20,
    },
    // Covers .zip as well as .docx/.xlsx/.pptx, which are zip containers.
    Signature {
        extension: "zip",
        magic: &[0x50, 0x4B, 0x03, 0x04],
        footer: None,
        footer_inclusive: false,
        max_size: 512 << 20,
    },
    Signature {
        extension: "rar",
        magic: b"Rar!\x1A\x07",
        footer: None,
        footer_inclusive: false,
        max_size: 512 << 20,
    },
    Signature {
        extension: "7z",
        magic: &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
        footer: None,
        footer_inclusive: false,
        max_size: 512 << 20,
    },
    // Legacy binary Office formats and other OLE compound documents (.doc/.xls/.ppt).
    Signature {
        extension: "ole",
        magic: &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        footer: None,
        footer_inclusive: false,
        max_size: 256 << 20,
    },
    Signature {
        extension: "mp3",
        magic: b"ID3",
        footer: None,
        footer_inclusive: false,
        max_size: 64 << 20,
    },
    Signature {
        extension: "sqlite",
        magic: b"SQLite format 3\0",
        footer: None,
        footer_inclusive: false,
        max_size: 256 << 20,
    },
];

/// MP4/MOV are recognised by the `ftyp` box four bytes from the start.
const FTYP_OFFSET: usize = 4;
const FTYP_MAGIC: &[u8] = b"ftyp";
const FTYP_MAX_SIZE: u64 = 2 << 30;

/// One carved candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedFile {
    /// Byte offset on the device.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// Extension of the recognised type.
    pub extension: &'static str,
    /// No end marker was found and `max_size` (or the device end) was taken:
    /// the tail may be garbage.
    pub length_is_a_guess: bool,
}

/// Progress of a carving pass.
#[derive(Debug, Clone, Copy)]
pub struct CarveProgress {
    /// Bytes scanned so far.
    pub offset: u64,
    /// Device size.
    pub total: u64,
    /// Candidates found so far.
    pub found: u64,
}

/// What a carving pass found.
#[derive(Debug, Clone, Default)]
pub struct CarveReport {
    /// Candidates, in device order.
    pub files: Vec<CarvedFile>,
    /// Reads that failed during the pass; those areas were skipped.
    pub read_errors: u64,
    /// The progress callback asked to stop.
    pub cancelled: bool,
}

/// Sweep `dev` for known signatures.
///
/// Nested matches inside a found file (e.g. thumbnails inside a JPEG) are
/// skipped. Return [`ControlFlow::Break`] from `progress` to stop early.
pub fn carve<D: BlockDevice>(
    dev: &mut D,
    progress: &mut dyn FnMut(CarveProgress) -> ControlFlow<()>,
) -> CarveReport {
    const WINDOW: usize = 4 << 20;
    const OVERLAP: usize = 64;

    let total = dev.len();
    let mut report = CarveReport::default();
    let mut buf = vec![0u8; WINDOW];
    let mut at = 0u64;

    while at < total {
        let want = WINDOW.min((total - at) as usize);
        let window = &mut buf[..want];
        if dev.read_at(at, window).is_err() {
            report.read_errors += 1;
            at += want as u64;
            continue;
        }

        // Look for every signature in this window, skipping matches that
        // start in the overlap zone so they are not found twice.
        let scan_limit = if at + want as u64 >= total {
            want
        } else {
            want.saturating_sub(OVERLAP)
        };

        let mut i = 0usize;
        while i < scan_limit {
            let mut matched = SIGNATURES
                .iter()
                .find(|sig| window[i..].starts_with(sig.magic))
                .copied();
            // MP4/MOV: "ftyp" four bytes from the start of the box.
            if matched.is_none()
                && window
                    .get(i + FTYP_OFFSET..i + FTYP_OFFSET + FTYP_MAGIC.len())
                    .is_some_and(|w| w == FTYP_MAGIC)
            {
                matched = Some(Signature {
                    extension: "mp4",
                    magic: FTYP_MAGIC,
                    footer: None,
                    footer_inclusive: false,
                    max_size: FTYP_MAX_SIZE,
                });
            }

            let Some(sig) = matched else {
                i += 1;
                continue;
            };

            let start = at + i as u64;
            let cap = sig.max_size.min(total - start);

            let (len, guessed) = match sig.footer {
                Some(f) => match find_footer(dev, start, cap, f) {
                    Footer::Found(end_at) => {
                        let len = end_at - start
                            + if sig.footer_inclusive {
                                f.len() as u64
                            } else {
                                0
                            };
                        (len.min(cap), false)
                    }
                    Footer::Missing => (cap, true),
                    Footer::Unreadable => {
                        report.read_errors += 1;
                        (cap, true)
                    }
                },
                None => (cap, true),
            };

            report.files.push(CarvedFile {
                offset: start,
                len,
                extension: sig.extension,
                length_is_a_guess: guessed,
            });

            // Continue past this file: nested files inside an archive are
            // not worth duplicates.
            i += len.max(1).min(scan_limit as u64 - i as u64) as usize;
        }

        let stop = progress(CarveProgress {
            offset: at + want as u64,
            total,
            found: report.files.len() as u64,
        });
        if stop.is_break() {
            report.cancelled = true;
            break;
        }

        // Step with an overlap to catch a signature on a window boundary.
        if at + want as u64 >= total {
            break;
        }
        at += (want - OVERLAP) as u64;
    }

    report
}

enum Footer {
    Found(u64),
    Missing,
    Unreadable,
}

/// Look for `footer` within `cap` bytes from `start`.
fn find_footer<D: BlockDevice>(dev: &mut D, start: u64, cap: u64, footer: &[u8]) -> Footer {
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK + footer.len()];
    let mut at = 0u64;

    while at < cap {
        let want = (CHUNK + footer.len() - 1).min((cap - at) as usize);
        if want < footer.len() {
            break;
        }
        let slice = &mut buf[..want];
        if dev.read_at(start + at, slice).is_err() {
            return Footer::Unreadable;
        }
        if let Some(pos) = slice.windows(footer.len()).position(|w| w == footer) {
            return Footer::Found(start + at + pos as u64);
        }
        // Step back by the footer length to also catch one split by the boundary.
        at += (want - (footer.len() - 1)) as u64;
    }
    Footer::Missing
}

/// Copy a carved file from `dev` into `out`; returns the bytes copied.
///
/// Copying stops at the first unreadable megabyte, so a result shorter than
/// `file.len` means the rest could not be read.
pub fn copy_carved<D: BlockDevice, W: Write>(
    dev: &mut D,
    file: &CarvedFile,
    out: &mut W,
) -> io::Result<u64> {
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;

    while done < file.len {
        let want = (CHUNK as u64).min(file.len - done) as usize;
        let slice = &mut buf[..want];
        if dev.read_at(file.offset + done, slice).is_err() {
            break;
        }
        out.write_all(slice)?;
        done += want as u64;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::MemDevice;

    fn run(dev: &mut MemDevice) -> CarveReport {
        carve(dev, &mut |_| ControlFlow::Continue(()))
    }

    #[test]
    fn finds_files_with_and_without_footers() {
        let mut disk = vec![0u8; 16384];
        let png_end = b"IEND\xAE\x42\x60\x82";
        disk[512..520].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        disk[900..908].copy_from_slice(png_end);
        disk[4096..4100].copy_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        let report = run(&mut MemDevice::new(disk));
        assert_eq!(report.files.len(), 2);
        assert_eq!(report.files[0].extension, "png");
        assert_eq!(report.files[0].len, 908 - 512);
        assert!(!report.files[0].length_is_a_guess);
        assert_eq!(report.files[1].extension, "zip");
        assert_eq!(report.files[1].len, 16384 - 4096);
        assert!(report.files[1].length_is_a_guess);
    }

    #[test]
    fn unreadable_windows_are_counted_and_copy_stops() {
        let mut disk = vec![0u8; 4096];
        disk[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        let mut dev = MemDevice::new(disk).with_unreadable(2048..2049);
        let report = run(&mut dev);
        assert_eq!(report.read_errors, 1); // the whole (single) window failed
        assert!(report.files.is_empty());

        let file = CarvedFile {
            offset: 0,
            len: 4096,
            extension: "jpg",
            length_is_a_guess: true,
        };
        let mut out = Vec::new();
        assert_eq!(copy_carved(&mut dev, &file, &mut out).unwrap(), 0);
    }

    #[test]
    fn a_stop_request_cancels() {
        let mut dev = MemDevice::new(vec![0u8; 1024]);
        let report = carve(&mut dev, &mut |_| ControlFlow::Break(()));
        assert!(report.cancelled);
    }
}
