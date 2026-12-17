//! LZNT1 decompression — the scheme NTFS uses for files with the
//! "compressed" attribute.
//!
//! The stream is split into chunks of 4 KiB of decompressed data. Each chunk
//! has a two-byte header: the low 12 bits are the chunk length minus 3, the
//! high bit says whether it is compressed. An uncompressed chunk is just 4096
//! bytes. A compressed one is a sequence of groups: a flag byte and eight
//! items, each a literal (1 byte) or a back-reference (2 bytes) whose split
//! between offset and length depends on how much of the chunk has already
//! been decompressed.
//!
//! ```
//! use fsrescue::ntfs::lznt1::{decompress, CHUNK};
//!
//! // "abc" followed by a 9-byte back-reference 3 bytes back.
//! let src = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
//! let out = decompress(&src, CHUNK).unwrap();
//! assert_eq!(&out[..12], b"abcabcabcabc");
//! ```

use crate::device::u16_at;
use crate::error::{Error, Result};

/// Decompressed size of one chunk.
pub const CHUNK: usize = 4096;

/// Decompress one NTFS compression unit into exactly `unit` bytes.
///
/// A chunk that decompresses to less than 4 KiB, and everything after the
/// last chunk, is zeros — which is how NTFS itself reads it.
pub fn decompress(src: &[u8], unit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(unit);
    let mut at = 0;
    while at + 2 <= src.len() && out.len() < unit {
        let header = u16_at(src, at);
        if header == 0 {
            break;
        }
        let end = at + 2 + (header & 0x0FFF) as usize + 1;
        if end > src.len() {
            return Err(Error::corrupt(format!(
                "LZNT1 chunk at offset {at} runs past the compressed unit"
            )));
        }
        let data = &src[at + 2..end];
        let start = out.len();
        if header & 0x8000 == 0 {
            out.extend_from_slice(data);
        } else {
            decompress_chunk(data, &mut out, start)
                .map_err(|e| Error::corrupt(format!("LZNT1 chunk at offset {at}: {e}")))?;
        }
        out.resize(start + CHUNK, 0);
        at = end;
    }
    out.resize(unit, 0);
    Ok(out)
}

fn decompress_chunk(
    data: &[u8],
    out: &mut Vec<u8>,
    start: usize,
) -> std::result::Result<(), String> {
    let mut p = 0;
    while p < data.len() {
        let flags = data[p];
        p += 1;
        for bit in 0..8 {
            if p >= data.len() {
                break;
            }
            if flags & (1 << bit) == 0 {
                if out.len() - start >= CHUNK {
                    return Err("chunk decompresses to more than 4 KiB".to_string());
                }
                out.push(data[p]);
                p += 1;
                continue;
            }
            if p + 2 > data.len() {
                return Err("back-reference cut off at the end of the chunk".to_string());
            }
            let token = u16_at(data, p);
            p += 2;

            let pos = out.len() - start;
            if pos == 0 {
                return Err("back-reference at the very start of the chunk".to_string());
            }
            // The more has been decompressed, the more bits go to the offset
            // and the fewer to the length.
            let (mut shift, mut mask) = (12u32, 0x0FFFu16);
            let mut q = pos - 1;
            while q >= 0x10 && shift > 4 {
                q >>= 1;
                shift -= 1;
                mask >>= 1;
            }
            let back = (token >> shift) as usize + 1;
            let len = (token & mask) as usize + 3;
            if back > pos {
                return Err(format!(
                    "back-reference {back} bytes back, but only {pos} decompressed"
                ));
            }
            if pos + len > CHUNK {
                return Err("chunk decompresses to more than 4 KiB".to_string());
            }
            // Byte by byte: source and destination may overlap.
            for _ in 0..len {
                let b = out[out.len() - back];
                out.push(b);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_an_overlapping_back_reference() {
        // "abc", then a reference 3 back, length 9 → "abcabcabcabc".
        let src = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
        let out = decompress(&src, CHUNK).unwrap();
        assert_eq!(&out[..12], b"abcabcabcabc");
        assert!(out[12..].iter().all(|&b| b == 0));
        assert_eq!(out.len(), CHUNK);
    }

    #[test]
    fn uncompressed_chunk_is_copied_and_the_stream_spans_chunks() {
        let mut src = vec![0xFF, 0x3F];
        src.extend((0..CHUNK).map(|i| i as u8));
        src.extend([0x05, 0xB0, 0x08, b'x', b'y', b'z', 0x06, 0x20]);
        let out = decompress(&src, 4 * CHUNK).unwrap();
        assert_eq!(out[CHUNK - 1], (CHUNK - 1) as u8);
        assert_eq!(&out[CHUNK..CHUNK + 12], b"xyzxyzxyzxyz");
        assert_eq!(out.len(), 4 * CHUNK);
    }

    #[test]
    fn wide_offsets_after_sixteen_bytes() {
        // 17 literals, then a reference: at pos=17 the offset takes 5 bits, the length 11.
        let mut src = vec![0, 0, 0x00];
        src.extend(b"ABCDEFGH");
        src.push(0x00);
        src.extend(b"IJKLMNOP");
        src.push(0x02); // first item a literal, second a reference
        src.push(b'Q');
        // 17 back (16 << 11), length 3 (0)
        src.extend((16u16 << 11).to_le_bytes());
        let len = src.len() - 2;
        src[0..2].copy_from_slice(&(0xB000u16 | (len as u16 - 1)).to_le_bytes());
        let out = decompress(&src, CHUNK).unwrap();
        assert_eq!(&out[..20], b"ABCDEFGHIJKLMNOPQABC");
    }

    #[test]
    fn a_reference_before_the_start_is_an_error() {
        let src = [0x02, 0xB0, 0x01, 0x00, 0x00];
        let err = decompress(&src, CHUNK).unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)));
        assert!(err.to_string().contains("very start"));
    }

    #[test]
    fn garbage_never_panics_and_always_fills_the_unit() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..500 {
            let len = (next() % 9000) as usize;
            let src: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if let Ok(out) = decompress(&src, 4 * CHUNK) {
                assert_eq!(out.len(), 4 * CHUNK);
            }
        }
    }
}
