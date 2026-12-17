//! MFT records, their attributes, and the runlists that say where a file's
//! data lives.

use super::MftRef;
use crate::device::{u16_at, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::files::{DataAttribute, DataRun, Timestamps};

/// `$STANDARD_INFORMATION` attribute type.
pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
/// `$ATTRIBUTE_LIST` attribute type.
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
/// `$FILE_NAME` attribute type.
pub const ATTR_FILE_NAME: u32 = 0x30;
/// `$DATA` attribute type.
pub const ATTR_DATA: u32 = 0x80;
/// `$INDEX_ROOT` attribute type.
pub const ATTR_INDEX_ROOT: u32 = 0x90;
/// End-of-attributes marker.
pub const ATTR_END: u32 = 0xFFFF_FFFF;

const FLAG_RECORD_IN_USE: u16 = 0x0001;
const FLAG_RECORD_IS_DIRECTORY: u16 = 0x0002;

/// One parsed MFT record, with the update sequence fixup already applied.
#[derive(Debug, Clone)]
pub struct MftRecord {
    /// Record bytes after the fixup.
    pub data: Vec<u8>,
    /// Record number stored in the header.
    pub record_number: u64,
    /// Sequence number.
    pub sequence: u16,
    /// `false` for a deleted file whose record has not been reused.
    pub in_use: bool,
    /// The record describes a directory.
    pub is_directory: bool,
    /// Non-zero when this is an extension of another record.
    pub base_record: MftRef,
    first_attr_offset: usize,
    used_size: usize,
}

impl MftRecord {
    /// Parse a record from raw bytes, undoing the update sequence array.
    ///
    /// `sector_size` is the volume's sector size: the fixup replaces the last
    /// two bytes of every sector in the record.
    pub fn parse(mut data: Vec<u8>, sector_size: u32) -> Result<Self> {
        if data.len() < 48 {
            return Err(Error::corrupt("MFT record shorter than its header"));
        }
        if &data[0..4] != b"FILE" {
            return Err(Error::corrupt("no FILE signature — not an MFT record"));
        }

        let usa_offset = u16_at(&data, 0x04) as usize;
        let usa_count = u16_at(&data, 0x06) as usize;
        apply_fixup(&mut data, usa_offset, usa_count, sector_size)?;

        let flags = u16_at(&data, 0x16);
        let first_attr_offset = u16_at(&data, 0x14) as usize;
        let used_size = u32_at(&data, 0x18) as usize;

        if first_attr_offset < 24 || first_attr_offset >= data.len() {
            return Err(Error::corrupt(format!(
                "first attribute offset {first_attr_offset} outside the record"
            )));
        }

        Ok(Self {
            record_number: u32_at(&data, 0x2C) as u64,
            sequence: u16_at(&data, 0x10),
            in_use: flags & FLAG_RECORD_IN_USE != 0,
            is_directory: flags & FLAG_RECORD_IS_DIRECTORY != 0,
            base_record: MftRef(u64_at(&data, 0x20)),
            first_attr_offset,
            used_size: used_size.min(data.len()),
            data,
        })
    }

    /// Iterate over the record's attributes.
    pub fn attributes(&self) -> AttributeIter<'_> {
        AttributeIter {
            data: &self.data,
            at: self.first_attr_offset,
            limit: if self.used_size > self.first_attr_offset {
                self.used_size
            } else {
                self.data.len()
            },
        }
    }

    /// The best file name: a Win32 name wins over the DOS 8.3 alias.
    pub fn file_name(&self) -> Option<FileNameAttr> {
        let mut best: Option<FileNameAttr> = None;
        for attr in self.attributes() {
            if attr.type_id != ATTR_FILE_NAME {
                continue;
            }
            let Some(value) = attr.resident_value(&self.data) else {
                continue;
            };
            let Some(parsed) = FileNameAttr::parse(value) else {
                continue;
            };
            // Namespace 2 is the DOS short name; anything else is better.
            let better = match &best {
                None => true,
                Some(current) => current.namespace == 2 && parsed.namespace != 2,
            };
            if better {
                best = Some(parsed);
            }
        }
        best
    }

    /// Times from `$STANDARD_INFORMATION`, if present.
    pub fn timestamps(&self) -> Option<Timestamps> {
        for attr in self.attributes() {
            if attr.type_id != ATTR_STANDARD_INFORMATION {
                continue;
            }
            let value = attr.resident_value(&self.data)?;
            if value.len() < 0x20 {
                return None;
            }
            return Some(Timestamps {
                created: u64_at(value, 0x00),
                modified: u64_at(value, 0x08),
                mft_changed: u64_at(value, 0x10),
                accessed: u64_at(value, 0x18),
            });
        }
        None
    }

    /// The unnamed `$DATA` attribute — the file content itself.
    ///
    /// A corrupt runlist yields an empty run list: reading the file then
    /// reports every byte as lost instead of returning wrong data.
    pub fn data_attribute(&self) -> Option<DataAttribute> {
        for attr in self.attributes() {
            if attr.type_id != ATTR_DATA || !attr.name(&self.data).is_empty() {
                continue;
            }
            return Some(if attr.non_resident {
                DataAttribute::NonResident {
                    real_size: attr.real_size,
                    allocated_size: attr.allocated_size,
                    initialized_size: attr.initialized_size,
                    runs: attr.runlist(&self.data).unwrap_or_default(),
                    flags: attr.flags,
                    compression_unit: attr.compression_unit,
                }
            } else {
                DataAttribute::Resident {
                    bytes: attr.resident_value(&self.data).unwrap_or(&[]).to_vec(),
                }
            });
        }
        None
    }

    /// Names of alternate data streams — so nothing gets lost silently.
    pub fn named_streams(&self) -> Vec<String> {
        self.attributes()
            .filter(|a| a.type_id == ATTR_DATA)
            .map(|a| a.name(&self.data))
            .filter(|n| !n.is_empty())
            .collect()
    }
}

/// Undo the update sequence array: NTFS overwrites the last two bytes of
/// every sector with a check value and keeps the originals in the array.
fn apply_fixup(
    data: &mut [u8],
    usa_offset: usize,
    usa_count: usize,
    sector_size: u32,
) -> Result<()> {
    if usa_count == 0 {
        return Ok(());
    }
    let sector_size = sector_size.max(512) as usize;
    let array_bytes = usa_count * 2;
    if usa_offset + array_bytes > data.len() {
        return Err(Error::corrupt(
            "update sequence array runs past the end of the record",
        ));
    }

    let usn = [data[usa_offset], data[usa_offset + 1]];
    // Element 0 is the sequence number itself; elements 1.. are saved bytes.
    for i in 1..usa_count {
        let sector_end = i * sector_size;
        if sector_end > data.len() {
            return Err(Error::corrupt(format!(
                "fixup for sector {i} lies outside the {}-byte record",
                data.len()
            )));
        }
        let tail = sector_end - 2;
        // The placeholder must match, or the record is torn.
        if data[tail] != usn[0] || data[tail + 1] != usn[1] {
            return Err(Error::corrupt(format!(
                "update sequence mismatch at offset {tail} — record damaged or torn mid-write"
            )));
        }
        let saved = usa_offset + i * 2;
        data[tail] = data[saved];
        data[tail + 1] = data[saved + 1];
    }
    Ok(())
}

/// Header of one attribute inside a record.
#[derive(Debug, Clone, Copy)]
pub struct Attribute {
    /// Attribute type (`ATTR_*`).
    pub type_id: u32,
    /// Total length in bytes.
    pub length: usize,
    /// Content stored in clusters rather than in the record.
    pub non_resident: bool,
    /// Attribute flags (compressed, encrypted, sparse).
    pub flags: u16,
    /// Attribute id.
    pub id: u16,
    name_offset: usize,
    name_len_chars: usize,
    /// Resident only.
    value_offset: usize,
    value_len: usize,
    /// First VCN (non-resident only).
    pub start_vcn: u64,
    /// Last VCN (non-resident only).
    pub last_vcn: u64,
    runlist_offset: usize,
    /// Allocated size (non-resident only).
    pub allocated_size: u64,
    /// Logical size (non-resident only).
    pub real_size: u64,
    /// Initialised size (non-resident only).
    pub initialized_size: u64,
    /// log2 of the compression unit in clusters (non-resident only).
    pub compression_unit: u8,
    /// Where the attribute starts in the record.
    base: usize,
}

impl Attribute {
    /// Attribute name (empty for the unnamed `$DATA` stream).
    pub fn name(&self, record: &[u8]) -> String {
        if self.name_len_chars == 0 {
            return String::new();
        }
        let start = self.base + self.name_offset;
        let end = start + self.name_len_chars * 2;
        if end > record.len() {
            return String::new();
        }
        utf16le_to_string(&record[start..end])
    }

    /// The attribute value — resident attributes only.
    pub fn resident_value<'a>(&self, record: &'a [u8]) -> Option<&'a [u8]> {
        if self.non_resident {
            return None;
        }
        let start = self.base + self.value_offset;
        let end = start.checked_add(self.value_len)?;
        if end > record.len() {
            return None;
        }
        Some(&record[start..end])
    }

    /// Decode the runlist of a non-resident attribute.
    pub fn runlist(&self, record: &[u8]) -> Option<Vec<DataRun>> {
        if !self.non_resident {
            return None;
        }
        let start = self.base + self.runlist_offset;
        let end = (self.base + self.length).min(record.len());
        if start >= end {
            return None;
        }
        decode_runlist(&record[start..end]).ok()
    }
}

/// Iterator over the attributes of an [`MftRecord`].
pub struct AttributeIter<'a> {
    data: &'a [u8],
    at: usize,
    limit: usize,
}

impl Iterator for AttributeIter<'_> {
    type Item = Attribute;

    fn next(&mut self) -> Option<Attribute> {
        // At least the fixed part of a header is needed.
        if self.at + 16 > self.limit {
            return None;
        }
        let base = self.at;
        let type_id = u32_at(self.data, base);
        if type_id == ATTR_END {
            return None;
        }
        let length = u32_at(self.data, base + 4) as usize;
        // A zero or oversized length would loop forever — better to stop.
        if length < 16 || base + length > self.limit {
            return None;
        }

        let non_resident = self.data[base + 8] != 0;
        let name_len_chars = self.data[base + 9] as usize;
        let name_offset = u16_at(self.data, base + 10) as usize;
        let flags = u16_at(self.data, base + 12);
        let id = u16_at(self.data, base + 14);

        let mut attr = Attribute {
            type_id,
            length,
            non_resident,
            flags,
            id,
            name_offset,
            name_len_chars,
            value_offset: 0,
            value_len: 0,
            start_vcn: 0,
            last_vcn: 0,
            runlist_offset: 0,
            allocated_size: 0,
            real_size: 0,
            initialized_size: 0,
            compression_unit: 0,
            base,
        };

        if non_resident {
            if base + 0x40 <= self.limit {
                attr.start_vcn = u64_at(self.data, base + 0x10);
                attr.last_vcn = u64_at(self.data, base + 0x18);
                attr.runlist_offset = u16_at(self.data, base + 0x20) as usize;
                attr.compression_unit = self.data[base + 0x22];
                attr.allocated_size = u64_at(self.data, base + 0x28);
                attr.real_size = u64_at(self.data, base + 0x30);
                attr.initialized_size = u64_at(self.data, base + 0x38);
            }
        } else if base + 0x18 <= self.limit {
            attr.value_len = u32_at(self.data, base + 0x10) as usize;
            attr.value_offset = u16_at(self.data, base + 0x14) as usize;
        }

        self.at = base + length;
        Some(attr)
    }
}

/// Decode an NTFS runlist.
///
/// Each element starts with a header byte: the low nibble is the size of the
/// length field, the high nibble the size of the LCN delta. A zero header
/// ends the list; a zero-width delta means a sparse run.
pub fn decode_runlist(buf: &[u8]) -> Result<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut at = 0usize;
    let mut current_lcn: i64 = 0;

    while at < buf.len() {
        let header = buf[at];
        if header == 0 {
            break;
        }
        at += 1;

        let len_bytes = (header & 0x0F) as usize;
        let lcn_bytes = (header >> 4) as usize;
        if len_bytes == 0 || len_bytes > 8 || lcn_bytes > 8 {
            return Err(Error::corrupt(format!(
                "bad runlist header byte {header:#04x}"
            )));
        }
        if at + len_bytes + lcn_bytes > buf.len() {
            return Err(Error::corrupt("runlist element truncated"));
        }

        let length_clusters = read_le_unsigned(&buf[at..at + len_bytes]);
        at += len_bytes;

        if lcn_bytes == 0 {
            runs.push(DataRun {
                lcn: None,
                length_clusters,
            });
        } else {
            current_lcn = current_lcn
                .checked_add(read_le_signed(&buf[at..at + lcn_bytes]))
                .ok_or_else(|| Error::corrupt("runlist LCN overflows"))?;
            at += lcn_bytes;
            if current_lcn < 0 {
                return Err(Error::corrupt("runlist points to a negative cluster"));
            }
            runs.push(DataRun {
                lcn: Some(current_lcn),
                length_clusters,
            });
        }
    }

    Ok(runs)
}

fn read_le_unsigned(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        v |= (*b as u64) << (8 * i);
    }
    v
}

fn read_le_signed(bytes: &[u8]) -> i64 {
    let mut v = read_le_unsigned(bytes);
    // Sign-extend from the top bit of the highest byte present.
    let bits = bytes.len() * 8;
    if bits < 64 && v & (1 << (bits - 1)) != 0 {
        v |= !0u64 << bits;
    }
    v as i64
}

/// Contents of a `$FILE_NAME` attribute.
#[derive(Debug, Clone)]
pub struct FileNameAttr {
    /// Parent directory.
    pub parent: MftRef,
    /// The name.
    pub name: String,
    /// 0 = POSIX, 1 = Win32, 2 = DOS, 3 = Win32 and DOS.
    pub namespace: u8,
}

impl FileNameAttr {
    /// Parse the attribute value; `None` if it is truncated.
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() < 0x42 {
            return None;
        }
        let name_len_chars = value[0x40] as usize;
        let start = 0x42;
        let end = start + name_len_chars * 2;
        if end > value.len() {
            return None;
        }
        Some(Self {
            parent: MftRef(u64_at(value, 0x00)),
            name: utf16le_to_string(&value[start..end]),
            namespace: value[0x41],
        })
    }
}

/// Decode UTF-16LE, replacing invalid sequences instead of failing.
pub fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_two_extent_runlist() {
        // 0x21 0x18 0x34 0x56 => 0x18 clusters at LCN 0x5634
        // 0x11 0x10 0x05      => 0x10 clusters at LCN 0x5634 + 5
        // 0x00                => end
        let buf = [0x21, 0x18, 0x34, 0x56, 0x11, 0x10, 0x05, 0x00];
        let runs = decode_runlist(&buf).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].length_clusters, 0x18);
        assert_eq!(runs[0].lcn, Some(0x5634));
        assert_eq!(runs[1].lcn, Some(0x5634 + 5));
    }

    #[test]
    fn decodes_a_negative_lcn_delta() {
        // 0x21 0x30 0x00 0x04 => 0x30 clusters at LCN 0x0400
        // 0x21 0x10 0x00 0xFF => delta 0xFF00 = -256, i.e. LCN 0x0300
        let buf = [0x21, 0x30, 0x00, 0x04, 0x21, 0x10, 0x00, 0xFF, 0x00];
        let runs = decode_runlist(&buf).unwrap();
        assert_eq!(runs[0].lcn, Some(0x0400));
        assert_eq!(runs[1].lcn, Some(0x0400 - 256));
    }

    #[test]
    fn rejects_a_delta_that_goes_below_cluster_zero() {
        // LCN 0x60, then delta -256 => -160: a corrupt runlist, not a file.
        let buf = [0x11, 0x30, 0x60, 0x21, 0x10, 0x00, 0xFF, 0x00];
        assert!(decode_runlist(&buf).is_err());
    }

    #[test]
    fn rejects_an_overflowing_lcn() {
        // Two maximal positive deltas overflow i64.
        let mut buf = vec![0x81, 0x01];
        buf.extend(i64::MAX.to_le_bytes());
        buf.extend([0x81, 0x01]);
        buf.extend(i64::MAX.to_le_bytes());
        assert!(decode_runlist(&buf).is_err());
    }

    #[test]
    fn recognises_a_sparse_run() {
        let buf = [0x01, 0x20, 0x00];
        let runs = decode_runlist(&buf).unwrap();
        assert_eq!(runs[0].lcn, None);
        assert_eq!(runs[0].length_clusters, 0x20);
    }

    #[test]
    fn rejects_a_truncated_runlist() {
        assert!(decode_runlist(&[0x21, 0x18, 0x34]).is_err());
    }

    #[test]
    fn fixup_restores_the_sector_tail() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        let usa_offset = 0x30usize;
        rec[0x04..0x06].copy_from_slice(&(usa_offset as u16).to_le_bytes());
        rec[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        rec[0x14..0x16].copy_from_slice(&56u16.to_le_bytes());
        rec[0x18..0x1C].copy_from_slice(&1024u32.to_le_bytes());
        // The USN, then two saved tail words.
        rec[usa_offset] = 0xAA;
        rec[usa_offset + 1] = 0xBB;
        rec[usa_offset + 2] = 0x01;
        rec[usa_offset + 3] = 0x02;
        rec[usa_offset + 4] = 0x03;
        rec[usa_offset + 5] = 0x04;
        // Placeholders at the end of sectors 1 and 2.
        rec[510] = 0xAA;
        rec[511] = 0xBB;
        rec[1022] = 0xAA;
        rec[1023] = 0xBB;

        let parsed = MftRecord::parse(rec, 512).unwrap();
        assert_eq!(&parsed.data[510..512], &[0x01, 0x02]);
        assert_eq!(&parsed.data[1022..1024], &[0x03, 0x04]);
    }

    #[test]
    fn fixup_detects_a_torn_record() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        rec[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        rec[0x14..0x16].copy_from_slice(&56u16.to_le_bytes());
        rec[0x30] = 0xAA;
        rec[0x31] = 0xBB;
        // The tail placeholders were left as zeros — the mismatch must be caught.
        assert!(MftRecord::parse(rec, 512).is_err());
    }

    #[test]
    fn garbage_records_never_panic() {
        // A cheap deterministic generator: no external fuzzing dependency.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let len = (next() % 1100) as usize;
            let mut rec: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if rec.len() >= 4 {
                rec[0..4].copy_from_slice(b"FILE");
            }
            if let Ok(r) = MftRecord::parse(rec, 512) {
                r.file_name();
                r.timestamps();
                r.data_attribute();
                r.named_streams();
            }
            let runlist: Vec<u8> = (0..(next() % 40)).map(|_| next() as u8).collect();
            if let Ok(runs) = decode_runlist(&runlist) {
                assert!(runs.iter().all(|r| r.lcn.is_none_or(|lcn| lcn >= 0)));
            }
        }
    }
}
