//! Builders for tiny synthetic FAT12, FAT32, exFAT and NTFS images.
#![allow(dead_code)]

pub const SECTOR: usize = 512;

/// Deterministic xorshift generator — no external fuzzing dependency.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------- FAT ----

pub fn set_fat12(fat: &mut [u8], i: usize, v: u16) {
    let at = i * 3 / 2;
    let mut pair = u16::from_le_bytes([fat[at], fat[at + 1]]);
    pair = if i % 2 == 0 {
        (pair & 0xF000) | v
    } else {
        (pair & 0x000F) | (v << 4)
    };
    fat[at..at + 2].copy_from_slice(&pair.to_le_bytes());
}

/// A 32-byte short directory entry.
pub fn dir_entry(name11: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name11);
    e[11] = attr;
    put16(&mut e, 20, (cluster >> 16) as u16);
    put16(&mut e, 26, cluster as u16);
    put32(&mut e, 28, size);
    // 2026-11-06 12:00
    put16(&mut e, 24, (46 << 9) | (11 << 5) | 6);
    put16(&mut e, 22, 12 << 11);
    e
}

fn lfn_checksum(short: &[u8]) -> u8 {
    short[..11]
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// LFN entries (last part first) for `name`, bound to `short`.
pub fn lfn_entries(name: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    units.push(0);
    while units.len() % 13 != 0 {
        units.push(0xFFFF);
    }
    let parts = units.len() / 13;
    let sum = lfn_checksum(short);
    let mut out = Vec::new();
    for p in (0..parts).rev() {
        let mut e = [0u8; 32];
        e[0] = (p as u8 + 1) | if p == parts - 1 { 0x40 } else { 0 };
        e[11] = 0x0F;
        e[13] = sum;
        let chunk = &units[p * 13..p * 13 + 13];
        let slots = (1..11)
            .step_by(2)
            .chain((14..26).step_by(2))
            .chain((28..32).step_by(2));
        for (u, at) in chunk.iter().zip(slots) {
            put16(&mut e, at, *u);
        }
        out.push(e);
    }
    out
}

/// FAT12 layout: 64 sectors of 512 B, 1 reserved, 2 FATs of 1 sector,
/// 16 root entries (1 sector), 60 one-sector clusters. Cluster 2 at 2048.
pub struct Fat12 {
    pub img: Vec<u8>,
}

impl Fat12 {
    pub const ROOT: usize = 1536;
    pub const HEAP: usize = 2048;

    pub fn new() -> Self {
        let mut img = vec![0u8; 64 * SECTOR];
        img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[3..11].copy_from_slice(b"MSDOS5.0");
        put16(&mut img, 0x0B, 512);
        img[0x0D] = 1;
        put16(&mut img, 0x0E, 1);
        img[0x10] = 2;
        put16(&mut img, 0x11, 16);
        put16(&mut img, 0x13, 64);
        img[0x15] = 0xF8;
        put16(&mut img, 0x16, 1);
        img[510] = 0x55;
        img[511] = 0xAA;
        let mut f = Self { img };
        f.set_fat(0, 0xFF8);
        f.set_fat(1, 0xFFF);
        f
    }

    pub fn set_fat(&mut self, cluster: usize, v: u16) {
        for base in [512, 1024] {
            set_fat12(&mut self.img[base..base + 512], cluster, v);
        }
    }

    pub fn cluster(&mut self, c: usize) -> &mut [u8] {
        let at = Self::HEAP + (c - 2) * SECTOR;
        &mut self.img[at..at + SECTOR]
    }

    pub fn cluster_offset(c: usize) -> u64 {
        (Self::HEAP + (c - 2) * SECTOR) as u64
    }

    /// Write entries into the root directory starting at slot `slot`.
    pub fn root(&mut self, slot: usize, entries: &[[u8; 32]]) {
        for (i, e) in entries.iter().enumerate() {
            let at = Self::ROOT + (slot + i) * 32;
            self.img[at..at + 32].copy_from_slice(e);
        }
    }

    /// Write entries into directory cluster `c` starting at slot `slot`.
    pub fn dir(&mut self, c: usize, slot: usize, entries: &[[u8; 32]]) {
        for (i, e) in entries.iter().enumerate() {
            let at = (slot + i) * 32;
            self.cluster(c)[at..at + 32].copy_from_slice(e);
        }
    }
}

/// The standard FAT12 test volume:
/// - `Документи/` (LFN) dir at cluster 4, holding `лист.txt` (LFN, cluster 5, 600 B, chain 5→6)
/// - `LIVE.TXT` cluster 2, 5 B
/// - deleted `_ONE.TXT` cluster 3, 11 B (free in the FAT)
/// - deleted `_LASH.TXT` cluster 5, 20 B — cluster 5 now belongs to лист.txt
pub fn standard_fat12() -> Fat12 {
    let mut f = Fat12::new();
    f.set_fat(2, 0xFFF);
    f.set_fat(4, 0xFFF);
    f.set_fat(5, 6);
    f.set_fat(6, 0xFFF);

    let docs_short = *b"DOCUME~1   ";
    let mut root = lfn_entries("Документи", &docs_short);
    root.push(dir_entry(&docs_short, 0x10, 4, 0));
    root.push(dir_entry(b"LIVE    TXT", 0x20, 2, 5));
    root.push(dir_entry(b"\xE5ONE    TXT", 0x20, 3, 11));
    root.push(dir_entry(b"\xE5LASH   TXT", 0x20, 5, 20));
    f.root(0, &root);

    let letter_short = *b"9F32~1  TXT";
    let mut sub = vec![
        dir_entry(b".          ", 0x10, 4, 0),
        dir_entry(b"..         ", 0x10, 0, 0),
    ];
    sub.extend(lfn_entries("лист.txt", &letter_short));
    sub.push(dir_entry(&letter_short, 0x20, 5, 600));
    f.dir(4, 0, &sub);

    f.cluster(2)[..5].copy_from_slice(b"alive");
    f.cluster(3)[..11].copy_from_slice(b"still here!");
    f.cluster(5).fill(b'L');
    f.cluster(6).fill(b'M');
    f
}

/// A FAT32 volume: 512-byte sectors and clusters, 32 reserved sectors,
/// backup boot in sector 6, 2 FATs of 513 sectors, 65600 clusters, root at
/// cluster 2 holding `ROOT.TXT` (cluster 3, 4 bytes).
pub fn fat32() -> Vec<u8> {
    let fat_sectors = 513u32;
    let clusters = 65_600u32;
    let total = 32 + 2 * fat_sectors + clusters;
    let mut img = vec![0u8; total as usize * SECTOR];
    let mut boot = vec![0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    boot[3..11].copy_from_slice(b"MSDOS5.0");
    put16(&mut boot, 0x0B, 512);
    boot[0x0D] = 1;
    put16(&mut boot, 0x0E, 32);
    boot[0x10] = 2;
    boot[0x15] = 0xF8;
    put32(&mut boot, 0x20, total);
    put32(&mut boot, 0x24, fat_sectors);
    put32(&mut boot, 0x2C, 2);
    put16(&mut boot, 0x32, 6);
    boot[510] = 0x55;
    boot[511] = 0xAA;
    img[..512].copy_from_slice(&boot);
    img[6 * 512..7 * 512].copy_from_slice(&boot);
    for copy in 0..2u32 {
        let fat = (32 + copy * fat_sectors) as usize * SECTOR;
        put32(&mut img, fat, 0x0FFF_FFF8);
        put32(&mut img, fat + 4, 0x0FFF_FFFF);
        put32(&mut img, fat + 8, 0x0FFF_FFFF); // root, cluster 2
        put32(&mut img, fat + 12, 0x0FFF_FFFF); // ROOT.TXT, cluster 3
    }
    let heap = (32 + 2 * fat_sectors) as usize * SECTOR;
    img[heap..heap + 32].copy_from_slice(&dir_entry(b"ROOT    TXT", 0x20, 3, 4));
    img[heap + 512..heap + 516].copy_from_slice(b"root");
    img
}

// -------------------------------------------------------------- exFAT ----

fn exfat_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().fold(0u16, |sum, (i, &b)| {
        if i == 2 || i == 3 {
            sum
        } else {
            sum.rotate_right(1).wrapping_add(b as u16)
        }
    })
}

/// An exFAT file entry set.
pub fn exfat_set(
    name: &str,
    dir: bool,
    no_fat_chain: bool,
    first: u32,
    valid: u64,
    length: u64,
    deleted: bool,
) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_entries = units.len().div_ceil(15);
    let mut set = vec![0u8; (2 + name_entries) * 32];
    set[0] = 0x85;
    set[1] = (1 + name_entries) as u8;
    put16(&mut set, 4, if dir { 0x10 } else { 0x20 });
    put32(
        &mut set,
        12,
        (46 << 25) | (11 << 21) | (6 << 16) | (12 << 11),
    );
    set[32] = 0xC0;
    set[33] = 0x01 | if no_fat_chain { 0x02 } else { 0 };
    set[35] = units.len() as u8;
    put64(&mut set, 40, valid);
    put32(&mut set, 52, first);
    put64(&mut set, 56, length);
    for (k, u) in units.iter().enumerate() {
        let e = 64 + (k / 15) * 32;
        set[e] = 0xC1;
        put16(&mut set, e + 2 + (k % 15) * 2, *u);
    }
    let sum = exfat_checksum(&set);
    put16(&mut set, 2, sum);
    if deleted {
        for e in set.chunks_exact_mut(32) {
            e[0] &= 0x7F;
        }
    }
    set
}

/// exFAT: 64 sectors, 512-byte clusters, FAT at sector 24, heap at sector 32,
/// 32 clusters, bitmap at cluster 2, root at cluster 4. Contents:
/// - `live.txt` no-FAT-chain, clusters 5–6, 600 B
/// - `half.bin` clusters 7, length 512, valid length 100
/// - deleted `gone.txt` cluster 9, 100 B, free in the bitmap
/// - deleted `clash.txt` cluster 5, 50 B — cluster 5 is allocated to live.txt
pub fn exfat() -> Vec<u8> {
    let mut img = vec![0u8; 64 * SECTOR];
    let mut boot = vec![0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    boot[3..11].copy_from_slice(b"EXFAT   ");
    put64(&mut boot, 0x48, 64);
    put32(&mut boot, 0x50, 24);
    put32(&mut boot, 0x54, 1);
    put32(&mut boot, 0x58, 32);
    put32(&mut boot, 0x5C, 32);
    put32(&mut boot, 0x60, 4);
    boot[0x6C] = 9;
    boot[0x6D] = 0;
    boot[0x6E] = 1;
    boot[510] = 0x55;
    boot[511] = 0xAA;
    img[..512].copy_from_slice(&boot);
    img[12 * 512..13 * 512].copy_from_slice(&boot);

    let fat = 24 * SECTOR;
    put32(&mut img, fat, 0xFFFF_FFF8);
    put32(&mut img, fat + 4, 0xFFFF_FFFF);
    put32(&mut img, fat + 2 * 4, 0xFFFF_FFFF); // bitmap
    put32(&mut img, fat + 4 * 4, 0xFFFF_FFFF); // root
    put32(&mut img, fat + 7 * 4, 0xFFFF_FFFF); // half.bin

    let heap = 32 * SECTOR;
    let cluster = |c: usize| heap + (c - 2) * SECTOR;
    // Bitmap: clusters 2, 4, 5, 6, 7 allocated → bits 0, 2, 3, 4, 5.
    img[cluster(2)] = 0b0011_1101;

    let root = cluster(4);
    let mut entries = Vec::new();
    let mut bitmap = [0u8; 32];
    bitmap[0] = 0x81;
    put32(&mut bitmap, 20, 2);
    put64(&mut bitmap, 24, 4);
    entries.extend_from_slice(&bitmap);
    entries.extend(exfat_set("live.txt", false, true, 5, 600, 600, false));
    entries.extend(exfat_set("half.bin", false, false, 7, 100, 512, false));
    entries.extend(exfat_set("gone.txt", false, true, 9, 100, 100, true));
    entries.extend(exfat_set("clash.txt", false, true, 5, 50, 50, true));
    img[root..root + entries.len()].copy_from_slice(&entries);

    img[cluster(5)..cluster(5) + 512].fill(b'5');
    img[cluster(6)..cluster(6) + 512].fill(b'6');
    img[cluster(7)..cluster(7) + 512].fill(b'7');
    img[cluster(9)..cluster(9) + 100].fill(b'9');
    img
}

// --------------------------------------------------------------- NTFS ----

fn align8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

fn resident(type_id: u32, value: &[u8]) -> Vec<u8> {
    let len = align8(0x18 + value.len());
    let mut a = vec![0u8; len];
    put32(&mut a, 0, type_id);
    put32(&mut a, 4, len as u32);
    put16(&mut a, 10, 0x18);
    put32(&mut a, 0x10, value.len() as u32);
    put16(&mut a, 0x14, 0x18);
    a[0x18..0x18 + value.len()].copy_from_slice(value);
    a
}

fn non_resident(runlist: &[u8], clusters: u64, real: u64, flags: u16, unit: u8) -> Vec<u8> {
    let len = align8(0x40 + runlist.len() + 1);
    let mut a = vec![0u8; len];
    put32(&mut a, 0, 0x80);
    put32(&mut a, 4, len as u32);
    a[8] = 1;
    put16(&mut a, 10, 0x40);
    put16(&mut a, 12, flags);
    put64(&mut a, 0x18, clusters.saturating_sub(1));
    put16(&mut a, 0x20, 0x40);
    a[0x22] = unit;
    put64(&mut a, 0x28, clusters * 512);
    put64(&mut a, 0x30, real);
    put64(&mut a, 0x38, real);
    a[0x40..0x40 + runlist.len()].copy_from_slice(runlist);
    a
}

fn file_name(parent: u64, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut v = vec![0u8; 0x42 + units.len() * 2];
    put64(&mut v, 0, parent | (1 << 48));
    v[0x40] = units.len() as u8;
    v[0x41] = 1; // Win32
    for (i, u) in units.iter().enumerate() {
        put16(&mut v, 0x42 + i * 2, *u);
    }
    resident(0x30, &v)
}

fn standard_info() -> Vec<u8> {
    let mut v = vec![0u8; 0x30];
    let ft = 132_539_328_000_000_000u64; // 2021-01-01
    for k in 0..4 {
        put64(&mut v, k * 8, ft);
    }
    resident(0x10, &v)
}

fn record(number: u32, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut r = vec![0u8; 1024];
    r[0..4].copy_from_slice(b"FILE");
    put16(&mut r, 0x04, 0x30);
    put16(&mut r, 0x06, 0); // no update sequence array
    put16(&mut r, 0x10, 1);
    put16(&mut r, 0x14, 0x38);
    put16(&mut r, 0x16, flags);
    put32(&mut r, 0x1C, 1024);
    put32(&mut r, 0x2C, number);
    let mut at = 0x38;
    for a in attrs {
        r[at..at + a.len()].copy_from_slice(a);
        at += a.len();
    }
    put32(&mut r, at, 0xFFFF_FFFF);
    put32(&mut r, 0x18, (at + 8) as u32);
    r
}

pub const NTFS_MFT: usize = 16 * 512;
pub const NTFS_MIRROR: usize = 8 * 512;

/// NTFS: 128 sectors, 512-byte clusters, 1 KiB records, MFT at cluster 16
/// (24 records), mirror at cluster 8. Contents:
/// - `hello.txt` (16) resident "hello world"
/// - `big.bin` (17) clusters 70–72, 1500 B: 'A', 'B', 'C'
/// - deleted `gone.txt` (18) cluster 80, 100 B of 'G'
/// - `sub` (19) directory, holding `inner.txt` (20) resident "inside"
/// - `packed.txt` (21) LZNT1-compressed "abcabcabcabc" in cluster 90
pub fn ntfs() -> Vec<u8> {
    let mut img = vec![0u8; 128 * SECTOR];
    let mut boot = vec![0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    put16(&mut boot, 0x0B, 512);
    boot[0x0D] = 1;
    put64(&mut boot, 0x28, 127);
    put64(&mut boot, 0x30, 16);
    put64(&mut boot, 0x38, 8);
    boot[0x40] = 0xF6;
    boot[0x44] = 0x01;
    boot[510] = 0x55;
    boot[511] = 0xAA;
    img[..512].copy_from_slice(&boot);
    let last = img.len() - 512;
    img[last..].copy_from_slice(&boot);

    let records = [
        record(
            0,
            1,
            &[
                standard_info(),
                file_name(5, "$MFT"),
                non_resident(&[0x11, 48, 16, 0], 48, 24 * 1024, 0, 0),
            ],
        ),
        record(5, 3, &[standard_info(), file_name(5, ".")]),
        record(
            16,
            1,
            &[
                standard_info(),
                file_name(5, "hello.txt"),
                resident(0x80, b"hello world"),
            ],
        ),
        record(
            17,
            1,
            &[
                standard_info(),
                file_name(5, "big.bin"),
                non_resident(&[0x11, 3, 70, 0], 3, 1500, 0, 0),
            ],
        ),
        record(
            18,
            0,
            &[
                standard_info(),
                file_name(5, "gone.txt"),
                non_resident(&[0x11, 1, 80, 0], 1, 100, 0, 0),
            ],
        ),
        record(19, 3, &[standard_info(), file_name(5, "sub")]),
        record(
            20,
            1,
            &[
                standard_info(),
                file_name(19, "inner.txt"),
                resident(0x80, b"inside"),
            ],
        ),
        record(
            21,
            1,
            &[
                standard_info(),
                file_name(5, "packed.txt"),
                non_resident(&[0x11, 1, 90, 0x01, 15, 0], 16, 12, 0x0001, 4),
            ],
        ),
    ];
    for r in &records {
        let n = u32::from_le_bytes([r[0x2C], r[0x2D], r[0x2E], r[0x2F]]) as usize;
        let at = NTFS_MFT + n * 1024;
        img[at..at + 1024].copy_from_slice(r);
        if n < 4 {
            let at = NTFS_MIRROR + n * 1024;
            img[at..at + 1024].copy_from_slice(r);
        }
    }
    img[70 * 512..71 * 512].fill(b'A');
    img[71 * 512..72 * 512].fill(b'B');
    img[72 * 512..73 * 512].fill(b'C');
    img[80 * 512..80 * 512 + 100].fill(b'G');
    let chunk = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
    img[90 * 512..90 * 512 + chunk.len()].copy_from_slice(&chunk);
    img
}

/// Wrap a volume image in an MBR disk: partition 1 of `mbr_type` at LBA `lba`.
pub fn mbr_disk(volume: &[u8], lba: u32, mbr_type: u8) -> Vec<u8> {
    let mut disk = vec![0u8; lba as usize * SECTOR];
    let e = 446;
    disk[e + 4] = mbr_type;
    put32(&mut disk, e + 8, lba);
    put32(&mut disk, e + 12, (volume.len() / SECTOR) as u32);
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk.extend_from_slice(volume);
    disk
}
