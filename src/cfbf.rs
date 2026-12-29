//! Pure-Rust `[MS-CFB]` (Compound File Binary Format) v3 (512 B) and v4 (4096 B) reader & writer.
//!
//! Reference: Microsoft Open Specifications `[MS-CFB]` (Compound File Binary File Format).
//! Enforces strict bounds and FAT/MiniFAT cycle guards on untrusted input.

use crate::error::{BimError, BimResult};
use std::collections::{BTreeMap, BTreeSet};

pub const CFBF_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const FREESECT: u32 = 0xFFFF_FFFF;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FATSECT: u32 = 0xFFFF_FFFD;
const DIFSECT: u32 = 0xFFFF_FFFC;
const NOSTREAM: u32 = 0xFFFF_FFFF;
const MINI_STREAM_CUTOFF: usize = 4096;
const MINI_SECTOR_SIZE: usize = 64;
const MAX_CHAIN_STEPS: usize = 2_000_000;
const MAX_DIR_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfbfVersion {
    V3, // 512-byte sectors
    V4, // 4096-byte sectors
}

impl CfbfVersion {
    pub fn major(self) -> u16 {
        match self {
            CfbfVersion::V3 => 3,
            CfbfVersion::V4 => 4,
        }
    }
    pub fn sector_shift(self) -> u16 {
        match self {
            CfbfVersion::V3 => 9,
            CfbfVersion::V4 => 12,
        }
    }
    pub fn sector_size(self) -> usize {
        1usize << self.sector_shift()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Storage,
    Stream,
}

#[derive(Debug, Clone)]
pub struct CfbfEntry {
    pub path: String,
    pub kind: EntryKind,
    pub data: Vec<u8>,
}

/// In-memory representation of a `[MS-CFB]` container preserving deterministic ordering.
#[derive(Debug, Clone)]
pub struct CfbfDocument {
    pub version: CfbfVersion,
    /// Ordered map from normalized `/`-separated path (no leading slash) to entry bytes.
    /// Storages are stored with `EntryKind::Storage` and empty data.
    pub entries: BTreeMap<String, CfbfEntry>,
}

impl Default for CfbfDocument {
    fn default() -> Self {
        Self::new(CfbfVersion::V3)
    }
}

impl CfbfDocument {
    pub fn new(version: CfbfVersion) -> Self {
        Self {
            version,
            entries: BTreeMap::new(),
        }
    }

    pub fn is_cfbf(bytes: &[u8]) -> bool {
        bytes.len() >= 8 && bytes[..8] == CFBF_SIGNATURE
    }

    pub fn get_stream(&self, path: &str) -> Option<&[u8]> {
        let key = normalize_path(path);
        self.entries
            .get(&key)
            .filter(|e| e.kind == EntryKind::Stream)
            .map(|e| e.data.as_slice())
    }

    pub fn get_stream_case_insensitive(&self, path: &str) -> Option<(&str, &[u8])> {
        let needle = normalize_path(path).to_ascii_lowercase();
        self.entries
            .iter()
            .find(|(k, e)| e.kind == EntryKind::Stream && k.to_ascii_lowercase() == needle)
            .map(|(k, e)| (k.as_str(), e.data.as_slice()))
    }

    pub fn set_stream(&mut self, path: &str, data: Vec<u8>) {
        let key = normalize_path(path);
        if key.is_empty() {
            return;
        }
        // Ensure parent storages exist.
        let parts: Vec<&str> = key.split('/').collect();
        if parts.len() > 1 {
            let mut acc = String::new();
            for part in &parts[..parts.len() - 1] {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(part);
                self.entries.entry(acc.clone()).or_insert(CfbfEntry {
                    path: acc.clone(),
                    kind: EntryKind::Storage,
                    data: Vec::new(),
                });
            }
        }
        self.entries.insert(
            key.clone(),
            CfbfEntry {
                path: key,
                kind: EntryKind::Stream,
                data,
            },
        );
    }

    pub fn remove_stream(&mut self, path: &str) -> Option<Vec<u8>> {
        let key = normalize_path(path);
        self.entries.remove(&key).map(|e| e.data)
    }

    pub fn stream_paths(&self) -> Vec<&str> {
        self.entries
            .values()
            .filter(|e| e.kind == EntryKind::Stream)
            .map(|e| e.path.as_str())
            .collect()
    }

    pub fn list_prefix(&self, prefix: &str) -> Vec<(&str, &[u8])> {
        let p = normalize_path(prefix);
        let p_slash = if p.is_empty() {
            String::new()
        } else {
            format!("{p}/")
        };
        self.entries
            .iter()
            .filter(|(k, e)| {
                e.kind == EntryKind::Stream && (p_slash.is_empty() || k.starts_with(&p_slash))
            })
            .map(|(k, e)| (k.as_str(), e.data.as_slice()))
            .collect()
    }

    pub fn parse(bytes: &[u8]) -> BimResult<Self> {
        if bytes.len() < 512 {
            return Err(BimError::invalid_cfbf(
                "File shorter than 512-byte CFBF header",
            ));
        }
        if bytes[..8] != CFBF_SIGNATURE {
            return Err(BimError::invalid_cfbf("Missing MS-CFB signature"));
        }
        let minor = read_u16(bytes, 0x18);
        let major = read_u16(bytes, 0x1A);
        let byte_order = read_u16(bytes, 0x1C);
        if byte_order != 0xFFFE {
            return Err(BimError::invalid_cfbf(format!(
                "Unsupported CFBF byte order 0x{byte_order:04X}"
            )));
        }
        let sector_shift = read_u16(bytes, 0x1E);
        let version = match (major, sector_shift) {
            (3, 9) => CfbfVersion::V3,
            (4, 12) => CfbfVersion::V4,
            (_, 9) => CfbfVersion::V3,
            (_, 12) => CfbfVersion::V4,
            _ => {
                return Err(BimError::invalid_cfbf(format!(
                    "Unsupported CFBF version {major}.{minor} sector_shift={sector_shift}"
                )));
            }
        };
        let sector_size = version.sector_size();
        if bytes.len() < sector_size {
            return Err(BimError::invalid_cfbf(
                "File shorter than CFBF header sector",
            ));
        }
        let mini_shift = read_u16(bytes, 0x20);
        if mini_shift != 6 {
            return Err(BimError::invalid_cfbf(format!(
                "Unsupported mini-sector shift {mini_shift}"
            )));
        }
        let num_fat_sectors = read_u32(bytes, 0x2C) as usize;
        let first_dir_sector = read_u32(bytes, 0x30);
        let mini_cutoff = read_u32(bytes, 0x38) as usize;
        let first_minifat_sector = read_u32(bytes, 0x3C);
        let num_minifat_sectors = read_u32(bytes, 0x40) as usize;
        let first_difat_sector = read_u32(bytes, 0x44);
        let num_difat_sectors = read_u32(bytes, 0x48) as usize;

        let max_sectors = (bytes.len().saturating_sub(sector_size)) / sector_size + 1;

        // 1. Collect FAT sector indices from header DIFAT (109 entries) + DIFAT chain.
        let mut fat_sector_ids: Vec<u32> = Vec::with_capacity(num_fat_sectors.min(4096));
        for i in 0..109 {
            let sid = read_u32(bytes, 0x4C + i * 4);
            if sid != FREESECT && sid != ENDOFCHAIN {
                fat_sector_ids.push(sid);
            }
        }
        let mut difat_sid = first_difat_sector;
        let mut seen_difat = BTreeSet::new();
        let entries_per_sector = sector_size / 4;
        for _ in 0..num_difat_sectors.min(max_sectors) {
            if difat_sid == ENDOFCHAIN || difat_sid == FREESECT {
                break;
            }
            if !seen_difat.insert(difat_sid) {
                return Err(BimError::invalid_cfbf("Cycle detected in DIFAT chain"));
            }
            let off = sector_offset(difat_sid, sector_size, bytes.len())?;
            for j in 0..(entries_per_sector - 1) {
                let sid = read_u32(bytes, off + j * 4);
                if sid != FREESECT && sid != ENDOFCHAIN {
                    fat_sector_ids.push(sid);
                }
            }
            difat_sid = read_u32(bytes, off + (entries_per_sector - 1) * 4);
        }

        // 2. Build FAT table.
        let mut fat: Vec<u32> = Vec::with_capacity(fat_sector_ids.len() * entries_per_sector);
        for &fsid in fat_sector_ids
            .iter()
            .take(num_fat_sectors.max(fat_sector_ids.len()))
        {
            let off = sector_offset(fsid, sector_size, bytes.len())?;
            for j in 0..entries_per_sector {
                fat.push(read_u32(bytes, off + j * 4));
            }
        }

        // 3. Read directory stream.
        let dir_bytes = read_chain(bytes, &fat, first_dir_sector, sector_size, None)?;
        let dir_count = dir_bytes.len() / 128;
        if dir_count == 0 || dir_count > MAX_DIR_ENTRIES {
            return Err(BimError::invalid_cfbf(format!(
                "Invalid CFBF directory entry count {dir_count}"
            )));
        }

        #[derive(Clone)]
        struct RawDir {
            name: String,
            obj_type: u8,
            left: u32,
            right: u32,
            child: u32,
            start_sector: u32,
            size: u64,
        }

        let mut dirs: Vec<RawDir> = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let base = i * 128;
            let name_len = (read_u16(&dir_bytes, base + 64) as usize).min(64);
            let units = if name_len >= 2 { (name_len - 2) / 2 } else { 0 };
            let mut utf16 = Vec::with_capacity(units);
            for u in 0..units {
                utf16.push(read_u16(&dir_bytes, base + u * 2));
            }
            let name = String::from_utf16_lossy(&utf16);
            let obj_type = dir_bytes[base + 66];
            let left = read_u32(&dir_bytes, base + 68);
            let right = read_u32(&dir_bytes, base + 72);
            let child = read_u32(&dir_bytes, base + 76);
            let start_sector = read_u32(&dir_bytes, base + 116);
            let raw_size = if version == CfbfVersion::V3 {
                read_u32(&dir_bytes, base + 120) as u64
            } else {
                read_u64(&dir_bytes, base + 120)
            };
            dirs.push(RawDir {
                name,
                obj_type,
                left,
                right,
                child,
                start_sector,
                size: raw_size,
            });
        }

        // 4. Read MiniFAT and root mini-stream (if present).
        let minifat_bytes = if num_minifat_sectors > 0 && first_minifat_sector != ENDOFCHAIN {
            read_chain(bytes, &fat, first_minifat_sector, sector_size, None).unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut minifat: Vec<u32> = Vec::with_capacity(minifat_bytes.len() / 4);
        for chunk in minifat_bytes.chunks_exact(4) {
            minifat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }

        let root_mini_stream = if dirs[0].obj_type == 5
            && dirs[0].start_sector != ENDOFCHAIN
            && dirs[0].start_sector != FREESECT
            && dirs[0].size > 0
        {
            read_chain(
                bytes,
                &fat,
                dirs[0].start_sector,
                sector_size,
                Some(dirs[0].size as usize),
            )
            .unwrap_or_default()
        } else {
            Vec::new()
        };

        // 5. Traverse directory tree starting at root's child.
        let mut doc = CfbfDocument::new(version);
        let mut visited_nodes = BTreeSet::new();
        let mut stack: Vec<(u32, String)> = Vec::new();
        if dirs[0].child != NOSTREAM && (dirs[0].child as usize) < dirs.len() {
            stack.push((dirs[0].child, String::new()));
        }

        while let Some((idx, parent_path)) = stack.pop() {
            if idx == NOSTREAM || (idx as usize) >= dirs.len() {
                continue;
            }
            if !visited_nodes.insert(idx) {
                continue;
            }
            let node = &dirs[idx as usize];
            if node.left != NOSTREAM && (node.left as usize) < dirs.len() {
                stack.push((node.left, parent_path.clone()));
            }
            if node.right != NOSTREAM && (node.right as usize) < dirs.len() {
                stack.push((node.right, parent_path.clone()));
            }
            if node.obj_type == 0 {
                continue;
            }
            let full_path = if parent_path.is_empty() {
                node.name.clone()
            } else {
                format!("{parent_path}/{}", node.name)
            };
            match node.obj_type {
                1 => {
                    // Storage
                    doc.entries.insert(
                        full_path.clone(),
                        CfbfEntry {
                            path: full_path.clone(),
                            kind: EntryKind::Storage,
                            data: Vec::new(),
                        },
                    );
                    if node.child != NOSTREAM && (node.child as usize) < dirs.len() {
                        stack.push((node.child, full_path));
                    }
                }
                2 => {
                    // Stream
                    let size = node.size as usize;
                    let data = if size == 0
                        || node.start_sector == ENDOFCHAIN
                        || node.start_sector == FREESECT
                    {
                        Vec::new()
                    } else if size < mini_cutoff
                        && !minifat.is_empty()
                        && !root_mini_stream.is_empty()
                    {
                        read_mini_chain(&root_mini_stream, &minifat, node.start_sector, size)?
                    } else {
                        read_chain(bytes, &fat, node.start_sector, sector_size, Some(size))?
                    };
                    doc.entries.insert(
                        full_path.clone(),
                        CfbfEntry {
                            path: full_path,
                            kind: EntryKind::Stream,
                            data,
                        },
                    );
                }
                _ => {}
            }
        }

        Ok(doc)
    }

    /// Deterministically serialize this container to valid `[MS-CFB]` bytes.
    pub fn serialize(&self) -> BimResult<Vec<u8>> {
        let sector_size = self.version.sector_size();
        let entries_per_fat_sector = sector_size / 4;

        // Automatically upgrade to V4 if any stream exceeds 2 GiB (not expected in typical use).
        let mut mini_data: Vec<u8> = Vec::new();
        let mut minifat: Vec<u32> = Vec::new();
        let mut regular_sectors: Vec<Vec<u8>> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();

        let alloc_regular =
            |data: &[u8], regular_sectors: &mut Vec<Vec<u8>>, fat: &mut Vec<u32>| -> u32 {
                if data.is_empty() {
                    return ENDOFCHAIN;
                }
                let start = regular_sectors.len() as u32;
                let num = data.len().div_ceil(sector_size);
                for i in 0..num {
                    let lo = i * sector_size;
                    let hi = (lo + sector_size).min(data.len());
                    let mut sec = vec![0u8; sector_size];
                    sec[..hi - lo].copy_from_slice(&data[lo..hi]);
                    let sid = regular_sectors.len() as u32;
                    regular_sectors.push(sec);
                    fat.push(if i + 1 == num { ENDOFCHAIN } else { sid + 1 });
                }
                start
            };

        let alloc_mini = |data: &[u8], mini_data: &mut Vec<u8>, minifat: &mut Vec<u32>| -> u32 {
            if data.is_empty() {
                return ENDOFCHAIN;
            }
            let start = minifat.len() as u32;
            let num = data.len().div_ceil(MINI_SECTOR_SIZE);
            for i in 0..num {
                let lo = i * MINI_SECTOR_SIZE;
                let hi = (lo + MINI_SECTOR_SIZE).min(data.len());
                let mut sec = vec![0u8; MINI_SECTOR_SIZE];
                sec[..hi - lo].copy_from_slice(&data[lo..hi]);
                mini_data.extend_from_slice(&sec);
                let msid = minifat.len() as u32;
                minifat.push(if i + 1 == num { ENDOFCHAIN } else { msid + 1 });
            }
            start
        };

        // 1. Build directory hierarchy.
        #[derive(Default)]
        struct DirBuilder {
            name: String,
            obj_type: u8, // 5=root, 1=storage, 2=stream
            start_sector: u32,
            size: u64,
            children: BTreeMap<String, usize>,
            left: u32,
            right: u32,
            child: u32,
            color: u8,
        }

        let mut nodes: Vec<DirBuilder> = vec![DirBuilder {
            name: "Root Entry".to_string(),
            obj_type: 5,
            start_sector: ENDOFCHAIN,
            size: 0,
            left: NOSTREAM,
            right: NOSTREAM,
            child: NOSTREAM,
            color: 1, // black
            children: BTreeMap::new(),
        }];

        // Sort deterministically by path depth then name.
        let mut all_entries: Vec<&CfbfEntry> = self.entries.values().collect();
        all_entries.sort_by(|a, b| {
            let da = a.path.matches('/').count();
            let db = b.path.matches('/').count();
            da.cmp(&db).then_with(|| a.path.cmp(&b.path))
        });

        for entry in all_entries {
            let parts: Vec<&str> = entry.path.split('/').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for (i, part) in parts.iter().enumerate() {
                let is_last = i + 1 == parts.len();
                if !is_last || entry.kind == EntryKind::Storage {
                    if let Some(&next) = nodes[cur].children.get(*part) {
                        cur = next;
                    } else {
                        let new_idx = nodes.len();
                        nodes.push(DirBuilder {
                            name: (*part).to_string(),
                            obj_type: 1,
                            start_sector: ENDOFCHAIN,
                            size: 0,
                            left: NOSTREAM,
                            right: NOSTREAM,
                            child: NOSTREAM,
                            color: 1,
                            children: BTreeMap::new(),
                        });
                        nodes[cur].children.insert((*part).to_string(), new_idx);
                        cur = new_idx;
                    }
                } else {
                    let (start_sector, size) = if entry.data.is_empty() {
                        (ENDOFCHAIN, 0)
                    } else if entry.data.len() < MINI_STREAM_CUTOFF {
                        (
                            alloc_mini(&entry.data, &mut mini_data, &mut minifat),
                            entry.data.len() as u64,
                        )
                    } else {
                        (
                            alloc_regular(&entry.data, &mut regular_sectors, &mut fat),
                            entry.data.len() as u64,
                        )
                    };
                    let new_idx = nodes.len();
                    nodes.push(DirBuilder {
                        name: (*part).to_string(),
                        obj_type: 2,
                        start_sector,
                        size,
                        left: NOSTREAM,
                        right: NOSTREAM,
                        child: NOSTREAM,
                        color: 1,
                        children: BTreeMap::new(),
                    });
                    nodes[cur].children.insert((*part).to_string(), new_idx);
                }
            }
        }

        // Build balanced binary search trees (red-black color=black for valid CFBF readers)
        // ordered by `[MS-CFB]` §2.6.4 name comparison (UTF-16 length first, then uppercase).
        let child_lists: Vec<Vec<usize>> = nodes
            .iter()
            .map(|n| n.children.values().copied().collect())
            .collect();
        for (parent_idx, mut kids) in child_lists.into_iter().enumerate() {
            if kids.is_empty() {
                continue;
            }
            kids.sort_by(|&a, &b| cmp_cfb_names(&nodes[a].name, &nodes[b].name));
            fn build_bst(kids: &[usize], nodes: &mut [DirBuilder]) -> u32 {
                if kids.is_empty() {
                    return NOSTREAM;
                }
                let mid = kids.len() / 2;
                let root = kids[mid];
                let left = build_bst(&kids[..mid], nodes);
                let right = build_bst(&kids[mid + 1..], nodes);
                nodes[root].left = left;
                nodes[root].right = right;
                nodes[root].color = 1;
                root as u32
            }
            let child_root = build_bst(&kids, &mut nodes);
            nodes[parent_idx].child = child_root;
        }

        // 2. Write mini-stream into regular sectors (referenced by Root Entry).
        if !mini_data.is_empty() {
            let root_start = alloc_regular(&mini_data, &mut regular_sectors, &mut fat);
            nodes[0].start_sector = root_start;
            nodes[0].size = mini_data.len() as u64;
        }

        // 3. Write MiniFAT sectors.
        let (first_minifat_sector, num_minifat_sectors) = if !minifat.is_empty() {
            let mut buf = Vec::with_capacity(minifat.len() * 4);
            for v in &minifat {
                buf.extend_from_slice(&v.to_le_bytes());
            }
            // Pad remaining slots with FREESECT.
            let rem = (sector_size - (buf.len() % sector_size)) % sector_size;
            for _ in 0..(rem / 4) {
                buf.extend_from_slice(&FREESECT.to_le_bytes());
            }
            let start = alloc_regular(&buf, &mut regular_sectors, &mut fat);
            let count = buf.len() / sector_size;
            (start, count as u32)
        } else {
            (ENDOFCHAIN, 0u32)
        };

        // 4. Write Directory sectors.
        let mut dir_bytes = vec![0u8; nodes.len() * 128];
        for (i, node) in nodes.iter().enumerate() {
            let base = i * 128;
            let mut u16_name: Vec<u16> = node.name.encode_utf16().take(31).collect();
            u16_name.push(0);
            for (j, unit) in u16_name.iter().enumerate() {
                dir_bytes[base + j * 2..base + j * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let byte_len = (u16_name.len() * 2) as u16;
            dir_bytes[base + 64..base + 66].copy_from_slice(&byte_len.to_le_bytes());
            dir_bytes[base + 66] = node.obj_type;
            dir_bytes[base + 67] = node.color;
            dir_bytes[base + 68..base + 72].copy_from_slice(&node.left.to_le_bytes());
            dir_bytes[base + 72..base + 76].copy_from_slice(&node.right.to_le_bytes());
            dir_bytes[base + 76..base + 80].copy_from_slice(&node.child.to_le_bytes());
            dir_bytes[base + 116..base + 120].copy_from_slice(&node.start_sector.to_le_bytes());
            let sz_bytes = if self.version == CfbfVersion::V3 {
                (node.size as u32 as u64).to_le_bytes()
            } else {
                node.size.to_le_bytes()
            };
            dir_bytes[base + 120..base + 128].copy_from_slice(&sz_bytes);
        }
        let first_dir_sector = alloc_regular(&dir_bytes, &mut regular_sectors, &mut fat);
        let num_dir_sectors = if self.version == CfbfVersion::V4 {
            dir_bytes.len().div_ceil(sector_size) as u32
        } else {
            0
        };

        // 5. Solve fixed-point number of FAT and DIFAT sectors.
        let base_sectors = regular_sectors.len();
        let mut num_fat = 1usize;
        let mut num_difat = 0usize;
        loop {
            let total = base_sectors + num_fat + num_difat;
            let needed_fat = total.div_ceil(entries_per_fat_sector);
            let needed_difat = if needed_fat <= 109 {
                0
            } else {
                (needed_fat - 109).div_ceil(entries_per_fat_sector - 1)
            };
            if needed_fat == num_fat && needed_difat == num_difat {
                break;
            }
            num_fat = needed_fat;
            num_difat = needed_difat;
        }

        // Allocate FAT sector IDs.
        let mut fat_sids = Vec::with_capacity(num_fat);
        for _ in 0..num_fat {
            let sid = regular_sectors.len() as u32;
            regular_sectors.push(vec![0u8; sector_size]);
            fat.push(FATSECT);
            fat_sids.push(sid);
        }

        // Allocate DIFAT sector IDs (if > 109 FAT sectors).
        let mut difat_sids = Vec::with_capacity(num_difat);
        for _ in 0..num_difat {
            let sid = regular_sectors.len() as u32;
            regular_sectors.push(vec![0u8; sector_size]);
            fat.push(DIFSECT);
            difat_sids.push(sid);
        }

        // Pad FAT to full sector boundary with FREESECT.
        while fat.len() < num_fat * entries_per_fat_sector {
            fat.push(FREESECT);
        }

        // Write FAT tables into allocated FAT sectors.
        for (i, &fsid) in fat_sids.iter().enumerate() {
            let sec = &mut regular_sectors[fsid as usize];
            for j in 0..entries_per_fat_sector {
                let val = fat[i * entries_per_fat_sector + j];
                sec[j * 4..j * 4 + 4].copy_from_slice(&val.to_le_bytes());
            }
        }

        // Write DIFAT chain sectors if needed.
        if !difat_sids.is_empty() {
            let extra = &fat_sids[109..];
            let per_difat = entries_per_fat_sector - 1;
            for (i, &dsid) in difat_sids.iter().enumerate() {
                let sec = &mut regular_sectors[dsid as usize];
                for j in 0..per_difat {
                    let val = extra.get(i * per_difat + j).copied().unwrap_or(FREESECT);
                    sec[j * 4..j * 4 + 4].copy_from_slice(&val.to_le_bytes());
                }
                let next = if i + 1 < difat_sids.len() {
                    difat_sids[i + 1]
                } else {
                    ENDOFCHAIN
                };
                sec[per_difat * 4..per_difat * 4 + 4].copy_from_slice(&next.to_le_bytes());
            }
        }

        // 6. Emit Header + Sectors.
        let mut out = vec![0u8; sector_size + regular_sectors.len() * sector_size];
        out[0..8].copy_from_slice(&CFBF_SIGNATURE);
        out[0x18..0x1A].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
        out[0x1A..0x1C].copy_from_slice(&self.version.major().to_le_bytes());
        out[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        out[0x1E..0x20].copy_from_slice(&self.version.sector_shift().to_le_bytes());
        out[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // mini sector shift
        out[0x28..0x2C].copy_from_slice(&num_dir_sectors.to_le_bytes());
        out[0x2C..0x30].copy_from_slice(&(num_fat as u32).to_le_bytes());
        out[0x30..0x34].copy_from_slice(&first_dir_sector.to_le_bytes());
        out[0x38..0x3C].copy_from_slice(&(MINI_STREAM_CUTOFF as u32).to_le_bytes());
        out[0x3C..0x40].copy_from_slice(&first_minifat_sector.to_le_bytes());
        out[0x40..0x44].copy_from_slice(&num_minifat_sectors.to_le_bytes());
        let first_difat = difat_sids.first().copied().unwrap_or(ENDOFCHAIN);
        out[0x44..0x48].copy_from_slice(&first_difat.to_le_bytes());
        out[0x48..0x4C].copy_from_slice(&(num_difat as u32).to_le_bytes());

        for i in 0..109 {
            let val = fat_sids.get(i).copied().unwrap_or(FREESECT);
            out[0x4C + i * 4..0x4C + i * 4 + 4].copy_from_slice(&val.to_le_bytes());
        }

        for (i, sec) in regular_sectors.iter().enumerate() {
            let start = sector_size + i * sector_size;
            out[start..start + sector_size].copy_from_slice(sec);
        }

        Ok(out)
    }
}

fn normalize_path(p: &str) -> String {
    p.trim().replace('\\', "/").trim_matches('/').to_string()
}

fn cmp_cfb_names(a: &str, b: &str) -> std::cmp::Ordering {
    let ua: Vec<u16> = a.encode_utf16().collect();
    let ub: Vec<u16> = b.encode_utf16().collect();
    ua.len().cmp(&ub.len()).then_with(|| {
        for (ca, cb) in ua.iter().zip(ub.iter()) {
            let la = char::from_u32(*ca as u32)
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or('\0') as u32;
            let lb = char::from_u32(*cb as u32)
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or('\0') as u32;
            if la != lb {
                return la.cmp(&lb);
            }
        }
        ua.cmp(&ub)
    })
}

fn sector_offset(sid: u32, sector_size: usize, file_len: usize) -> BimResult<usize> {
    let off = (sid as usize)
        .checked_add(1)
        .and_then(|s| s.checked_mul(sector_size))
        .ok_or_else(|| BimError::invalid_cfbf("Sector offset overflow"))?;
    if off + sector_size > file_len {
        return Err(BimError::invalid_cfbf(format!(
            "Sector {sid} out of bounds (offset {off}, file_len {file_len})"
        )));
    }
    Ok(off)
}

fn read_chain(
    bytes: &[u8],
    fat: &[u32],
    start: u32,
    sector_size: usize,
    limit: Option<usize>,
) -> BimResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut sid = start;
    let mut seen = BTreeSet::new();
    let mut steps = 0usize;
    while sid != ENDOFCHAIN && sid != FREESECT {
        if steps >= MAX_CHAIN_STEPS {
            return Err(BimError::limit_exceeded("FAT chain exceeded safety cap"));
        }
        if !seen.insert(sid) {
            return Err(BimError::invalid_cfbf(format!(
                "Cycle detected in FAT chain at sector {sid}"
            )));
        }
        let off = sector_offset(sid, sector_size, bytes.len())?;
        if let Some(lim) = limit {
            let rem = lim.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            let take = rem.min(sector_size);
            out.extend_from_slice(&bytes[off..off + take]);
        } else {
            out.extend_from_slice(&bytes[off..off + sector_size]);
        }
        sid = *fat.get(sid as usize).unwrap_or(&ENDOFCHAIN);
        steps += 1;
    }
    Ok(out)
}

fn read_mini_chain(
    mini_stream: &[u8],
    minifat: &[u32],
    start: u32,
    size: usize,
) -> BimResult<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut msid = start;
    let mut seen = BTreeSet::new();
    let mut steps = 0usize;
    while msid != ENDOFCHAIN && msid != FREESECT && out.len() < size {
        if steps >= MAX_CHAIN_STEPS {
            return Err(BimError::limit_exceeded(
                "MiniFAT chain exceeded safety cap",
            ));
        }
        if !seen.insert(msid) {
            return Err(BimError::invalid_cfbf(format!(
                "Cycle detected in MiniFAT chain at sector {msid}"
            )));
        }
        let off = (msid as usize)
            .checked_mul(MINI_SECTOR_SIZE)
            .ok_or_else(|| BimError::invalid_cfbf("Mini-sector offset overflow"))?;
        if off >= mini_stream.len() {
            return Err(BimError::invalid_cfbf(format!(
                "Mini-sector {msid} out of bounds"
            )));
        }
        let rem = size - out.len();
        let take = rem.min(MINI_SECTOR_SIZE).min(mini_stream.len() - off);
        out.extend_from_slice(&mini_stream[off..off + take]);
        msid = *minifat.get(msid as usize).unwrap_or(&ENDOFCHAIN);
        steps += 1;
    }
    Ok(out)
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
