//! Real binary stream decoders and surgical patchers for `[MS-CFB]` BIM containers.
//!
//! Handles:
//! - `Global/ElemTable` (`<HI` header + `28`-byte 32-bit `<=2023` and `40`-byte 64-bit `2024+` rows)
//! - `Global/PartitionTable` (workset GUIDs and UTF-16LE names)
//! - `Partitions/*` self-framing record streams:
//!   - Section 1 (`ElemRecHeader` table with resync on header magic + exact 48-byte IEEE-754
//!     `f64` world-space 3D bounding boxes in decimal feet)
//!   - Section 2 (element bodies with ASCII/Hebrew UTF-16LE strings and `f64` measurements)
//! - Surgical same-version binary patching directly on 48-byte bbox slots (`MoveWall`,
//!   `MoveOpening`, `ResizeOpening`, `UpdateWall`, `EditSlab`, `SetParameter`, `DeleteElement`)
//!   using `reencode_multi_member_deflate` so untouched compressed members and untouched CFBF
//!   streams remain bit-for-bit identical.

use crate::db::{
    classify_fixture_kind, ft_to_m, m_to_ft, BimElement, BimElementKind, CompoundLayer,
    ElemTableEntry, FamilySymbolRecord, PartitionTableEntry,
};
use crate::error::{BimError, BimResult};
use crate::grep::{build_wall_grep, extrude_polygon_prism};
use crate::paging::{
    decode_multi_member_deflate, reencode_multi_member_deflate, PagedDeflateStream,
};
use std::collections::{BTreeMap, BTreeSet};

/// Bounded per-partition inflation cap (768 MiB) so large multi-discipline containers stay safe.
pub const MAX_PART_INFLATE: usize = 768 * 1024 * 1024;

// Standard negative i32 category IDs observed in binary element headers.
pub const CAT_WALLS: i32 = -2_000_011;
pub const CAT_WINDOWS: i32 = -2_000_014;
pub const CAT_DOORS: i32 = -2_000_023;
pub const CAT_FLOORS: i32 = -2_000_032;
pub const CAT_ROOFS: i32 = -2_000_035;
pub const CAT_CEILINGS: i32 = -2_000_038;
pub const CAT_FURNITURE_SYSTEMS: i32 = -2_001_100;
pub const CAT_FURNITURE: i32 = -2_000_080;
pub const CAT_COLUMNS: i32 = -2_000_100;
pub const CAT_STAIRS: i32 = -2_000_120;
pub const CAT_RAILINGS: i32 = -2_000_126;
pub const CAT_ROOMS: i32 = -2_000_160;
pub const CAT_CURTAIN_PANELS: i32 = -2_000_170;
pub const CAT_CURTAIN_MULLIONS: i32 = -2_000_171;
pub const CAT_LEVELS: i32 = -2_000_240;
pub const CAT_GRIDS: i32 = -2_000_530;
pub const CAT_STAIRS_RUNS: i32 = -2_000_919;
pub const CAT_STAIRS_LANDINGS: i32 = -2_000_921;
pub const CAT_CASEWORK: i32 = -2_001_000;
pub const CAT_PLUMBING: i32 = -2_001_160;
pub const CAT_WALL_SWEEPS: i32 = -2_001_268;
pub const CAT_FRAMING: i32 = -2_001_320;
pub const CAT_STRUCTURAL_COLUMNS: i32 = -2_001_330;
pub const CAT_SPECIALITY: i32 = -2_001_350;

/// Surgical patch instruction resolved for a real binary element.
#[derive(Debug, Clone)]
pub enum RealBimEdit {
    MoveXy {
        element_id: String,
        dx_m: f64,
        dy_m: f64,
    },
    SetSize {
        element_id: String,
        width_m: Option<f64>,
        height_m: Option<f64>,
    },
    SetPrimaryF64 {
        element_id: String,
        value_m: f64,
    },
    Delete {
        element_id: String,
    },
}

/// Section 1 `ElemRecHeader` observation.
#[derive(Debug, Clone)]
pub struct HeaderInfo {
    pub eid: u64,
    pub cat: i32,
    pub body_start: usize,
    pub body_end: usize,
    /// Inflated byte offset of the 48-byte `[min_x, min_y, min_z, max_x, max_y, max_z]` bbox.
    pub bbox_off: Option<usize>,
    /// World-space bounding box in metres `[min_x, min_y, min_z, max_x, max_y, max_z]`.
    pub bbox_m: Option<[f64; 6]>,
    /// Candidate element IDs referenced in this header (type/level/host).
    pub refs: Vec<u64>,
    /// True when the record does not belong to a specific view (`owner_view == -1`).
    pub owner_view_is_none: bool,
    /// Record length of the header body (used to distinguish Level instances vs type rows).
    pub body_len: usize,
    /// Raw class/type flag slot at body[26..28].
    pub class_tag: i16,
    /// Design option element ID at body[38..46] for 64-bit records (`-1` = main model).
    pub design_option_id: i64,
}

/// Metadata about a decoded real binary `Partitions/*` record for surgical patching.
#[derive(Debug, Clone)]
pub struct RealRecordSpan {
    pub element_id: u64,
    pub category: i32,
    pub body_start: usize,
    pub body_end: usize,
    pub primary_f64_off: Option<usize>,
    pub bbox_f64_off: Option<usize>,
    pub frame_start: usize,
    pub frame_end: usize,
}

#[derive(Debug, Clone)]
pub struct DecodedRealPartition {
    pub stream_path: String,
    pub partition_id: u32,
    pub survey_offset_m: [f64; 3],
    pub elements: Vec<BimElement>,
    pub family_symbols: Vec<FamilySymbolRecord>,
    pub opaque_record_count: usize,
    pub spans: BTreeMap<String, RealRecordSpan>,
}

/// Decode real binary `Global/ElemTable` (`<HI` header + `28B` or `40B` rows).
pub fn decode_real_elem_table(
    raw: &[u8],
    format_year: u16,
) -> Option<(usize, bool, Vec<ElemTableEntry>)> {
    let stream = decode_multi_member_deflate(raw, 64 * 1024 * 1024)?;
    let data = &stream.inflated;
    if data.len() < 6 {
        return None;
    }
    let _schema_tag = u16::from_le_bytes([data[0], data[1]]);
    let count = u32::from_le_bytes([data[2], data[3], data[4], data[5]]) as usize;
    if count == 0 || count > 2_000_000 {
        return None;
    }
    let rem = data.len() - 6;
    let rec_w = if rem >= count * 40 && rem < count * 44 {
        40
    } else if rem >= count * 28 && rem < count * 32 {
        28
    } else if format_year >= 2024 && rem >= count * 40 {
        40
    } else if rem >= count * 28 {
        28
    } else {
        return None;
    };
    let is_64 = rec_w == 40;
    let has_dup_id_layout = is_64 && data.len() >= 6 + 40 && {
        let id0 = u64::from_le_bytes(data[6..14].try_into().unwrap());
        let id0_dup = u64::from_le_bytes(data[26..34].try_into().unwrap());
        id0 > 0 && id0 < (1u64 << 52) && id0 == id0_dup
    };
    let mut entries = Vec::with_capacity(count.min(250_000));
    let mut off = 6usize;
    if has_dup_id_layout {
        let mut seen = BTreeSet::new();
        while off + 40 <= data.len() && entries.len() < count.saturating_add(4096) {
            let id = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
            let id_dup = u64::from_le_bytes(data[off + 20..off + 28].try_into().unwrap());
            if id > 0 && id < (1u64 << 52) && id == id_dup {
                let b = &data[off..off + 40];
                if seen.insert(id) {
                    entries.push(ElemTableEntry {
                        element_id: id,
                        partition_id: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
                        episode: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
                        flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
                        bbox_ft: [0.0; 6],
                    });
                }
                off += 40;
            } else {
                let max_scan = (off + 16_384).min(data.len().saturating_sub(40));
                let mut found = false;
                let mut scan = off + 1;
                while scan <= max_scan {
                    let a = u64::from_le_bytes(data[scan..scan + 8].try_into().unwrap());
                    let b = u64::from_le_bytes(data[scan + 20..scan + 28].try_into().unwrap());
                    if a > 0 && a < (1u64 << 52) && a == b {
                        off = scan;
                        found = true;
                        break;
                    }
                    scan += 1;
                }
                if !found {
                    off += 16_384;
                }
            }
        }
    } else {
        for _ in 0..count {
            if off + rec_w > data.len() {
                break;
            }
            let b = &data[off..off + rec_w];
            let entry = if is_64 {
                let id = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let flags = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let episode = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
                let part = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
                ElemTableEntry {
                    element_id: id,
                    partition_id: part,
                    episode,
                    flags,
                    bbox_ft: [0.0; 6],
                }
            } else {
                let id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
                let part = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let episode = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let flags = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                ElemTableEntry {
                    element_id: id,
                    partition_id: part,
                    episode,
                    flags,
                    bbox_ft: [0.0; 6],
                }
            };
            entries.push(entry);
            off += rec_w;
        }
    }
    Some((rec_w, is_64, entries))
}

/// Decode real binary `Global/PartitionTable` (`<HI` header + workset GUIDs + UTF-16LE names).
pub fn decode_real_partition_table(raw: &[u8]) -> Vec<PartitionTableEntry> {
    let Some(stream) = decode_multi_member_deflate(raw, 4 * 1024 * 1024) else {
        return Vec::new();
    };
    let data = &stream.inflated;
    if data.len() < 8 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([data[2], data[3], data[4], data[5]]) as usize;
    let names = extract_utf16_strings(data, 2, 80);
    let n = count.max(1).min(names.len().max(1)).min(128);
    let mut out = Vec::with_capacity(n);
    for (idx, (_off, name)) in names.into_iter().take(n).enumerate() {
        out.push(PartitionTableEntry {
            partition_id: idx as u32,
            stream_name: format!("Partitions/{idx}"),
            element_count: 0,
            is_opaque: name.is_empty(),
        });
    }
    if out.is_empty() && count > 0 {
        out.push(PartitionTableEntry {
            partition_id: 0,
            stream_name: "Partitions/0".into(),
            element_count: 0,
            is_opaque: false,
        });
    }
    out
}

/// Cross-partition label and element-reference graph gathered in pass 1.
#[derive(Debug, Clone, Default)]
pub struct GlobalLabelGraph {
    pub labels_by_eid: BTreeMap<u64, Vec<String>>,
    pub refs_by_eid: BTreeMap<u64, Vec<u64>>,
    pub datum_eids: BTreeSet<u64>,
    pub level_elev_m_by_eid: BTreeMap<u64, (String, f64)>,
}

/// Pass 1: collect clean UTF-16LE labels and `ElemTable`-validated header references from a
/// partition stream, then immediately drop the inflated buffer to keep memory bounded.
pub fn prescan_real_partition_labels(
    raw: &[u8],
    is_64bit: bool,
    valid_eids: Option<&BTreeSet<u64>>,
    graph: &mut GlobalLabelGraph,
) {
    let Some(stream) = decode_multi_member_deflate(raw, MAX_PART_INFLATE) else {
        return;
    };
    let data = &stream.inflated;
    if data.len() < 32 {
        return;
    }
    let (headers, s2_ranges) = scan_section1_headers(data, is_64bit, valid_eids);
    let has_s1_headers = headers.len() >= 4;
    let blocks = if has_s1_headers {
        walk_framed_blocks_in_ranges(data, &s2_ranges, is_64bit)
    } else {
        walk_framed_blocks(data, 0, is_64bit)
    };
    let mut blocks_by_eid: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for &(eid, _fs, bstart, bend, _fe) in &blocks {
        blocks_by_eid.insert(eid, (bstart, bend));
        let lbls = extract_clean_labels(&data[bstart..bend]);
        if !lbls.is_empty() {
            graph.labels_by_eid.entry(eid).or_insert(lbls);
        }
    }
    for h in headers {
        if matches!(h.cat, CAT_LEVELS | CAT_ROOMS | CAT_GRIDS) {
            graph.datum_eids.insert(h.eid);
            if h.cat == CAT_LEVELS && h.owner_view_is_none && (is_64bit || h.class_tag != -32768) {
                if let Some(&(bs, be)) = blocks_by_eid.get(&h.eid) {
                    if be.saturating_sub(bs) >= 400 {
                        let own_lbls: Vec<String> = graph
                            .labels_by_eid
                            .get(&h.eid)
                            .map(|v| {
                                v.iter()
                                    .filter(|s| !is_datum_head_label(s))
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !own_lbls.is_empty()
                            || graph.labels_by_eid.get(&h.eid).is_none_or(|v| v.is_empty())
                        {
                            let (_, elev_ft) = extract_level_elevation_ft(&data[bs..be], bs);
                            let name = own_lbls.into_iter().next().unwrap_or_default();
                            graph
                                .level_elev_m_by_eid
                                .insert(h.eid, (name, ft_to_m(elev_ft)));
                        }
                    }
                }
            }
        }
        if !h.refs.is_empty() {
            graph.refs_by_eid.entry(h.eid).or_insert(h.refs);
        }
    }
}

/// Decode a real binary `Partitions/*` stream into structured `BimElement`s and record spans.
pub fn decode_real_partition(
    raw: &[u8],
    stream_path: &str,
    format_year: u16,
    is_64bit: bool,
) -> Option<DecodedRealPartition> {
    decode_real_partition_with_graph(raw, stream_path, format_year, is_64bit, None, None)
}

/// Decode a real binary `Partitions/*` stream using an optional `ElemTable` ID allow-list
/// and cross-partition label graph so instance types, families, and rooms resolve accurately.
pub fn decode_real_partition_with_graph(
    raw: &[u8],
    stream_path: &str,
    format_year: u16,
    is_64bit: bool,
    valid_eids: Option<&BTreeSet<u64>>,
    global_graph: Option<&GlobalLabelGraph>,
) -> Option<DecodedRealPartition> {
    let stream = decode_multi_member_deflate(raw, MAX_PART_INFLATE)?;
    let data = &stream.inflated;
    if data.len() < 32 {
        return None;
    }

    let partition_id = stream_path
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    // 1. Parse Section 1 (`ElemRecHeader`) with resync on header magic + 48B 3D world BBoxes.
    let (headers, s2_ranges) = scan_section1_headers(data, is_64bit, valid_eids);
    let has_s1_headers = headers.len() >= 4;

    // 2. Walk self-framed `[eid][hash][rlen][body][rlen]` blocks across all Section 2 ranges.
    let blocks = if has_s1_headers {
        walk_framed_blocks_in_ranges(data, &s2_ranges, is_64bit)
    } else {
        walk_framed_blocks(data, 0, is_64bit)
    };
    if blocks.is_empty() && headers.is_empty() {
        return None;
    }

    if has_s1_headers {
        return build_from_s1_headers(
            data,
            stream_path,
            partition_id,
            format_year,
            is_64bit,
            &headers,
            &blocks,
            valid_eids,
            global_graph,
        );
    }

    build_from_direct_blocks(data, stream_path, partition_id, format_year, &blocks)
}

#[allow(clippy::too_many_arguments)]
fn build_from_s1_headers(
    data: &[u8],
    stream_path: &str,
    partition_id: u32,
    format_year: u16,
    is_64bit: bool,
    headers: &[HeaderInfo],
    blocks: &[(u64, usize, usize, usize, usize)],
    valid_eids: Option<&BTreeSet<u64>>,
    global_graph: Option<&GlobalLabelGraph>,
) -> Option<DecodedRealPartition> {
    // Index Section 2 body blocks by element id for O(1) lookup.
    let mut blocks_by_eid: BTreeMap<u64, (usize, usize, usize, usize)> = BTreeMap::new();
    let mut labels_by_eid: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for &(eid, fstart, bstart, bend, fend) in blocks {
        blocks_by_eid.insert(eid, (fstart, bstart, bend, fend));
        let lbls = extract_clean_labels(&data[bstart..bend]);
        if !lbls.is_empty() {
            labels_by_eid.insert(eid, lbls);
        }
    }

    // Collect non-bbox architectural headers as family/type catalog definitions (including Hebrew names).
    let mut family_symbols: Vec<FamilySymbolRecord> = Vec::new();
    let mut levels: Vec<(u64, String, f64, Option<usize>)> = Vec::new();
    let mut physical_headers: Vec<&HeaderInfo> = Vec::new();
    let mut local_datum_eids: BTreeSet<u64> = BTreeSet::new();
    let mut opaque_count = 0usize;

    for h in headers {
        if matches!(h.cat, CAT_LEVELS | CAT_ROOMS | CAT_GRIDS) {
            local_datum_eids.insert(h.eid);
        }
        let Some(kind) = category_to_kind(h.cat) else {
            opaque_count += 1;
            continue;
        };
        if matches!(kind, BimElementKind::Level) {
            if !h.owner_view_is_none || (!is_64bit && h.class_tag == -32768) {
                continue;
            }
            if let Some(&(_, bs, be, _)) = blocks_by_eid.get(&h.eid) {
                if be.saturating_sub(bs) < 400 {
                    continue;
                }
            } else if headers.len() > 32 {
                continue;
            }
            let own_lbls: Vec<String> = labels_by_eid
                .get(&h.eid)
                .map(|v| {
                    v.iter()
                        .filter(|s| !is_datum_head_label(s))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            // Reject LevelType records whose own body explicitly carries a "* Head" symbol name.
            if labels_by_eid
                .get(&h.eid)
                .is_some_and(|v| !v.is_empty() && v.iter().all(|s| is_datum_head_label(s)))
            {
                continue;
            }
            let lbl = own_lbls
                .into_iter()
                .next()
                .unwrap_or_else(|| format!("Level {}", levels.len() + 1));
            let (f64_off, elev_ft) = blocks_by_eid
                .get(&h.eid)
                .map(|&(_, bs, be, _)| extract_level_elevation_ft(&data[bs..be], bs))
                .unwrap_or((None, (levels.len() as f64) * 10.0));
            let _ = f64_off;
            levels.push((h.eid, lbl, ft_to_m(elev_ft), f64_off));
            continue;
        }
        if let Some(_bb) = h.bbox_m {
            physical_headers.push(h);
        } else {
            // Type / family symbol entry (no placed 3D world bbox).
            let lbls = resolve_labels(h, &labels_by_eid, global_graph, Some(&local_datum_eids));
            if let Some(tname) = lbls.first() {
                if family_symbols.len() < 512 {
                    family_symbols.push(FamilySymbolRecord {
                        id: format!("sym-{}", h.eid),
                        family_name: lbls
                            .get(1)
                            .cloned()
                            .unwrap_or_else(|| category_name(h.cat).into()),
                        type_name: tname.clone(),
                        category: category_name(h.cat).into(),
                        fixture_kind: classify_fixture_kind(
                            lbls.get(1).map(|s| s.as_str()).unwrap_or(""),
                            tname,
                            category_name(h.cat),
                        ),
                        width_m: parse_dim_from_name_m(tname),
                        height_m: None,
                        depth_m: None,
                        formulas: BTreeMap::new(),
                        solid_forms: Vec::new(),
                    });
                }
            }
        }
    }

    // Seed cross-partition levels from Pass 1 so every partition shares the complete storey table.
    if let Some(g) = global_graph {
        for (&leid, (name, elev_m)) in &g.level_elev_m_by_eid {
            let clean_name = if name.trim().is_empty() {
                format!("Level {}", levels.len() + 1)
            } else {
                name.clone()
            };
            levels.push((leid, clean_name, *elev_m, None));
        }
    }

    // Live ElemTable filter on 64-bit real containers (drops deleted records from append-only increments).
    if is_64bit {
        if let Some(live) = valid_eids.filter(|s| s.len() >= 64) {
            physical_headers.retain(|h| live.contains(&h.eid));
        }
    }

    // Design-option filter: keep only main-model (`design_option_id == -1`) physical elements when present.
    let has_main_model_arch = physical_headers
        .iter()
        .any(|h| matches!(h.cat, CAT_WALLS | CAT_FLOORS) && h.design_option_id == -1);
    if has_main_model_arch {
        physical_headers.retain(|h| h.design_option_id <= 0);
    }

    // Compute median building center so a single bogus/outlier header cannot launch the
    // entire partition kilometres away; only apply a survey offset when the median > 500 m.
    let mut survey_offset_m = [0.0f64; 3];
    let mut median_xy: Option<(f64, f64)> = None;
    if !physical_headers.is_empty() {
        let mut cxs = Vec::with_capacity(physical_headers.len());
        let mut cys = Vec::with_capacity(physical_headers.len());
        for h in &physical_headers {
            if let Some(bb) = h.bbox_m {
                cxs.push((bb[0] + bb[3]) * 0.5);
                cys.push((bb[1] + bb[4]) * 0.5);
            }
        }
        if !cxs.is_empty() {
            cxs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            cys.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let med_x = cxs[cxs.len() / 2];
            let med_y = cys[cys.len() / 2];
            median_xy = Some((med_x, med_y));
            if med_x.hypot(med_y) > 500.0 {
                survey_offset_m = [med_x, med_y, 0.0];
            }
        }
    }

    // Deduplicate levels within 0.18 m elevation (preferring descriptive names over defaults)
    // and prune distant unreferenced datum levels when physical elements exist.
    let mut min_elem_z = f64::INFINITY;
    let mut max_elem_z = f64::NEG_INFINITY;
    for h in &physical_headers {
        if let Some(bb) = h.bbox_m {
            if matches!(
                h.cat,
                CAT_WALLS
                    | CAT_DOORS
                    | CAT_WINDOWS
                    | CAT_FLOORS
                    | CAT_ROOFS
                    | CAT_ROOMS
                    | CAT_STAIRS
                    | CAT_FURNITURE
                    | CAT_PLUMBING
                    | CAT_CASEWORK
                    | CAT_CURTAIN_PANELS
            ) {
                min_elem_z = min_elem_z.min(bb[2]);
                max_elem_z = max_elem_z.max(bb[5]);
            }
        }
    }
    levels.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
    let mut dedup_levels: Vec<(u64, String, f64, Option<usize>)> = Vec::new();
    for lv in levels {
        let is_generic = is_generic_level_name(&lv.1);
        if let Some(existing) = dedup_levels.iter_mut().find(|e| (e.2 - lv.2).abs() <= 0.18) {
            if is_generic_level_name(&existing.1) && !is_generic {
                *existing = lv;
            }
        } else {
            dedup_levels.push(lv);
        }
    }
    if min_elem_z.is_finite() && max_elem_z.is_finite() && dedup_levels.len() > 16 {
        let filtered: Vec<_> = dedup_levels
            .iter()
            .filter(|lv| lv.2 >= min_elem_z - 1.0 && lv.2 <= max_elem_z + 4.5)
            .cloned()
            .collect();
        if !filtered.is_empty() {
            dedup_levels = filtered;
        }
    }
    let levels = dedup_levels;
    let mut elements = Vec::new();
    let mut spans: BTreeMap<String, RealRecordSpan> = BTreeMap::new();
    let mut storey_elevs: Vec<(String, f64)> = Vec::new();

    for (eid, name, elev_m, f64_off) in &levels {
        let id = format!("bim-{partition_id}-{eid}");
        let mut el = make_base_elem(
            id.clone(),
            *eid,
            format_year,
            partition_id,
            BimElementKind::Level,
            "OST_Levels",
            name.clone(),
        );
        el.elevation_m = Some(*elev_m);
        el.parameters
            .insert("elevation_m".into(), serde_json::json!(elev_m));
        el.parameters
            .insert("bim_partition".into(), serde_json::json!(stream_path));
        if let Some(&(fs, bs, be, fe)) = blocks_by_eid.get(eid) {
            spans.insert(
                id.clone(),
                RealRecordSpan {
                    element_id: *eid,
                    category: CAT_LEVELS,
                    body_start: bs,
                    body_end: be,
                    primary_f64_off: *f64_off,
                    bbox_f64_off: None,
                    frame_start: fs,
                    frame_end: fe,
                },
            );
        }
        storey_elevs.push((id, *elev_m));
        elements.push(el);
    }

    // Ensure at least one level exists; derive additional storeys from distinct wall/room base_z clusters.
    if storey_elevs.is_empty() {
        let mut z_clusters: Vec<f64> = Vec::new();
        for h in &physical_headers {
            if matches!(h.cat, CAT_WALLS | CAT_ROOMS | CAT_DOORS | CAT_WINDOWS) {
                if let Some(bb) = h.bbox_m {
                    let z0 = (bb[2] * 2.0).round() / 2.0; // 0.5m bins
                    if (-20.0..=120.0).contains(&z0)
                        && z_clusters
                            .iter()
                            .all(|&existing| (existing - z0).abs() > 1.8)
                    {
                        z_clusters.push(z0);
                    }
                }
            }
        }
        z_clusters.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        if z_clusters.is_empty() {
            z_clusters.push(0.0);
        }
        for (idx, z) in z_clusters.into_iter().take(12).enumerate() {
            let lvl_id = format!("bim-{partition_id}-level-{idx}");
            let mut el = make_base_elem(
                lvl_id.clone(),
                (idx as u64) + 1,
                format_year,
                partition_id,
                BimElementKind::Level,
                "OST_Levels",
                if idx == 0 {
                    "Level 1".into()
                } else {
                    format!("Level {}", idx + 1)
                },
            );
            el.elevation_m = Some(z);
            storey_elevs.push((lvl_id, z));
            elements.push(el);
        }
    }

    let storey_names_by_id: BTreeMap<String, String> = elements
        .iter()
        .filter(|e| matches!(e.kind, BimElementKind::Level))
        .map(|e| (e.id.clone(), e.name.clone()))
        .collect();
    let mut level_lookup_by_eid: BTreeMap<u64, (String, f64)> = BTreeMap::new();
    for (leid, _name, lelev, _) in &levels {
        if let Some((sid, selev)) = storey_elevs
            .iter()
            .find(|(_, z)| (*z - *lelev).abs() <= 0.20)
        {
            level_lookup_by_eid.insert(*leid, (sid.clone(), *selev));
        }
    }
    if let Some(g) = global_graph {
        for (&leid, (_name, lelev)) in &g.level_elev_m_by_eid {
            if let std::collections::btree_map::Entry::Vacant(e) = level_lookup_by_eid.entry(leid) {
                if let Some((sid, selev)) = storey_elevs
                    .iter()
                    .find(|(_, z)| (*z - *lelev).abs() <= 0.20)
                {
                    e.insert((sid.clone(), *selev));
                }
            }
        }
    }

    // Emit physical placed elements with true world-space coordinates.
    let mut wall_bboxes: Vec<(String, String, [f64; 4])> = Vec::new();
    let mut opening_bbox_xy: BTreeMap<String, (f64, f64, Option<f64>)> = BTreeMap::new();
    let mut railing_bboxes: BTreeMap<String, [f64; 4]> = BTreeMap::new();
    let ox = survey_offset_m[0];
    let oy = survey_offset_m[1];

    let filter_outliers = physical_headers.len() >= 10;
    let is_large_doc = headers.len() > 200;
    let mut room_count = 0usize;
    let mut room_near_origin = false;
    for ph in &physical_headers {
        if ph.cat == CAT_ROOMS {
            room_count += 1;
            if let Some(rbb) = ph.bbox_m {
                if rbb[0] <= 4.0 && rbb[3] >= -4.0 && rbb[1] <= 4.0 && rbb[4] >= -4.0 {
                    room_near_origin = true;
                }
            }
        }
    }
    let filter_origin_sandbox = is_large_doc
        && room_count >= 5
        && !room_near_origin
        && median_xy.is_some_and(|(mx, my)| mx.hypot(my) > 8.0);
    for h in physical_headers {
        let Some(mut bb) = h.bbox_m else {
            continue;
        };
        if filter_outliers {
            if let Some((med_x, med_y)) = median_xy {
                let cx_raw = (bb[0] + bb[3]) * 0.5;
                let cy_raw = (bb[1] + bb[4]) * 0.5;
                if (cx_raw - med_x).hypot(cy_raw - med_y) > 500.0 {
                    continue;
                }
            }
        }
        let [rx0, ry0, rz0, rx1, ry1, _rz1] = bb;
        bb[0] -= ox;
        bb[3] -= ox;
        bb[1] -= oy;
        bb[4] -= oy;
        let [x0, y0, z0, x1, y1, z1] = bb;
        let Some(kind) = category_to_kind(h.cat) else {
            continue;
        };
        // Skip unplaced family-definition prototype records sitting in the origin sandbox.
        if filter_origin_sandbox
            && matches!(
                kind,
                BimElementKind::Wall
                    | BimElementKind::CurtainWall
                    | BimElementKind::Floor
                    | BimElementKind::Door
                    | BimElementKind::Window
                    | BimElementKind::Fixture
                    | BimElementKind::Column
                    | BimElementKind::Beam
            )
        {
            let rcx = (rx0 + rx1) * 0.5;
            let rcy = (ry0 + ry1) * 0.5;
            let touches_origin = rx0 <= 0.5 && rx1 >= -0.5 && ry0 <= 0.5 && ry1 >= -0.5;
            let in_origin_sandbox = rcx.abs() <= 3.5 && rcy.abs() <= 3.5;
            if touches_origin || in_origin_sandbox {
                continue;
            }
        } else if is_large_doc
            && matches!(
                kind,
                BimElementKind::Door | BimElementKind::Window | BimElementKind::Fixture
            )
        {
            let rcx = (rx0 + rx1) * 0.5;
            let rcy = (ry0 + ry1) * 0.5;
            if rcx.abs() < 0.5 && rcy.abs() < 0.5 && rz0.abs() < 0.5 {
                continue;
            }
        }
        let id = format!("bim-{partition_id}-{eid}", eid = h.eid);
        let lbls = if matches!(kind, BimElementKind::Room) {
            labels_by_eid.get(&h.eid).cloned().unwrap_or_default()
        } else {
            resolve_labels(h, &labels_by_eid, global_graph, Some(&local_datum_eids))
        };
        let mut eff_kind = kind.clone();
        let mut curtain_fixture_kind: Option<String> = None;
        if h.cat == CAT_CURTAIN_PANELS {
            let joined = lbls.join(" ").to_ascii_lowercase();
            let joined_he = lbls.join(" ");
            let is_door =
                joined.contains("cp_door") || joined.contains("door") || joined_he.contains("דלת");
            let is_glazed = joined.contains("glaz")
                || joined.contains("glass")
                || joined.contains("clear")
                || joined_he.contains("זכוכית")
                || joined_he.contains("ויטרינה");
            if is_door {
                eff_kind = BimElementKind::Door;
            } else if is_glazed {
                eff_kind = BimElementKind::Window;
            } else if (x1 - x0).max(y1 - y0) >= 0.25 && (z1 - z0) >= 0.20 {
                eff_kind = BimElementKind::Fixture;
                curtain_fixture_kind = Some("facade_panel".into());
            } else {
                opaque_count += 1;
                continue;
            }
        } else if h.cat == CAT_CURTAIN_MULLIONS {
            if (z1 - z0) >= 0.25 || (x1 - x0).max(y1 - y0) >= 0.25 {
                eff_kind = BimElementKind::Fixture;
                curtain_fixture_kind = Some("mullion".into());
            } else {
                opaque_count += 1;
                continue;
            }
        }
        let kind = eff_kind;
        let (primary_name, room_number) = if matches!(kind, BimElementKind::Room) {
            pick_room_name_and_number(&lbls, h.eid)
        } else {
            (
                lbls.first()
                    .cloned()
                    .unwrap_or_else(|| default_kind_label(&kind, h.eid)),
                None,
            )
        };
        let fam_name = lbls.get(1).cloned().or_else(|| {
            if matches!(
                kind,
                BimElementKind::Door | BimElementKind::Window | BimElementKind::Fixture
            ) {
                lbls.first().cloned()
            } else {
                None
            }
        });
        let s2_slice = blocks_by_eid
            .get(&h.eid)
            .map(|&(_, bs, be, _)| &data[bs..be]);
        let s2_placement = s2_slice
            .filter(|_| is_64bit)
            .map(|body| extract_s2_instance_placement(body, [x0, y0, z0, x1, y1, z1], ox, oy));

        let (storey_id, level_elev) = resolve_element_storey(
            &h.refs,
            z0,
            z1,
            &kind,
            &storey_elevs,
            &storey_names_by_id,
            &level_lookup_by_eid,
        );
        let mut el = make_base_elem(
            id.clone(),
            h.eid,
            format_year,
            partition_id,
            kind.clone(),
            category_name(h.cat),
            primary_name.clone(),
        );
        el.storey_id = Some(storey_id.clone());
        el.family_name = fam_name.clone();
        el.type_name = Some(primary_name.clone());
        if let Some(rn) = room_number {
            el.parameters
                .insert("room_number".into(), serde_json::json!(rn));
        }

        let low = primary_name.to_ascii_lowercase();
        let is_mamad = primary_name.contains("ממ\"ד")
            || primary_name.contains("ממד")
            || primary_name.contains("מרחב מוגן")
            || low.contains("mamad")
            || low.contains("shelter");

        let dx = (x1 - x0).max(0.05);
        let dy = (y1 - y0).max(0.05);
        let dz = (z1 - z0).max(0.05);

        match kind {
            BimElementKind::Wall | BimElementKind::CurtainWall => {
                let brep_wall = s2_slice.filter(|_| is_64bit).and_then(|body| {
                    extract_wall_brep_axis_and_thickness_m(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                });
                let (a, b, thick) = if let Some((pa, pb, bt)) = brep_wall {
                    (
                        pa,
                        pb,
                        parse_wall_thickness_m(&primary_name)
                            .unwrap_or(bt)
                            .clamp(0.05, 0.80),
                    )
                } else {
                    let is_diagonal = dx > 0.65 && dy > 0.65;
                    if is_diagonal {
                        let parsed_t = parse_wall_thickness_m(&primary_name).unwrap_or(0.20);
                        let diag_swap = blocks_by_eid.get(&h.eid).is_some_and(|&(_, bs, be, _)| {
                            detect_diagonal_flip(&data[bs..be], [x0, y0, x1, y1], ox, oy)
                        });
                        if diag_swap {
                            ([x0, y1], [x1, y0], parsed_t)
                        } else {
                            ([x0, y0], [x1, y1], parsed_t)
                        }
                    } else if dx >= dy {
                        let cy = (y0 + y1) * 0.5;
                        let t = parse_wall_thickness_m(&primary_name)
                            .unwrap_or_else(|| dy.clamp(0.05, 0.80));
                        ([x0, cy], [x1, cy], t.clamp(0.05, 0.80))
                    } else {
                        let cx = (x0 + x1) * 0.5;
                        let t = parse_wall_thickness_m(&primary_name)
                            .unwrap_or_else(|| dx.clamp(0.05, 0.80));
                        ([cx, y0], [cx, y1], t.clamp(0.05, 0.80))
                    }
                };
                let height = dz.clamp(0.30, 25.0);
                el.line_xy = vec![a, b];
                el.thickness_m = Some(thick);
                el.height_m = Some(height);
                el.elevation_m = Some((z0 - level_elev).clamp(-15.0, 15.0));
                let is_struct_label = low.contains("exterior")
                    || low.contains("concrete")
                    || primary_name.contains("חוץ")
                    || primary_name.contains("בטון")
                    || low.contains("w1")
                    || low.contains("w2");
                el.structural_role = Some(if is_mamad {
                    "shelter".into()
                } else if thick >= 0.18 || is_struct_label && thick >= 0.18 {
                    "load_bearing".into()
                } else {
                    "partition".into()
                });
                el.is_external = low.contains("exterior") || primary_name.contains("חוץ");
                el.layers = vec![CompoundLayer {
                    name: if is_mamad {
                        "Reinforced Concrete".into()
                    } else {
                        "Core".into()
                    },
                    material: if is_mamad {
                        "concrete".into()
                    } else {
                        "plaster".into()
                    },
                    thickness_m: thick,
                    is_core: true,
                    function: "structure".into(),
                }];
                el.grep = Some(build_wall_grep(
                    a,
                    b,
                    thick,
                    z0,
                    height,
                    Vec::new(),
                    if is_mamad {
                        "shelter_concrete"
                    } else {
                        "plaster"
                    },
                ));
                wall_bboxes.push((id.clone(), storey_id.clone(), [x0, y0, x1, y1]));
            }
            BimElementKind::Door | BimElementKind::Window => {
                let (cx, cy, tdx, tdy, tz0, tz1, facing_xy, hand_xy) =
                    if let Some(pl) = &s2_placement {
                        let tbb = pl.tight_bb_m.unwrap_or([x0, y0, z0, x1, y1, z1]);
                        let ins = pl
                            .insert_xy
                            .unwrap_or([(tbb[0] + tbb[3]) * 0.5, (tbb[1] + tbb[4]) * 0.5]);
                        (
                            ins[0],
                            ins[1],
                            (tbb[3] - tbb[0]).max(0.05),
                            (tbb[4] - tbb[1]).max(0.05),
                            tbb[2],
                            tbb[5],
                            pl.facing_xy,
                            pl.hand_xy,
                        )
                    } else {
                        ((x0 + x1) * 0.5, (y0 + y1) * 0.5, dx, dy, z0, z1, None, None)
                    };
                let raw_h = tz1 - tz0;
                let raw_max_xy = tdx.max(tdy);
                let sill_est = tz0 - level_elev;
                let lbls_low = lbls.join(" ").to_ascii_lowercase();
                let lbls_he = lbls.join(" ");
                if h.cat == CAT_WINDOWS
                    && ((raw_h < 0.38 && raw_max_xy < 0.62)
                        || (sill_est >= 1.95 && raw_h <= 0.45)
                        || lbls_low.contains("sleeve")
                        || lbls_low.contains("pipe")
                        || lbls_low.contains("4''")
                        || lbls_low.contains("8''")
                        || lbls_he.contains("שרוול")
                        || lbls_he.contains("צנרת")
                        || lbls_he.contains("סינון")
                        || lbls_he.contains("צינור")
                        || lbls_he.contains("כניסת אוויר")
                        || lbls_he.contains("שחרור אויר")
                        || lbls_he.contains("שחרור אוויר")
                        || lbls_he.contains("מעבר מיזוג"))
                {
                    continue;
                }
                let is_blast = is_mamad
                    || lbls.iter().any(|s| {
                        let lo = s.to_ascii_lowercase();
                        lo.contains("mmd")
                            || lo.contains("dr_mmd")
                            || lo.contains("4422")
                            || s.contains("הדף")
                            || s.contains("ממד")
                            || s.contains("ממ\"ד")
                    });
                let explicit_w = lbls
                    .iter()
                    .find_map(|s| parse_opening_width_from_label_m(s));
                let mut w = explicit_w.unwrap_or_else(|| {
                    if matches!(kind, BimElementKind::Door) && tdx > 0.65 && tdy > 0.65 {
                        tdx.min(tdy).clamp(0.55, 2.40)
                    } else {
                        tdx.max(tdy).clamp(0.45, 6.0)
                    }
                });
                let mut eff_explicit_w = explicit_w;
                if matches!(kind, BimElementKind::Door)
                    && is_blast
                    && explicit_w.is_none()
                    && (0.96..=1.12).contains(&w)
                {
                    el.parameters
                        .insert("frame_outer_width_m".into(), serde_json::json!(w));
                    w = (w - 0.26).clamp(0.75, 0.85);
                    eff_explicit_w = Some(w);
                }
                let h_m = raw_h.max(0.35).clamp(0.35, 5.0);
                let sill = (tz0 - level_elev).max(0.0);
                el.line_xy = vec![[cx, cy]];
                el.width_m = Some(w);
                el.height_m = Some(h_m);
                el.sill_m = Some(sill);
                let rot_init = if let Some(hv) = hand_xy {
                    hv[1].atan2(hv[0])
                } else if tdy > tdx {
                    std::f64::consts::FRAC_PI_2
                } else {
                    0.0
                };
                el.rotation_rad = Some(rot_init);
                if h.cat == CAT_CURTAIN_PANELS {
                    el.parameters
                        .insert("is_curtain_panel".into(), serde_json::json!(true));
                }
                if let Some(fv) = facing_xy {
                    el.parameters
                        .insert("facing_xy".into(), serde_json::json!(fv));
                }
                if let Some(hv) = hand_xy {
                    el.parameters
                        .insert("hand_xy".into(), serde_json::json!(hv));
                }
                if is_blast {
                    el.parameters
                        .insert("is_blast".into(), serde_json::json!(true));
                }
                opening_bbox_xy.insert(id.clone(), (tdx, tdy, eff_explicit_w));
                // Match host wall by XY overlap on same storey.
                el.host_id = wall_bboxes
                    .iter()
                    .find(|(_, sid, wb)| {
                        sid == &storey_id
                            && cx >= wb[0] - 0.45
                            && cx <= wb[2] + 0.45
                            && cy >= wb[1] - 0.45
                            && cy <= wb[3] + 0.45
                    })
                    .map(|(wid, _, _)| wid.clone());
            }
            BimElementKind::Floor | BimElementKind::Ceiling | BimElementKind::Roof => {
                let is_landing = h.cat == CAT_STAIRS_LANDINGS;
                let brep_slab = if is_64bit && matches!(kind, BimElementKind::Floor) && !is_landing
                {
                    s2_slice.and_then(|body| {
                        extract_slab_brep_loops_m(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                    })
                } else {
                    None
                };
                let (poly, holes) = brep_slab
                    .unwrap_or_else(|| (vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]], Vec::new()));
                let thick = if is_landing {
                    dz.clamp(0.12, 0.40)
                } else {
                    dz.clamp(0.10, 0.80)
                };
                el.polygon_xy = poly.clone();
                el.holes_xy = holes;
                el.thickness_m = Some(thick);
                el.elevation_m = Some(z0 - level_elev);
                el.parameters
                    .insert("top_offset_m".into(), serde_json::json!(z1 - level_elev));
                if is_landing {
                    el.parameters
                        .insert("is_stair_landing".into(), serde_json::json!(true));
                }
                el.grep = Some(extrude_polygon_prism(&poly, z0, z0 + thick, "concrete"));
            }
            BimElementKind::Room => {
                let exact_poly = s2_slice.filter(|_| is_64bit).and_then(|body| {
                    extract_room_boundary_polygon_m(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                });
                let poly = if let Some(ep) = exact_poly {
                    el.parameters
                        .insert("exact_brep_polygon".into(), serde_json::json!(true));
                    ep
                } else {
                    vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
                };
                el.polygon_xy = poly;
                // Ignore the 8 ft (2.4384 m) default unbounded room height placeholder.
                el.height_m = if (dz - 2.4384).abs() < 0.02 {
                    None
                } else {
                    Some(dz.clamp(2.0, 10.0))
                };
                if is_mamad {
                    el.parameters
                        .insert("is_mamad".into(), serde_json::json!(true));
                }
            }
            BimElementKind::Stair => {
                let poly = vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
                el.polygon_xy = poly;
                if h.cat == CAT_STAIRS_RUNS {
                    let is_x = dx >= dy;
                    let run_len = dx.max(dy);
                    let risers = ((dz / 0.172).round() as u32).clamp(3, 28);
                    let tread =
                        (run_len / (risers.saturating_sub(1).max(1) as f64)).clamp(0.26, 0.34);
                    let (mut p0, mut p1) = if is_x {
                        ([x0, (y0 + y1) * 0.5], [x1, (y0 + y1) * 0.5])
                    } else {
                        ([(x0 + x1) * 0.5, y0], [(x0 + x1) * 0.5, y1])
                    };
                    if let Some(body) = s2_slice.filter(|_| is_64bit) {
                        if let Some((sa, sb)) = extract_stair_run_direction_xy(
                            body,
                            [x0, y0, z0, x1, y1, z1],
                            ox,
                            oy,
                            is_x,
                        ) {
                            p0 = sa;
                            p1 = sb;
                        }
                    }
                    el.line_xy = vec![p0, p1];
                    el.width_m = Some(dx.min(dy).clamp(0.75, 2.40));
                    el.height_m = Some(dz.clamp(0.5, 6.0));
                    el.riser_count = Some(risers);
                    el.tread_depth_m = Some(tread);
                    el.parameters
                        .insert("is_stair_run".into(), serde_json::json!(true));
                } else {
                    el.width_m = Some(dx.min(dy).clamp(0.8, 3.0));
                    el.height_m = Some(dz.clamp(1.0, 12.0));
                    el.riser_count = Some(((dz / 0.175).round() as u32).clamp(6, 40));
                    el.tread_depth_m = Some(0.28);
                }
            }
            BimElementKind::Railing => {
                railing_bboxes.insert(id.clone(), [x0, y0, x1, y1]);
                let (a, b) = if dx >= dy {
                    ([x0, (y0 + y1) * 0.5], [x1, (y0 + y1) * 0.5])
                } else {
                    ([(x0 + x1) * 0.5, y0], [(x0 + x1) * 0.5, y1])
                };
                el.line_xy = vec![a, b];
                el.height_m = Some(dz.clamp(0.85, 1.50));
            }
            BimElementKind::Fixture | BimElementKind::Column | BimElementKind::Beam => {
                let (fx0, fy0, fz0, fx1, fy1, fz1, hand_xy) = if let Some(pl) = &s2_placement {
                    let tbb = pl.tight_bb_m.unwrap_or([x0, y0, z0, x1, y1, z1]);
                    (tbb[0], tbb[1], tbb[2], tbb[3], tbb[4], tbb[5], pl.hand_xy)
                } else {
                    (x0, y0, z0, x1, y1, z1, None)
                };
                let cx = (fx0 + fx1) * 0.5;
                let cy = (fy0 + fy1) * 0.5;
                let fdx = (fx1 - fx0).max(0.08).clamp(0.08, 12.0);
                let fdy = (fy1 - fy0).max(0.08).clamp(0.08, 12.0);
                let h_m = (fz1 - fz0).max(0.08).clamp(0.08, 8.0);
                let rot_rad = hand_xy.map(|hv| hv[1].atan2(hv[0])).unwrap_or(0.0);
                let (mut w, mut d) = if rot_rad.sin().abs() > 0.707 {
                    (fdy, fdx)
                } else {
                    (fdx, fdy)
                };
                let fkind = if let Some(forced) = curtain_fixture_kind.take() {
                    forced
                } else {
                    let joined_low = lbls.join(" ").to_ascii_lowercase();
                    let joined_he = lbls.join(" ");
                    let is_clutter = joined_low.contains("floor drain")
                        || joined_he.contains("ק.נ")
                        || joined_low.contains("sprinkler")
                        || joined_he.contains("ספרינקלר")
                        || joined_low.contains("avd_rcp")
                        || joined_low.contains("gas baloon")
                        || joined_low.contains("se_gas")
                        || joined_low.contains("recycle bin")
                        || joined_low.contains("360l")
                        || joined_low.contains("ac inverter")
                        || joined_low.contains("no. steps")
                        || (joined_low.contains("1100") && joined_he.contains("ליטר"))
                        || (h.cat == CAT_PLUMBING && w <= 0.28 && d <= 0.28 && h_m <= 0.55)
                        || (h.cat == CAT_PLUMBING && w <= 0.35 && d <= 0.35 && h_m >= 2.10);
                    if is_clutter {
                        opaque_count += 1;
                        continue;
                    }
                    classify_fixture_with_category(
                        &lbls,
                        fam_name.as_deref().unwrap_or(""),
                        &primary_name,
                        &el.category,
                        h.cat,
                        w,
                        d,
                        h_m,
                        &kind,
                    )
                };
                if matches!(fkind.as_str(), "wc" | "toilet")
                    && h.cat == CAT_PLUMBING
                    && w.max(d) > 0.85
                {
                    if w >= d {
                        w = 0.66;
                        d = 0.40;
                    } else {
                        w = 0.40;
                        d = 0.66;
                    }
                }
                let mat = if matches!(fkind.as_str(), "column" | "beam") {
                    "concrete"
                } else if matches!(fkind.as_str(), "facade_panel" | "mullion") {
                    "facade_dark"
                } else {
                    "wood"
                };
                el.kind = BimElementKind::Fixture;
                el.fixture_kind = Some(fkind);
                el.line_xy = vec![[cx, cy]];
                el.width_m = Some(w);
                el.depth_m = Some(d);
                el.height_m = Some(h_m);
                el.sill_m = Some((fz0 - level_elev).max(0.0));
                el.rotation_rad = Some(rot_rad);
                let poly = [[fx0, fy0], [fx1, fy0], [fx1, fy1], [fx0, fy1]];
                el.grep = Some(extrude_polygon_prism(&poly, fz0, fz1, mat));
            }
            _ => continue,
        }

        el.parameters
            .insert("bim_category_id".into(), serde_json::json!(h.cat));
        el.parameters
            .insert("bim_partition".into(), serde_json::json!(stream_path));

        let (fs, bs, be, fe) = blocks_by_eid.get(&h.eid).copied().unwrap_or((
            h.body_start,
            h.body_start,
            h.body_end,
            h.body_end,
        ));
        let p_f64 = if bs < be && be <= data.len() {
            extract_first_f64_off(&data[bs..be], bs)
        } else {
            None
        };
        let _ = is_64bit;
        spans.insert(
            id.clone(),
            RealRecordSpan {
                element_id: h.eid,
                category: h.cat,
                body_start: bs,
                body_end: be,
                primary_f64_off: p_f64,
                bbox_f64_off: h.bbox_off,
                frame_start: fs,
                frame_end: fe,
            },
        );
        elements.push(el);
        if elements.len() >= 60_000 {
            break;
        }
    }

    // Second pass: drop coarse parent stair boxes on storeys with component stair runs,
    // mark perimeter exterior walls & Mamad shelter walls, assign host walls for openings,
    // and reconstruct L/U-shaped balcony railings.
    let storeys_with_runs: BTreeSet<String> = elements
        .iter()
        .filter(|e| {
            matches!(e.kind, BimElementKind::Stair)
                && e.parameters.get("is_stair_run").and_then(|v| v.as_bool()) == Some(true)
        })
        .map(|e| e.storey_id.clone().unwrap_or_default())
        .collect();
    if !storeys_with_runs.is_empty() {
        elements.retain(|e| {
            if matches!(e.kind, BimElementKind::Stair) {
                let sid = e.storey_id.as_deref().unwrap_or("");
                if storeys_with_runs.contains(sid)
                    && e.parameters.get("is_stair_run").and_then(|v| v.as_bool()) != Some(true)
                {
                    return false;
                }
            }
            true
        });
    }

    let mut storey_wall_env: BTreeMap<String, [f64; 4]> = BTreeMap::new();
    for w in &elements {
        if matches!(w.kind, BimElementKind::Wall | BimElementKind::CurtainWall)
            && w.height_m.unwrap_or(0.0) >= 2.2
        {
            let sid = w.storey_id.clone().unwrap_or_default();
            for p in &w.line_xy {
                let e = storey_wall_env
                    .entry(sid.clone())
                    .or_insert([p[0], p[1], p[0], p[1]]);
                e[0] = e[0].min(p[0]);
                e[1] = e[1].min(p[1]);
                e[2] = e[2].max(p[0]);
                e[3] = e[3].max(p[1]);
            }
        }
    }
    let mamad_boxes: Vec<(String, [f64; 4])> = elements
        .iter()
        .filter(|e| {
            matches!(e.kind, BimElementKind::Room)
                && e.parameters.get("is_mamad").and_then(|v| v.as_bool()) == Some(true)
                && !e.polygon_xy.is_empty()
        })
        .map(|e| {
            let mut bb = [
                f64::INFINITY,
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::NEG_INFINITY,
            ];
            for p in &e.polygon_xy {
                bb[0] = bb[0].min(p[0]);
                bb[1] = bb[1].min(p[1]);
                bb[2] = bb[2].max(p[0]);
                bb[3] = bb[3].max(p[1]);
            }
            (e.storey_id.clone().unwrap_or_default(), bb)
        })
        .collect();
    for el in &mut elements {
        if matches!(el.kind, BimElementKind::Wall) && el.line_xy.len() >= 2 {
            let thick = el.thickness_m.unwrap_or(0.20);
            let sid = el.storey_id.as_deref().unwrap_or("");
            if thick >= 0.18 {
                if let Some(&[ex0, ey0, ex1, ey1]) = storey_wall_env.get(sid) {
                    let a = el.line_xy[0];
                    let b = el.line_xy[1];
                    let mx = (a[0] + b[0]) * 0.5;
                    let my = (a[1] + b[1]) * 0.5;
                    let near_edge = (mx - ex0).abs() <= 1.2
                        || (ex1 - mx).abs() <= 1.2
                        || (my - ey0).abs() <= 1.2
                        || (ey1 - my).abs() <= 1.2;
                    if near_edge {
                        el.is_external = true;
                    }
                }
            }
            if thick >= 0.23 && el.structural_role.as_deref() != Some("shelter") {
                let a = el.line_xy[0];
                let b = el.line_xy[1];
                let touches_mamad = mamad_boxes.iter().any(|(msid, bb)| {
                    msid == sid
                        && ((dist_point_to_segment(a, [bb[0], bb[1]], [bb[2], bb[1]]) <= 0.45
                            && dist_point_to_segment(b, [bb[0], bb[1]], [bb[2], bb[1]]) <= 0.45)
                            || (dist_point_to_segment(a, [bb[2], bb[1]], [bb[2], bb[3]]) <= 0.45
                                && dist_point_to_segment(b, [bb[2], bb[1]], [bb[2], bb[3]])
                                    <= 0.45)
                            || (dist_point_to_segment(a, [bb[2], bb[3]], [bb[0], bb[3]]) <= 0.45
                                && dist_point_to_segment(b, [bb[2], bb[3]], [bb[0], bb[3]])
                                    <= 0.45)
                            || (dist_point_to_segment(a, [bb[0], bb[3]], [bb[0], bb[1]]) <= 0.45
                                && dist_point_to_segment(b, [bb[0], bb[3]], [bb[0], bb[1]])
                                    <= 0.45))
                });
                if touches_mamad {
                    el.structural_role = Some("shelter".into());
                }
            }
        }
    }

    let wall_segs_final: Vec<(String, String, [f64; 2], [f64; 2])> = elements
        .iter()
        .filter(|e| {
            matches!(e.kind, BimElementKind::Wall | BimElementKind::CurtainWall)
                && e.line_xy.len() >= 2
        })
        .map(|w| {
            (
                w.id.clone(),
                w.storey_id.clone().unwrap_or_default(),
                w.line_xy[0],
                w.line_xy[1],
            )
        })
        .collect();
    let wall_segs_by_id: BTreeMap<&str, ([f64; 2], [f64; 2])> = wall_segs_final
        .iter()
        .map(|(wid, _, a, b)| (wid.as_str(), (*a, *b)))
        .collect();
    for el in &mut elements {
        if matches!(el.kind, BimElementKind::Door | BimElementKind::Window) {
            if let Some(&pt) = el.line_xy.first() {
                if el.host_id.is_none() {
                    let sid = el.storey_id.as_deref().unwrap_or("");
                    el.host_id = wall_segs_final
                        .iter()
                        .filter(|(_, wsid, _, _)| wsid == sid)
                        .map(|(wid, _, a, b)| (wid, dist_point_to_segment(pt, *a, *b)))
                        .filter(|(_, d)| *d <= 0.65)
                        .min_by(|x, y| x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal))
                        .map(|(wid, _)| wid.clone());
                }
                if let Some(hid) = el.host_id.as_deref() {
                    if let Some(&(wa, wb)) = wall_segs_by_id.get(hid) {
                        let rot = (wb[1] - wa[1]).atan2(wb[0] - wa[0]);
                        el.rotation_rad = Some(rot);
                        if let Some(&(odx, ody, explicit_w)) = opening_bbox_xy.get(&el.id) {
                            let ux = rot.cos().abs();
                            let uy = rot.sin().abs();
                            let proj_w = (odx * ux + ody * uy).clamp(0.45, 6.0);
                            el.width_m = Some(explicit_w.unwrap_or(proj_w));
                        }
                    }
                }
            }
        } else if matches!(el.kind, BimElementKind::Railing) {
            if let Some(&[x0, y0, x1, y1]) = railing_bboxes.get(&el.id) {
                if (x1 - x0) > 0.45 && (y1 - y0) > 0.45 {
                    let sid = el.storey_id.as_deref().unwrap_or("");
                    let edges = [
                        ([x0, y0], [x1, y0]),
                        ([x1, y0], [x1, y1]),
                        ([x1, y1], [x0, y1]),
                        ([x0, y1], [x0, y0]),
                    ];
                    let against_wall: [bool; 4] = std::array::from_fn(|ei| {
                        let (ea, eb) = edges[ei];
                        let edx = eb[0] - ea[0];
                        let edy = eb[1] - ea[1];
                        let elen = edx.hypot(edy).max(1e-6);
                        let ux = edx / elen;
                        let uy = edy / elen;
                        let hits = [0.25, 0.5, 0.75]
                            .iter()
                            .filter(|&&t| {
                                let pt = [ea[0] + edx * t, ea[1] + edy * t];
                                wall_segs_final.iter().any(|(_, wsid, wa, wb)| {
                                    if wsid != sid {
                                        return false;
                                    }
                                    let wdx = wb[0] - wa[0];
                                    let wdy = wb[1] - wa[1];
                                    let wlen = wdx.hypot(wdy);
                                    if wlen <= 1e-4 {
                                        return false;
                                    }
                                    let dot = (ux * (wdx / wlen) + uy * (wdy / wlen)).abs();
                                    dot >= 0.75 && dist_point_to_segment(pt, *wa, *wb) <= 0.55
                                })
                            })
                            .count();
                        hits >= 2
                    });
                    let free_count = against_wall.iter().filter(|&&w| !w).count();
                    if free_count == 0 || free_count == 4 {
                        el.line_xy = vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1], [x0, y0]];
                    } else if let Some(first_wall) = against_wall.iter().position(|&w| w) {
                        // Walk edges starting right after a wall-backed edge to chain contiguous free sides.
                        let mut runs: Vec<Vec<[f64; 2]>> = Vec::new();
                        let mut cur_run: Vec<[f64; 2]> = Vec::new();
                        for step in 1..=4 {
                            let ei = (first_wall + step) % 4;
                            if !against_wall[ei] {
                                let (ea, eb) = edges[ei];
                                if cur_run.is_empty() {
                                    cur_run.push(ea);
                                }
                                cur_run.push(eb);
                            } else if !cur_run.is_empty() {
                                runs.push(std::mem::take(&mut cur_run));
                            }
                        }
                        if !cur_run.is_empty() {
                            runs.push(cur_run);
                        }
                        if let Some(best_run) = runs.into_iter().max_by(|a, b| {
                            let len_of = |pts: &[[f64; 2]]| -> f64 {
                                pts.windows(2)
                                    .map(|w| (w[1][0] - w[0][0]).hypot(w[1][1] - w[0][1]))
                                    .sum()
                            };
                            len_of(a)
                                .partial_cmp(&len_of(b))
                                .unwrap_or(std::cmp::Ordering::Equal)
                        }) {
                            el.line_xy = best_run;
                        }
                    }
                }
            }
        }
    }

    Some(DecodedRealPartition {
        stream_path: stream_path.to_string(),
        partition_id,
        survey_offset_m,
        elements,
        family_symbols,
        opaque_record_count: opaque_count,
        spans,
    })
}

/// Fallback parser for minimal synthetic direct-body fixtures (no Section 1 `ElemRecHeader` table).
fn build_from_direct_blocks(
    data: &[u8],
    stream_path: &str,
    partition_id: u32,
    format_year: u16,
    blocks: &[(u64, usize, usize, usize, usize)],
) -> Option<DecodedRealPartition> {
    let mut elements = Vec::new();
    let mut spans = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    let mut opaque_count = 0usize;
    let mut first_lvl: Option<String> = None;

    for &(eid, fstart, bstart, bend, fend) in blocks {
        let body = &data[bstart..bend];
        let Some(cat) = detect_direct_cat(body) else {
            opaque_count += 1;
            continue;
        };
        let Some(kind) = category_to_kind(cat) else {
            opaque_count += 1;
            continue;
        };
        let id = format!("bim-{partition_id}-{eid}");
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let strs = extract_clean_labels(body);
        let primary_name = strs
            .first()
            .cloned()
            .unwrap_or_else(|| default_kind_label(&kind, eid));
        let (p_f64, dbls) = extract_architectural_doubles(body, bstart);

        let mut el = make_base_elem(
            id.clone(),
            eid,
            format_year,
            partition_id,
            kind.clone(),
            category_name(cat),
            primary_name.clone(),
        );
        let is_mamad = primary_name.contains("ממ\"ד")
            || primary_name.contains("ממד")
            || primary_name.contains("מרחב מוגן");

        match kind {
            BimElementKind::Level => {
                let elev_m = ft_to_m(dbls.first().copied().unwrap_or(0.0));
                el.elevation_m = Some(elev_m);
                if first_lvl.is_none() {
                    first_lvl = Some(id.clone());
                }
            }
            BimElementKind::Wall | BimElementKind::CurtainWall => {
                let a = if dbls.len() >= 2 {
                    [ft_to_m(dbls[0]), ft_to_m(dbls[1])]
                } else {
                    [0.0, 0.0]
                };
                let b = if dbls.len() >= 4 {
                    [ft_to_m(dbls[2]), ft_to_m(dbls[3])]
                } else {
                    [a[0] + 4.0, a[1]]
                };
                let thick = if is_mamad { 0.25 } else { 0.20 };
                el.line_xy = vec![a, b];
                el.thickness_m = Some(thick);
                el.height_m = Some(2.85);
                el.structural_role = Some(if is_mamad { "shelter" } else { "partition" }.into());
                el.grep = Some(build_wall_grep(
                    a,
                    b,
                    thick,
                    0.0,
                    2.85,
                    Vec::new(),
                    if is_mamad {
                        "shelter_concrete"
                    } else {
                        "plaster"
                    },
                ));
                el.storey_id = first_lvl.clone();
            }
            _ => {
                el.storey_id = first_lvl.clone();
            }
        }
        el.parameters
            .insert("bim_partition".into(), serde_json::json!(stream_path));
        spans.insert(
            id.clone(),
            RealRecordSpan {
                element_id: eid,
                category: cat,
                body_start: bstart,
                body_end: bend,
                primary_f64_off: p_f64,
                bbox_f64_off: None,
                frame_start: fstart,
                frame_end: fend,
            },
        );
        elements.push(el);
    }

    if elements.is_empty() {
        return None;
    }
    Some(DecodedRealPartition {
        stream_path: stream_path.to_string(),
        partition_id,
        survey_offset_m: [0.0; 3],
        elements,
        family_symbols: Vec::new(),
        opaque_record_count: opaque_count,
        spans,
    })
}

/// Apply surgical edits directly onto a real binary `Partitions/*` compressed stream.
///
/// Updates ONLY the bytes overlapping edited element slices (via `reencode_multi_member_deflate`)
/// so every untouched compressed member inside the partition remains bit-for-bit identical.
pub fn patch_real_partition_stream(
    raw: &[u8],
    stream_path: &str,
    format_year: u16,
    is_64bit: bool,
    ops: &[RealBimEdit],
) -> BimResult<Option<(Vec<u8>, usize)>> {
    let Some(paged): Option<PagedDeflateStream> =
        decode_multi_member_deflate(raw, MAX_PART_INFLATE)
    else {
        return Ok(None);
    };
    let Some(decoded) = decode_real_partition(raw, stream_path, format_year, is_64bit) else {
        return Ok(None);
    };

    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut applied = 0usize;

    for edit in ops {
        match edit {
            RealBimEdit::MoveXy {
                element_id,
                dx_m,
                dy_m,
            } => {
                if let Some(span) = decoded.spans.get(element_id) {
                    if let Some(boff) = span.bbox_f64_off {
                        if boff + 48 <= paged.inflated.len() {
                            let mut cur = read_bbox_ft(&paged.inflated, boff);
                            let dx_ft = m_to_ft(*dx_m);
                            let dy_ft = m_to_ft(*dy_m);
                            cur[0] += dx_ft;
                            cur[3] += dx_ft;
                            cur[1] += dy_ft;
                            cur[4] += dy_ft;
                            edits.push((boff, boff + 48, write_bbox_ft(&cur)));
                            applied += 1;
                        }
                    } else if let Some(off) = span.primary_f64_off {
                        if off + 8 <= paged.inflated.len() {
                            let old_ft = read_f64_le(&paged.inflated, off);
                            edits.push((
                                off,
                                off + 8,
                                (old_ft + m_to_ft(*dx_m)).to_le_bytes().to_vec(),
                            ));
                            applied += 1;
                        }
                    }
                }
            }
            RealBimEdit::SetSize {
                element_id,
                width_m,
                height_m,
            } => {
                if let Some(span) = decoded.spans.get(element_id) {
                    if let Some(boff) = span.bbox_f64_off {
                        if boff + 48 <= paged.inflated.len() {
                            let mut cur = read_bbox_ft(&paged.inflated, boff);
                            if let Some(w_m) = width_m {
                                let w_ft = m_to_ft(*w_m);
                                let dx = cur[3] - cur[0];
                                let dy = cur[4] - cur[1];
                                if dx >= dy {
                                    let cx = (cur[0] + cur[3]) * 0.5;
                                    cur[0] = cx - w_ft * 0.5;
                                    cur[3] = cx + w_ft * 0.5;
                                } else {
                                    let cy = (cur[1] + cur[4]) * 0.5;
                                    cur[1] = cy - w_ft * 0.5;
                                    cur[4] = cy + w_ft * 0.5;
                                }
                            }
                            if let Some(h_m) = height_m {
                                cur[5] = cur[2] + m_to_ft(*h_m);
                            }
                            edits.push((boff, boff + 48, write_bbox_ft(&cur)));
                            applied += 1;
                        }
                    } else if let Some(off) = span.primary_f64_off {
                        if let Some(val) = height_m.or(*width_m) {
                            if off + 8 <= paged.inflated.len() {
                                edits.push((off, off + 8, m_to_ft(val).to_le_bytes().to_vec()));
                                applied += 1;
                            }
                        }
                    }
                }
            }
            RealBimEdit::SetPrimaryF64 {
                element_id,
                value_m,
            } => {
                if let Some(span) = decoded.spans.get(element_id) {
                    if let Some(boff) = span.bbox_f64_off {
                        if boff + 48 <= paged.inflated.len() {
                            let mut cur = read_bbox_ft(&paged.inflated, boff);
                            cur[5] = cur[2] + m_to_ft(*value_m);
                            edits.push((boff, boff + 48, write_bbox_ft(&cur)));
                            applied += 1;
                        }
                    } else if let Some(off) = span.primary_f64_off {
                        if off + 8 <= paged.inflated.len() {
                            edits.push((off, off + 8, m_to_ft(*value_m).to_le_bytes().to_vec()));
                            applied += 1;
                        }
                    } else {
                        return Err(BimError::corrupt_stream(format!(
                            "Element '{element_id}' does not expose a writable f64 slot in '{stream_path}'"
                        )));
                    }
                }
            }
            RealBimEdit::Delete { element_id } => {
                if let Some(span) = decoded.spans.get(element_id) {
                    if span.body_end > span.body_start && span.body_end <= paged.inflated.len() {
                        edits.push((
                            span.body_start,
                            span.body_end,
                            vec![0u8; span.body_end - span.body_start],
                        ));
                        applied += 1;
                    }
                }
            }
        }
    }

    if edits.is_empty() {
        return Ok(None);
    }

    let patched = reencode_multi_member_deflate(&paged, raw, &edits)?;
    Ok(Some((patched, applied)))
}

/// Walk Section 1 `ElemRecHeader` entries with resync on the constant record magic word.
/// Returns deduplicated headers (keeping the last occurrence per element ID) and all Section 2
/// byte ranges sitting between or after Section 1 chunks.
fn scan_section1_headers(
    data: &[u8],
    is_64bit: bool,
    valid_eids: Option<&BTreeSet<u64>>,
) -> (Vec<HeaderInfo>, Vec<(usize, usize)>) {
    let mut out = Vec::new();
    let mut s2_ranges = Vec::new();
    let id_sz = if is_64bit { 8 } else { 4 };
    if data.len() < id_sz + 18 {
        return (out, s2_ranges);
    }
    let first_rlen = u32::from_le_bytes([
        data[id_sz],
        data[id_sz + 1],
        data[id_sz + 2],
        data[id_sz + 3],
    ]) as usize;
    if !(16..=65_536).contains(&first_rlen) || id_sz + 4 + first_rlen > data.len() {
        return (out, s2_ranges);
    }
    let hdr_magic = [
        data[id_sz + 4],
        data[id_sz + 5],
        data[id_sz + 6],
        data[id_sz + 7],
    ];
    // Confirm this really is a Section 1 header magic (2-byte tag + low variant byte + 0x00).
    if hdr_magic[3] != 0 || hdr_magic[2] > 8 || (hdr_magic[0] == 0 && hdr_magic[1] == 0) {
        return (out, s2_ranges);
    }

    let mut pos = 0usize;
    let mut last_good_end = 0usize;
    while pos + id_sz + 16 <= data.len() && out.len() < 650_000 {
        let eid_i = if is_64bit {
            i64::from_le_bytes([
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
                data[pos + 4],
                data[pos + 5],
                data[pos + 6],
                data[pos + 7],
            ])
        } else {
            i32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as i64
        };
        let rlen = u32::from_le_bytes([
            data[pos + id_sz],
            data[pos + id_sz + 1],
            data[pos + id_sz + 2],
            data[pos + id_sz + 3],
        ]) as usize;

        let step = if eid_i >= 0 && (16..=200_000).contains(&rlen) {
            let tail_a = pos + id_sz + rlen;
            let tail_b = pos + id_sz + 4 + rlen;
            if tail_a + 4 <= data.len()
                && u32::from_le_bytes([
                    data[tail_a],
                    data[tail_a + 1],
                    data[tail_a + 2],
                    data[tail_a + 3],
                ]) as usize
                    == rlen
            {
                Some((tail_a, tail_a + 4))
            } else if tail_b + 4 <= data.len()
                && u32::from_le_bytes([
                    data[tail_b],
                    data[tail_b + 1],
                    data[tail_b + 2],
                    data[tail_b + 3],
                ]) as usize
                    == rlen
            {
                Some((tail_b, tail_b + 4))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((body_end, next_pos)) = step {
            let body_start = pos + id_sz + 4;
            let body = &data[body_start..body_end];
            if body.len() >= 10 && body[0..2] == hdr_magic[0..2] && body[3] == 0 && body[2] <= 8 {
                let cat = i32::from_le_bytes([body[6], body[7], body[8], body[9]]);
                let (bbox_off, bbox_m) = extract_header_bbox_m(body, body_start, is_64bit);
                let bbox_rel = bbox_off.map(|bo| bo.saturating_sub(body_start));
                let refs = extract_header_refs(body, bbox_rel, is_64bit, valid_eids);
                let owner_view_is_none = if is_64bit {
                    body.len() < 22
                        || i64::from_le_bytes([
                            body[14], body[15], body[16], body[17], body[18], body[19], body[20],
                            body[21],
                        ]) == -1
                } else {
                    body.len() < 14
                        || i32::from_le_bytes([body[10], body[11], body[12], body[13]]) == -1
                };
                let class_tag = if body.len() >= 28 {
                    i16::from_le_bytes([body[26], body[27]])
                } else {
                    0
                };
                let design_option_id = if is_64bit && body.len() >= 46 {
                    i64::from_le_bytes([
                        body[38], body[39], body[40], body[41], body[42], body[43], body[44],
                        body[45],
                    ])
                } else {
                    -1
                };
                out.push(HeaderInfo {
                    eid: eid_i as u64,
                    cat,
                    body_start,
                    body_end,
                    bbox_off,
                    bbox_m,
                    refs,
                    owner_view_is_none,
                    body_len: body.len(),
                    class_tag,
                    design_option_id,
                });
            }
            pos = next_pos;
            last_good_end = next_pos;
            continue;
        }

        // Resync on `hdr_magic` within 64 KB first, then fall back to forward chunk search
        // across the rest of the stream so multi-chunk partitions are read completely.
        let fast_end = (pos + 65_536).min(data.len().saturating_sub(id_sz + 10));
        let mut resynced = false;
        let scan_start = pos + id_sz + 5;
        for search_limit in [fast_end, data.len().saturating_sub(id_sz + 10)] {
            if scan_start >= search_limit {
                continue;
            }
            let mut scan = scan_start;
            while let Some(rel) = data[scan..search_limit]
                .windows(4)
                .position(|w| w == hdr_magic)
            {
                let mpos = scan + rel;
                if mpos >= id_sz + 4 {
                    let cand_pos = mpos - id_sz - 4;
                    if cand_pos > pos {
                        let cand_rlen = u32::from_le_bytes([
                            data[cand_pos + id_sz],
                            data[cand_pos + id_sz + 1],
                            data[cand_pos + id_sz + 2],
                            data[cand_pos + id_sz + 3],
                        ]) as usize;
                        if (16..=200_000).contains(&cand_rlen) {
                            let ta = cand_pos + id_sz + cand_rlen;
                            let tb = cand_pos + id_sz + 4 + cand_rlen;
                            let tail_ok = (ta + 4 <= data.len()
                                && u32::from_le_bytes([
                                    data[ta],
                                    data[ta + 1],
                                    data[ta + 2],
                                    data[ta + 3],
                                ]) as usize
                                    == cand_rlen)
                                || (tb + 4 <= data.len()
                                    && u32::from_le_bytes([
                                        data[tb],
                                        data[tb + 1],
                                        data[tb + 2],
                                        data[tb + 3],
                                    ]) as usize
                                        == cand_rlen);
                            if tail_ok {
                                if cand_pos > last_good_end + 16 {
                                    s2_ranges.push((last_good_end, cand_pos));
                                }
                                pos = cand_pos;
                                resynced = true;
                                break;
                            }
                        }
                    }
                }
                scan = mpos + 4;
            }
            if resynced {
                break;
            }
        }
        if !resynced {
            break;
        }
    }
    if last_good_end < data.len() {
        s2_ranges.push((last_good_end, data.len()));
    }
    let mut last_idx_by_eid: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, h) in out.iter().enumerate() {
        last_idx_by_eid.insert(h.eid, i);
    }
    let deduped: Vec<HeaderInfo> = out
        .into_iter()
        .enumerate()
        .filter(|(i, h)| last_idx_by_eid.get(&h.eid) == Some(i))
        .map(|(_, h)| h)
        .collect();
    (deduped, s2_ranges)
}

/// Extract exact 48-byte `[min_x, min_y, min_z, max_x, max_y, max_z]` bbox in metres.
fn extract_header_bbox_m(
    body: &[u8],
    body_start: usize,
    is_64bit: bool,
) -> (Option<usize>, Option<[f64; 6]>) {
    if body.len() < 80 {
        return (None, None);
    }
    let preferred = if is_64bit { 76usize } else { 52usize };
    if preferred + 48 <= body.len() {
        if let Some(bb) = valid_bbox_ft(&body[preferred..preferred + 48]) {
            return (Some(body_start + preferred), Some(bbox_ft_to_m(bb)));
        }
    }
    let mut off = 32usize;
    while off + 48 <= body.len() {
        if let Some(bb) = valid_bbox_ft(&body[off..off + 48]) {
            return (Some(body_start + off), Some(bbox_ft_to_m(bb)));
        }
        off += 2;
    }
    (None, None)
}

fn valid_bbox_ft(slice: &[u8]) -> Option<[f64; 6]> {
    let mut b = [0.0f64; 6];
    for (i, slot) in b.iter_mut().enumerate() {
        let mut v = read_f64_le(slice, i * 8);
        if !v.is_finite() || v.abs() > 50_000.0 {
            return None;
        }
        if v.abs() < 1e-8 {
            v = 0.0;
        } else {
            let exp = (v.to_bits() >> 52) & 0x7FF;
            if !(975..=1042).contains(&exp) {
                return None;
            }
        }
        *slot = v;
    }
    let dx = b[3] - b[0];
    let dy = b[4] - b[1];
    let dz = b[5] - b[2];
    if dx < -1e-6 || dy < -1e-6 || dz < -1e-6 || (dx + dy + dz) <= 0.20 {
        return None;
    }
    Some(b)
}

fn bbox_ft_to_m(b: [f64; 6]) -> [f64; 6] {
    [
        ft_to_m(b[0]),
        ft_to_m(b[1]),
        ft_to_m(b[2]),
        ft_to_m(b[3]),
        ft_to_m(b[4]),
        ft_to_m(b[5]),
    ]
}

fn extract_header_refs(
    body: &[u8],
    bbox_rel: Option<usize>,
    is_64bit: bool,
    valid_eids: Option<&BTreeSet<u64>>,
) -> Vec<u64> {
    let mut refs = Vec::new();
    let stride = if is_64bit { 8 } else { 4 };
    let lim = body.len().min(360);
    let bb_start = bbox_rel.unwrap_or(usize::MAX);
    let bb_end = bb_start.saturating_add(48);
    if let Some(set) = valid_eids.filter(|s| !s.is_empty()) {
        let mut o = 10usize;
        while o + stride <= lim && refs.len() < 24 {
            if o >= bb_start && o < bb_end {
                o = bb_end;
                continue;
            }
            let v = if is_64bit {
                u64::from_le_bytes([
                    body[o],
                    body[o + 1],
                    body[o + 2],
                    body[o + 3],
                    body[o + 4],
                    body[o + 5],
                    body[o + 6],
                    body[o + 7],
                ])
            } else {
                u32::from_le_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as u64
            };
            if v > 10 && set.contains(&v) && !refs.contains(&v) {
                refs.push(v);
            }
            o += 2;
        }
        return refs;
    }
    let mut o = 10usize;
    while o + stride <= lim && refs.len() < 12 {
        if o >= bb_start && o < bb_end {
            o = bb_end;
            continue;
        }
        let v = if is_64bit {
            u64::from_le_bytes([
                body[o],
                body[o + 1],
                body[o + 2],
                body[o + 3],
                body[o + 4],
                body[o + 5],
                body[o + 6],
                body[o + 7],
            ])
        } else {
            u32::from_le_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as u64
        };
        if v > 10 && v < 10_000_000 && !refs.contains(&v) {
            refs.push(v);
        }
        o += stride;
    }
    refs
}

fn resolve_labels(
    h: &HeaderInfo,
    labels_by_eid: &BTreeMap<u64, Vec<String>>,
    global_graph: Option<&GlobalLabelGraph>,
    local_datum_eids: Option<&BTreeSet<u64>>,
) -> Vec<String> {
    let is_datum = |eid: u64| -> bool {
        local_datum_eids.is_some_and(|s| s.contains(&eid))
            || global_graph.is_some_and(|g| g.datum_eids.contains(&eid))
    };
    let mut out: Vec<String> = Vec::new();
    let push_unique = |dst: &mut Vec<String>, src: &[String]| {
        for s in src {
            if dst.len() >= 4 {
                break;
            }
            if !dst.iter().any(|e| e == s) {
                dst.push(s.clone());
            }
        }
    };
    if let Some(lbls) = labels_by_eid.get(&h.eid) {
        push_unique(&mut out, lbls);
    }
    if let Some(g) = global_graph {
        if out.is_empty() {
            if let Some(lbls) = g.labels_by_eid.get(&h.eid) {
                push_unique(&mut out, lbls);
            }
        }
        for r in &h.refs {
            if out.len() >= 4 {
                break;
            }
            if is_datum(*r) {
                continue;
            }
            if let Some(lbls) = labels_by_eid.get(r).or_else(|| g.labels_by_eid.get(r)) {
                push_unique(&mut out, lbls);
            }
        }
        if out.len() < 2 {
            for r in &h.refs {
                if out.len() >= 4 {
                    break;
                }
                if is_datum(*r) {
                    continue;
                }
                if let Some(r2s) = g.refs_by_eid.get(r) {
                    for r2 in r2s {
                        if out.len() >= 4 {
                            break;
                        }
                        if is_datum(*r2) {
                            continue;
                        }
                        if let Some(lbls) =
                            labels_by_eid.get(r2).or_else(|| g.labels_by_eid.get(r2))
                        {
                            push_unique(&mut out, lbls);
                        }
                    }
                }
            }
        }
    } else if out.is_empty() {
        for r in &h.refs {
            if is_datum(*r) {
                continue;
            }
            if let Some(lbls) = labels_by_eid.get(r) {
                push_unique(&mut out, lbls);
                if out.len() >= 4 {
                    break;
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct S2InstancePlacement {
    tight_bb_m: Option<[f64; 6]>,
    insert_xy: Option<[f64; 2]>,
    facing_xy: Option<[f64; 2]>,
    hand_xy: Option<[f64; 2]>,
}

fn extract_s2_instance_placement(
    s2_body: &[u8],
    s1_bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> S2InstancePlacement {
    let mut pl = S2InstancePlacement::default();
    if s2_body.len() < 284 {
        return pl;
    }
    if let Some(tbb_ft) = valid_bbox_ft(&s2_body[80..128]) {
        let mut tbb = bbox_ft_to_m(tbb_ft);
        tbb[0] -= ox;
        tbb[3] -= ox;
        tbb[1] -= oy;
        tbb[4] -= oy;
        let close = tbb[0] >= s1_bb_m[0] - 0.8
            && tbb[3] <= s1_bb_m[3] + 0.8
            && tbb[1] >= s1_bb_m[1] - 0.8
            && tbb[4] <= s1_bb_m[4] + 0.8;
        if close {
            if tbb[2] < s1_bb_m[2] - 0.8 || tbb[5] > s1_bb_m[5] + 0.8 {
                tbb[2] = s1_bb_m[2];
                tbb[5] = s1_bb_m[5];
            }
            pl.tight_bb_m = Some(tbb);
        }
    }
    let ix = ft_to_m(read_f64_le(s2_body, 260)) - ox;
    let iy = ft_to_m(read_f64_le(s2_body, 268)) - oy;
    if ix.is_finite()
        && iy.is_finite()
        && ix >= s1_bb_m[0] - 0.5
        && ix <= s1_bb_m[3] + 0.5
        && iy >= s1_bb_m[1] - 0.5
        && iy <= s1_bb_m[4] + 0.5
    {
        pl.insert_xy = Some([ix, iy]);
    }
    let mut o = 176usize;
    let lim = 240usize.min(s2_body.len().saturating_sub(24));
    while o <= lim {
        let vx = read_f64_le(s2_body, o);
        let vy = read_f64_le(s2_body, o + 8);
        let vz = read_f64_le(s2_body, o + 16);
        if vx.is_finite() && vy.is_finite() && vz.is_finite() && vz.abs() < 0.05 {
            let norm2 = vx * vx + vy * vy + vz * vz;
            if (norm2 - 1.0).abs() < 1e-4 {
                let v = [vx, vy];
                if pl.facing_xy.is_none() {
                    pl.facing_xy = Some(v);
                    o += 24;
                    continue;
                } else if let Some(fv) = pl.facing_xy {
                    if (fv[0] * v[0] + fv[1] * v[1]).abs() < 0.15 {
                        pl.hand_xy = Some(v);
                        break;
                    }
                }
            }
        }
        o += 4;
    }
    pl
}

fn parse_opening_width_from_label_m(label: &str) -> Option<f64> {
    let bytes = label.as_bytes();
    for i in 0..bytes.len() {
        if matches!(bytes[i], b'/' | b'\\' | b'*' | b'x' | b'X') {
            let mut l = i;
            while l > 0 && bytes[l - 1].is_ascii_digit() {
                l -= 1;
            }
            let mut r = i + 1;
            while r < bytes.len() && bytes[r].is_ascii_digit() {
                r += 1;
            }
            if l < i && i + 1 < r {
                if let Ok(cm) = label[l..i].parse::<f64>() {
                    if (50.0..=320.0).contains(&cm) {
                        return Some((cm / 100.0 * 1000.0).round() / 1000.0);
                    }
                }
            }
        }
    }
    let low = label.to_ascii_lowercase();
    let is_door_or_blast = label.contains("דלת")
        || low.contains("door")
        || low.contains("mmd")
        || label.contains("ממד")
        || label.contains("ממ\"ד")
        || label.contains("הדף");
    if is_door_or_blast {
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let prev_ok = start == 0 || !bytes[start - 1].is_ascii_digit();
                let next_ok = i == bytes.len() || (!bytes[i].is_ascii_digit() && bytes[i] != b'%');
                if prev_ok && next_ok {
                    if let Ok(v) = label[start..i].parse::<u32>() {
                        if matches!(v, 70 | 75 | 80 | 85 | 90 | 95 | 100 | 110) {
                            return Some((v as f64 / 100.0 * 1000.0).round() / 1000.0);
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn classify_fixture_with_category(
    lbls: &[String],
    fam_name: &str,
    primary_name: &str,
    category: &str,
    cat_id: i32,
    w: f64,
    d: f64,
    h_m: f64,
    kind: &BimElementKind,
) -> String {
    if matches!(kind, BimElementKind::Column) {
        return "column".into();
    }
    if matches!(kind, BimElementKind::Beam) {
        return "beam".into();
    }
    let joined = lbls.join(" ").to_ascii_lowercase();
    let joined_he = lbls.join(" ");
    // Rugs must be detected before beds/tables (rugs frequently share height ~0.15 m with bbox area >= 3 m^2).
    if joined.contains("rug")
        || joined.contains("fu_rug")
        || joined.contains("carpet")
        || joined_he.contains("שטיח")
        || (cat_id == CAT_FURNITURE && h_m <= 0.20 && w.min(d) >= 1.10)
    {
        return "rug".into();
    }
    // Washing machines / laundry closets must be detected before toilets/wc.
    if joined.contains("wash-dry")
        || joined.contains("washer")
        || joined.contains("washing")
        || joined.contains("dryer")
        || joined.contains("laundry")
        || joined_he.contains("כביסה")
        || joined_he.contains("מייבש")
    {
        return "washer".into();
    }
    // Large kitchen casework assemblies must be detected before sink/stove parameter label matches.
    if (cat_id == CAT_CASEWORK && w.max(d) >= 1.25)
        || ((joined.contains("kitchen")
            || joined_he.contains("מטבח")
            || joined.contains("stove offset")
            || joined.contains("sink offset"))
            && w.max(d) >= 1.25)
    {
        return "kitchen_counter".into();
    }
    if joined.contains("table - round")
        || (joined.contains("round") && joined.contains("table"))
        || (cat_id == CAT_FURNITURE
            && h_m <= 0.48
            && (w - d).abs() <= 0.18
            && (0.55..=1.35).contains(&w))
    {
        return "coffee_table_round".into();
    }
    if joined.contains("sofa")
        || joined.contains("couch")
        || joined.contains("armchair")
        || joined_he.contains("ספה")
        || joined_he.contains("כורס")
        || ((joined.contains("acc1") || joined.contains("textile"))
            && w.max(d) >= 0.75
            && (0.35..=1.05).contains(&h_m))
    {
        return "sofa".into();
    }
    if joined.contains("chair")
        || joined_he.contains("כסא")
        || (cat_id == CAT_FURNITURE
            && (0.42..=0.68).contains(&w)
            && (0.42..=0.68).contains(&d)
            && (0.70..=1.10).contains(&h_m))
    {
        return "chair".into();
    }
    if joined.contains("parallel 45")
        || joined.contains("dining")
        || (joined.contains("table") && h_m >= 0.55)
    {
        return "dining_table".into();
    }
    if let Some(fk) = classify_fixture_kind(fam_name, primary_name, category) {
        return fk;
    }
    match cat_id {
        CAT_PLUMBING => {
            if joined.contains("sink")
                || joined.contains("basin")
                || joined.contains("tap")
                || joined_he.contains("כיור")
            {
                "sink".into()
            } else if joined.contains("shower") || joined_he.contains("מקלח") {
                "shower".into()
            } else if joined.contains("bath")
                || joined.contains("tub")
                || joined_he.contains("אמבט")
            {
                "bath".into()
            } else {
                "toilet".into()
            }
        }
        CAT_CASEWORK => {
            if h_m >= 1.85 {
                "wardrobe".into()
            } else {
                "kitchen_counter".into()
            }
        }
        CAT_FURNITURE | CAT_FURNITURE_SYSTEMS => {
            if joined.contains("bed")
                || joined.contains("side table")
                || joined_he.contains("מיטה")
                || ((0.32..=1.35).contains(&h_m)
                    && ((w >= 1.35 && d >= 1.80) || (d >= 1.35 && w >= 1.80)))
            {
                "bed".into()
            } else if joined.contains("desk") || joined_he.contains("שולחן עבודה") {
                "desk".into()
            } else if joined.contains("wardrobe")
                || joined.contains("closet")
                || joined_he.contains("ארון")
            {
                "wardrobe".into()
            } else {
                "furniture".into()
            }
        }
        _ => "furniture".into(),
    }
}

#[allow(dead_code)]
fn is_generic_room_tag(s: &str, eid: u64) -> bool {
    let t = s.trim();
    t == format!("Room {eid}")
        || t == "Room"
        || (t.chars().count() <= 8 && t.chars().any(|c| c.is_ascii_digit()) && !t.contains("ממ"))
}

/// Walk self-framed `[eid][hash][rlen][body][rlen]` blocks.
fn walk_framed_blocks(
    data: &[u8],
    start_pos: usize,
    is_64bit: bool,
) -> Vec<(u64, usize, usize, usize, usize)> {
    walk_framed_blocks_in_ranges(data, &[(start_pos, data.len())], is_64bit)
}

/// Walk self-framed `[eid][hash][rlen][body][rlen]` blocks across multiple byte ranges.
fn walk_framed_blocks_in_ranges(
    data: &[u8],
    ranges: &[(usize, usize)],
    is_64bit: bool,
) -> Vec<(u64, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    let id_sz = if is_64bit { 8 } else { 4 };
    for &(range_start, range_end) in ranges {
        let mut pos = range_start.min(data.len());
        let n = range_end.min(data.len());
        while pos + 12 <= n && out.len() < 650_000 {
            let rlen = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            if (12..=512_000).contains(&rlen) && pos + 4 + rlen + 4 <= n {
                let tail = u32::from_le_bytes([
                    data[pos + 4 + rlen],
                    data[pos + 4 + rlen + 1],
                    data[pos + 4 + rlen + 2],
                    data[pos + 4 + rlen + 3],
                ]) as usize;
                if tail == rlen {
                    let pre_off = pos.saturating_sub(id_sz + 4);
                    let eid = if pos >= id_sz + 4 {
                        if is_64bit {
                            u64::from_le_bytes([
                                data[pre_off],
                                data[pre_off + 1],
                                data[pre_off + 2],
                                data[pre_off + 3],
                                data[pre_off + 4],
                                data[pre_off + 5],
                                data[pre_off + 6],
                                data[pre_off + 7],
                            ])
                        } else {
                            u32::from_le_bytes([
                                data[pre_off],
                                data[pre_off + 1],
                                data[pre_off + 2],
                                data[pre_off + 3],
                            ]) as u64
                        }
                    } else {
                        0
                    };
                    if eid > 0 && eid < 100_000_000 {
                        out.push((eid, pre_off, pos + 4, pos + 4 + rlen, pos + 4 + rlen + 4));
                        pos += 4 + rlen + 4;
                        continue;
                    }
                }
            }
            pos += 1;
        }
        if out.len() >= 650_000 {
            break;
        }
    }
    out
}

fn detect_direct_cat(body: &[u8]) -> Option<i32> {
    if body.len() < 4 {
        return None;
    }
    let v = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    is_known_category(v).then_some(v)
}

fn is_known_category(cat: i32) -> bool {
    matches!(
        cat,
        CAT_WALLS
            | CAT_WINDOWS
            | CAT_DOORS
            | CAT_FLOORS
            | CAT_ROOFS
            | CAT_CEILINGS
            | CAT_FURNITURE_SYSTEMS
            | CAT_FURNITURE
            | CAT_COLUMNS
            | CAT_STAIRS
            | CAT_STAIRS_RUNS
            | CAT_STAIRS_LANDINGS
            | CAT_RAILINGS
            | CAT_ROOMS
            | CAT_CURTAIN_PANELS
            | CAT_CURTAIN_MULLIONS
            | CAT_LEVELS
            | CAT_GRIDS
            | CAT_CASEWORK
            | CAT_PLUMBING
            | CAT_WALL_SWEEPS
            | CAT_FRAMING
            | CAT_STRUCTURAL_COLUMNS
            | CAT_SPECIALITY
    )
}

fn category_to_kind(cat: i32) -> Option<BimElementKind> {
    match cat {
        CAT_LEVELS => Some(BimElementKind::Level),
        CAT_GRIDS => Some(BimElementKind::Grid),
        CAT_WALLS => Some(BimElementKind::Wall),
        CAT_FLOORS | CAT_STAIRS_LANDINGS => Some(BimElementKind::Floor),
        CAT_CEILINGS => Some(BimElementKind::Ceiling),
        CAT_ROOFS => Some(BimElementKind::Roof),
        CAT_STAIRS | CAT_STAIRS_RUNS => Some(BimElementKind::Stair),
        CAT_RAILINGS => Some(BimElementKind::Railing),
        CAT_DOORS => Some(BimElementKind::Door),
        CAT_WINDOWS | CAT_CURTAIN_PANELS => Some(BimElementKind::Window),
        CAT_CURTAIN_MULLIONS => Some(BimElementKind::Fixture),
        CAT_COLUMNS | CAT_STRUCTURAL_COLUMNS => Some(BimElementKind::Column),
        CAT_FRAMING => Some(BimElementKind::Beam),
        CAT_ROOMS => Some(BimElementKind::Room),
        CAT_FURNITURE | CAT_FURNITURE_SYSTEMS | CAT_PLUMBING | CAT_CASEWORK | CAT_SPECIALITY => {
            Some(BimElementKind::Fixture)
        }
        _ => None,
    }
}

fn category_name(cat: i32) -> &'static str {
    match cat {
        CAT_LEVELS => "OST_Levels",
        CAT_GRIDS => "OST_Grids",
        CAT_WALLS => "OST_Walls",
        CAT_FLOORS => "OST_Floors",
        CAT_CEILINGS => "OST_Ceilings",
        CAT_ROOFS => "OST_Roofs",
        CAT_STAIRS => "OST_Stairs",
        CAT_STAIRS_RUNS => "OST_StairsRuns",
        CAT_STAIRS_LANDINGS => "OST_StairsLandings",
        CAT_RAILINGS => "OST_StairsRailing",
        CAT_DOORS => "OST_Doors",
        CAT_WINDOWS => "OST_Windows",
        CAT_CURTAIN_PANELS => "OST_CurtainWallPanels",
        CAT_CURTAIN_MULLIONS => "OST_CurtainWallMullions",
        CAT_COLUMNS => "OST_Columns",
        CAT_STRUCTURAL_COLUMNS => "OST_StructuralColumns",
        CAT_FRAMING => "OST_StructuralFraming",
        CAT_ROOMS => "OST_Rooms",
        CAT_FURNITURE => "OST_Furniture",
        CAT_FURNITURE_SYSTEMS => "OST_FurnitureSystems",
        CAT_PLUMBING => "OST_PlumbingFixtures",
        CAT_CASEWORK => "OST_Casework",
        CAT_WALL_SWEEPS => "OST_WallSweeps",
        CAT_SPECIALITY => "OST_SpecialityEquipment",
        _ => "UnknownOpaque",
    }
}

fn is_datum_head_label(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.ends_with(" head")
        || low.contains("level head")
        || low.contains("section head")
        || low.contains("callout head")
        || low.contains("8mm head")
        || low.contains("1/4\" head")
}

fn is_generic_level_name(s: &str) -> bool {
    let t = s.trim().to_ascii_lowercase();
    t.starts_with("level ") && t[6..].chars().all(|c| c.is_ascii_digit())
}

fn parse_wall_thickness_m(name: &str) -> Option<f64> {
    let low = name.to_ascii_lowercase();
    let mut cur = String::new();
    let bytes = low.as_bytes();
    for (i, ch) in low.char_indices() {
        if ch.is_ascii_digit() || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(v) = cur.parse::<f64>() {
                let tail = &low[i..];
                if (tail.starts_with("mm") || tail.starts_with(" mm"))
                    && (50.0..=800.0).contains(&v)
                {
                    return Some((v / 1000.0 * 1000.0).round() / 1000.0);
                }
                if (tail.starts_with("cm")
                    || tail.starts_with(" cm")
                    || tail.starts_with("ס\"מ")
                    || tail.starts_with(" ס\"מ"))
                    && (5.0..=80.0).contains(&v)
                {
                    return Some((v / 100.0 * 1000.0).round() / 1000.0);
                }
                if tail.starts_with('"') && (2.0..=30.0).contains(&v) {
                    return Some((v * 0.0254 * 1000.0).round() / 1000.0);
                }
            }
            cur.clear();
        }
    }
    let _ = bytes;
    None
}

fn detect_diagonal_flip(body: &[u8], bb: [f64; 4], ox: f64, oy: f64) -> bool {
    let lim = body.len().min(4096);
    let mut hit_main = 0u32;
    let mut hit_anti = 0u32;
    let [x0, y0, x1, y1] = bb;
    let tol = 0.65;
    let mut o = 0usize;
    while o + 16 <= lim {
        let px = ft_to_m(read_f64_le(body, o)) - ox;
        let py = ft_to_m(read_f64_le(body, o + 8)) - oy;
        if px.is_finite() && py.is_finite() {
            if (px - x0).hypot(py - y0) < tol || (px - x1).hypot(py - y1) < tol {
                hit_main += 1;
            }
            if (px - x0).hypot(py - y1) < tol || (px - x1).hypot(py - y0) < tol {
                hit_anti += 1;
            }
        }
        o += 4;
    }
    hit_anti > hit_main
}

fn default_kind_label(kind: &BimElementKind, eid: u64) -> String {
    match kind {
        BimElementKind::Level => format!("Level {eid}"),
        BimElementKind::Wall => format!("Wall {eid}"),
        BimElementKind::Door => format!("Door {eid}"),
        BimElementKind::Window => format!("Window {eid}"),
        BimElementKind::Floor => format!("Floor {eid}"),
        BimElementKind::Roof => format!("Roof {eid}"),
        BimElementKind::Ceiling => format!("Ceiling {eid}"),
        BimElementKind::Room => format!("Room {eid}"),
        BimElementKind::Stair => format!("Stair {eid}"),
        BimElementKind::Railing => format!("Railing {eid}"),
        BimElementKind::Fixture => format!("Fixture {eid}"),
        _ => format!("Element {eid}"),
    }
}

fn make_base_elem(
    id: String,
    eid: u64,
    format_year: u16,
    partition_id: u32,
    kind: BimElementKind,
    category: &str,
    name: String,
) -> BimElement {
    BimElement {
        id,
        element_id: eid,
        unique_id: format!("bim-{format_year}-{partition_id}-{eid}"),
        kind,
        category: category.into(),
        name,
        storey_id: None,
        family_symbol_id: None,
        family_name: None,
        type_name: None,
        host_id: None,
        structural_role: None,
        is_external: false,
        locked: false,
        is_opaque: false,
        original_blob_hex: None,
        elevation_m: None,
        height_m: None,
        thickness_m: None,
        width_m: None,
        depth_m: None,
        sill_m: None,
        rotation_rad: None,
        fixture_kind: None,
        line_xy: Vec::new(),
        polygon_xy: Vec::new(),
        holes_xy: Vec::new(),
        layers: Vec::new(),
        riser_count: None,
        tread_depth_m: None,
        parameters: BTreeMap::new(),
        grep: None,
    }
}

fn simplify_collinear_2d(pts: Vec<[f64; 2]>) -> Vec<[f64; 2]> {
    if pts.len() < 4 {
        return pts;
    }
    let mut out = Vec::with_capacity(pts.len());
    let n = pts.len();
    for i in 0..n {
        let a = pts[(i + n - 1) % n];
        let b = pts[i];
        let c = pts[(i + 1) % n];
        let abx = b[0] - a[0];
        let aby = b[1] - a[1];
        let bcx = c[0] - b[0];
        let bcy = c[1] - b[1];
        let la = abx.hypot(aby);
        let lb = bcx.hypot(bcy);
        if la <= 1e-4 || lb <= 1e-4 {
            continue;
        }
        let cross_norm = (abx * bcy - aby * bcx).abs() / (la * lb);
        if cross_norm >= 0.015 {
            out.push(b);
        }
    }
    if out.len() >= 3 {
        out
    } else {
        pts
    }
}

fn poly_shoelace_area_abs(pts: &[[f64; 2]]) -> f64 {
    if pts.len() < 3 {
        return 0.0;
    }
    let mut acc = 0.0;
    for i in 0..pts.len() {
        let j = (i + 1) % pts.len();
        acc += pts[i][0] * pts[j][1] - pts[j][0] * pts[i][1];
    }
    (acc * 0.5).abs()
}

/// Extract exact closed room boundary polygon stored at `-174`-byte stride near the end
/// of a 64-bit `CAT_ROOMS` Section 2 payload.
fn extract_room_boundary_polygon_m(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> Option<Vec<[f64; 2]>> {
    if s2_body.len() < 240 {
        return None;
    }
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let bbox_area = (x1 - x0).max(0.0) * (y1 - y0).max(0.0);
    if bbox_area <= 0.15 {
        return None;
    }
    let low_lim = s2_body.len().saturating_sub(2400).max(128);
    // Prefer top-plane (`z1`) loop anchors first so trailing zero padding after `(x, y, z)`
    // can never masquerade as a `(y, z, 0.0)` loop when `z0 == 0.0`.
    for target_plane_z in [z1, z0] {
        let mut off = s2_body.len().saturating_sub(24);
        while off >= low_lim {
            let x = read_f64_le(s2_body, off);
            let y = read_f64_le(s2_body, off + 8);
            let z = read_f64_le(s2_body, off + 16);
            let non_zero_pad = x.abs() > 1e-8 || y.abs() > 1e-8 || z.abs() > 1e-8;
            if non_zero_pad && x.is_finite() && y.is_finite() && z.is_finite() {
                let xm = ft_to_m(x) - ox;
                let ym = ft_to_m(y) - oy;
                let zm = ft_to_m(z);
                let in_xy =
                    xm >= x0 - 0.30 && xm <= x1 + 0.30 && ym >= y0 - 0.30 && ym <= y1 + 0.30;
                if in_xy && (zm - target_plane_z).abs() <= 0.10 && off >= 128 + 174 * 2 {
                    let x2 = read_f64_le(s2_body, off - 174);
                    let y2 = read_f64_le(s2_body, off - 166);
                    let z2 = read_f64_le(s2_body, off - 158);
                    let x3 = read_f64_le(s2_body, off - 174 * 2);
                    let y3 = read_f64_le(s2_body, off - 174 * 2 + 8);
                    let z3 = read_f64_le(s2_body, off - 174 * 2 + 16);
                    if x2.is_finite()
                        && y2.is_finite()
                        && z2.is_finite()
                        && x3.is_finite()
                        && y3.is_finite()
                        && z3.is_finite()
                        && (ft_to_m(z2) - zm).abs() <= 0.10
                        && (ft_to_m(z3) - zm).abs() <= 0.10
                    {
                        let mut pts = Vec::new();
                        let mut p = off;
                        while p >= 128 && pts.len() < 128 {
                            let px = read_f64_le(s2_body, p);
                            let py = read_f64_le(s2_body, p + 8);
                            let pz = read_f64_le(s2_body, p + 16);
                            if !(px.is_finite() && py.is_finite() && pz.is_finite()) {
                                break;
                            }
                            let pxm = ft_to_m(px) - ox;
                            let pym = ft_to_m(py) - oy;
                            let pzm = ft_to_m(pz);
                            if (pzm - zm).abs() > 0.10
                                || pxm < x0 - 0.30
                                || pxm > x1 + 0.30
                                || pym < y0 - 0.30
                                || pym > y1 + 0.30
                            {
                                break;
                            }
                            let pt = [pxm, pym];
                            if pts.last().is_none_or(|prev: &[f64; 2]| {
                                (pt[0] - prev[0]).hypot(pt[1] - prev[1]) > 0.015
                            }) {
                                pts.push(pt);
                            }
                            if p < 174 {
                                break;
                            }
                            p -= 174;
                        }
                        if pts.len() >= 2
                            && (pts[0][0] - pts[pts.len() - 1][0])
                                .hypot(pts[0][1] - pts[pts.len() - 1][1])
                                <= 0.02
                        {
                            pts.pop();
                        }
                        let cleaned = simplify_collinear_2d(pts);
                        let area = poly_shoelace_area_abs(&cleaned);
                        if cleaned.len() >= 3
                            && area >= 0.15 * bbox_area
                            && area <= 1.08 * bbox_area
                        {
                            return Some(cleaned);
                        }
                    }
                }
            }
            if off == 0 {
                break;
            }
            off -= 1;
        }
    }
    None
}

/// Extract exact oriented wall centerline and thickness from 72-byte vertical planar face frames
/// `(origin: <3d>, u≈±Z, v=(vx,vy,0))` in a wall Section 2 payload.
fn extract_wall_brep_axis_and_thickness_m(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> Option<([f64; 2], [f64; 2], f64)> {
    let tail_start = s2_body
        .len()
        .saturating_sub(40_960)
        .max(128.min(s2_body.len()));
    if s2_body.len() < tail_start + 72 {
        return None;
    }
    let [x0, y0, _z0, x1, y1, _z1] = bb_m;
    let dx = (x1 - x0).max(0.05);
    let dy = (y1 - y0).max(0.05);
    let max_span = dx.max(dy);
    if max_span < 0.25 {
        return None;
    }

    let mut faces: Vec<([f64; 2], [f64; 2])> = Vec::new();
    let mut o = tail_start;
    let end_lim = s2_body.len() - 72;
    while o <= end_lim {
        let px = read_f64_le(s2_body, o);
        let py = read_f64_le(s2_body, o + 8);
        let pz = read_f64_le(s2_body, o + 16);
        let ux = read_f64_le(s2_body, o + 24);
        let uy = read_f64_le(s2_body, o + 32);
        let uz = read_f64_le(s2_body, o + 40);
        let vx = read_f64_le(s2_body, o + 48);
        let vy = read_f64_le(s2_body, o + 56);
        let vz = read_f64_le(s2_body, o + 64);
        if px.is_finite()
            && py.is_finite()
            && pz.is_finite()
            && ux.abs() < 0.02
            && uy.abs() < 0.02
            && (uz.abs() - 1.0).abs() < 1e-3
            && vz.abs() < 0.02
            && ((vx * vx + vy * vy) - 1.0).abs() < 1e-3
        {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            if xm >= x0 - 0.45 && xm <= x1 + 0.45 && ym >= y0 - 0.45 && ym <= y1 + 0.45 {
                let (tx, ty) = if vx < -1e-4 || (vx.abs() <= 1e-4 && vy < 0.0) {
                    (-vx, -vy)
                } else {
                    (vx, vy)
                };
                faces.push(([xm, ym], [tx, ty]));
                o += 72;
                continue;
            }
        }
        o += 1;
    }
    if faces.len() < 2 {
        return None;
    }

    // Group faces by tangent direction (within ~2.5 deg) and pick dominant cluster aligned with wall span.
    let mut clusters: Vec<([f64; 2], Vec<[f64; 2]>)> = Vec::new();
    for (pt, dir) in faces {
        if let Some(c) = clusters
            .iter_mut()
            .find(|(d, _)| (d[0] * dir[0] + d[1] * dir[1]).abs() >= 0.998)
        {
            c.1.push(pt);
        } else {
            clusters.push((dir, vec![pt]));
        }
    }
    let dom_x = dx >= dy;
    let best = clusters
        .into_iter()
        .filter(|(dir, pts)| {
            if pts.len() < 2 {
                return false;
            }
            if max_span >= 0.65 {
                if dom_x {
                    dir[0].abs() >= dir[1].abs()
                } else {
                    dir[1].abs() >= dir[0].abs()
                }
            } else {
                true
            }
        })
        .max_by_key(|(_, pts)| pts.len())?;

    let (tx, ty) = (best.0[0], best.0[1]);
    let nx = -ty;
    let ny = tx;
    let mut ns: Vec<f64> = best.1.iter().map(|p| p[0] * nx + p[1] * ny).collect();
    ns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // Collapse face normal positions within 1.5 cm into distinct planes.
    let mut planes: Vec<f64> = Vec::new();
    for v in ns {
        if planes.last().is_none_or(|p| (v - *p) > 0.015) {
            planes.push(v);
        }
    }
    if planes.len() < 2 {
        return None;
    }
    // Choose outer parallel pair spanning 0.05..=0.65 m (avoiding tiny reveal steps).
    let total_span = planes[planes.len() - 1] - planes[0];
    let (n_a, n_b) = if (0.05..=0.65).contains(&total_span) {
        (planes[0], planes[planes.len() - 1])
    } else {
        let mut chosen: Option<(f64, f64)> = None;
        for i in 0..planes.len() {
            for j in (i + 1)..planes.len() {
                let d = planes[j] - planes[i];
                if (0.05..=0.65).contains(&d) && chosen.is_none_or(|(ca, cb)| d > cb - ca) {
                    chosen = Some((planes[i], planes[j]));
                }
            }
        }
        chosen?
    };
    let thick = n_b - n_a;
    let n_mid = 0.5 * (n_a + n_b);

    let ss_face: Vec<f64> = best.1.iter().map(|p| p[0] * tx + p[1] * ty).collect();
    let f_min = ss_face.iter().copied().fold(f64::INFINITY, f64::min);
    let f_max = ss_face.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let (s0, s1) = if (f_max - f_min) >= 0.72 * max_span {
        (f_min, f_max)
    } else {
        let corners = [[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
        let c_min = corners
            .iter()
            .map(|p| p[0] * tx + p[1] * ty)
            .fold(f64::INFINITY, f64::min);
        let c_max = corners
            .iter()
            .map(|p| p[0] * tx + p[1] * ty)
            .fold(f64::NEG_INFINITY, f64::max);
        let end_trim = 0.5 * thick * (tx.abs() * ty.abs()).min(0.45);
        (c_min + end_trim, c_max - end_trim)
    };
    if s1 <= s0 + 0.05 {
        return None;
    }
    let a = [tx * s0 + nx * n_mid, ty * s0 + ny * n_mid];
    let b = [tx * s1 + nx * n_mid, ty * s1 + ny * n_mid];
    Some((a, b, thick))
}

type SlabBrepLoops = (Vec<[f64; 2]>, Vec<Vec<[f64; 2]>>);

/// Extract stepped outer floor slab polygon and inner stairwell/shaft hole loops by chaining
/// directed 2D vertical-face rays `(origin, dir)` inside a floor Section 2 payload.
fn extract_slab_brep_loops_m(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> Option<SlabBrepLoops> {
    let tail_start = s2_body
        .len()
        .saturating_sub(48_000)
        .max(128.min(s2_body.len()));
    if s2_body.len() < tail_start + 72 {
        return None;
    }
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let bbox_area = (x1 - x0).max(0.0) * (y1 - y0).max(0.0);
    if bbox_area < 0.5 {
        return None;
    }

    let mut rays: Vec<([f64; 2], [f64; 2])> = Vec::new();
    let mut o = tail_start;
    let end_lim = s2_body.len() - 72;
    while o <= end_lim && rays.len() < 256 {
        let px = read_f64_le(s2_body, o);
        let py = read_f64_le(s2_body, o + 8);
        let pz = read_f64_le(s2_body, o + 16);
        let ux = read_f64_le(s2_body, o + 24);
        let uy = read_f64_le(s2_body, o + 32);
        let uz = read_f64_le(s2_body, o + 40);
        let vx = read_f64_le(s2_body, o + 48);
        let vy = read_f64_le(s2_body, o + 56);
        let vz = read_f64_le(s2_body, o + 64);
        if px.is_finite()
            && py.is_finite()
            && pz.is_finite()
            && ux.abs() < 0.02
            && uy.abs() < 0.02
            && (uz.abs() - 1.0).abs() < 1e-3
            && vz.abs() < 0.02
            && ((vx * vx + vy * vy) - 1.0).abs() < 1e-3
        {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            let zm = ft_to_m(pz);
            let in_xy = xm >= x0 - 0.30 && xm <= x1 + 0.30 && ym >= y0 - 0.30 && ym <= y1 + 0.30;
            let on_z = (zm - z0).abs() <= 0.15 || (zm - z1).abs() <= 0.15;
            if in_xy && on_z {
                let dup = rays.iter().any(|(rp, rd)| {
                    (rp[0] - xm).hypot(rp[1] - ym) <= 0.025 && (rd[0] * vx + rd[1] * vy) >= 0.98
                });
                if !dup {
                    rays.push(([xm, ym], [vx, vy]));
                }
                o += 72;
                continue;
            }
        }
        o += 1;
    }
    if rays.len() < 4 {
        return None;
    }

    // Build successor link along each ray to nearest point ahead within 8 cm perpendicular tolerance.
    let n = rays.len();
    let mut next_idx: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        let (pi, di) = rays[i];
        let mut best: Option<(f64, usize)> = None;
        for (j, (pj, _)) in rays.iter().enumerate() {
            if i == j {
                continue;
            }
            let rx = pj[0] - pi[0];
            let ry = pj[1] - pi[1];
            let along = rx * di[0] + ry * di[1];
            let perp = (rx * di[1] - ry * di[0]).abs();
            if along > 0.08 && perp <= 0.08 && best.is_none_or(|(d, _)| along < d) {
                best = Some((along, j));
            }
        }
        next_idx[i] = best.map(|(_, j)| j);
    }

    let mut visited = vec![false; n];
    let mut cycles: Vec<Vec<[f64; 2]>> = Vec::new();
    for start in 0..n {
        if visited[start] {
            continue;
        }
        let mut chain: Vec<usize> = Vec::new();
        let mut pos_in_chain: BTreeMap<usize, usize> = BTreeMap::new();
        let mut cur = Some(start);
        while let Some(u) = cur {
            if let Some(&loop_start) = pos_in_chain.get(&u) {
                let raw_loop: Vec<[f64; 2]> =
                    chain[loop_start..].iter().map(|&idx| rays[idx].0).collect();
                let cleaned = simplify_collinear_2d(raw_loop);
                if cleaned.len() >= 4 {
                    cycles.push(cleaned);
                }
                break;
            }
            if visited[u] {
                break;
            }
            visited[u] = true;
            pos_in_chain.insert(u, chain.len());
            chain.push(u);
            cur = next_idx[u];
        }
    }
    if cycles.is_empty() {
        return None;
    }
    cycles.sort_by(|a, b| {
        poly_shoelace_area_abs(b)
            .partial_cmp(&poly_shoelace_area_abs(a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let outer = cycles.remove(0);
    let outer_area = poly_shoelace_area_abs(&outer);
    if outer_area < 0.30 * bbox_area {
        return None;
    }
    let mut o_bb = [
        f64::INFINITY,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NEG_INFINITY,
    ];
    for p in &outer {
        o_bb[0] = o_bb[0].min(p[0]);
        o_bb[1] = o_bb[1].min(p[1]);
        o_bb[2] = o_bb[2].max(p[0]);
        o_bb[3] = o_bb[3].max(p[1]);
    }
    let holes: Vec<Vec<[f64; 2]>> = cycles
        .into_iter()
        .filter(|c| {
            let a = poly_shoelace_area_abs(c);
            a >= 0.45
                && a < 0.70 * outer_area
                && c.iter().all(|p| {
                    p[0] >= o_bb[0] - 0.10
                        && p[0] <= o_bb[2] + 0.10
                        && p[1] >= o_bb[1] - 0.10
                        && p[1] <= o_bb[3] + 0.10
                })
        })
        .collect();
    Some((outer, holes))
}

fn extract_stair_run_direction_xy(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
    is_x: bool,
) -> Option<([f64; 2], [f64; 2])> {
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let cx = (x0 + x1) * 0.5;
    let cy = (y0 + y1) * 0.5;
    let mut samples: Vec<(f64, f64)> = Vec::new();
    let mut o = 128usize.min(s2_body.len());
    while o + 24 <= s2_body.len() && samples.len() < 96 {
        let px = read_f64_le(s2_body, o);
        let py = read_f64_le(s2_body, o + 8);
        let pz = read_f64_le(s2_body, o + 16);
        if px.is_finite() && py.is_finite() && pz.is_finite() {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            let zm = ft_to_m(pz);
            if xm >= x0 - 0.25
                && xm <= x1 + 0.25
                && ym >= y0 - 0.25
                && ym <= y1 + 0.25
                && zm >= z0 - 0.25
                && zm <= z1 + 0.25
            {
                samples.push((if is_x { xm } else { ym }, zm));
                o += 24;
                continue;
            }
        }
        o += 4;
    }
    if samples.len() < 4 {
        return None;
    }
    let min_p = samples
        .iter()
        .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))?;
    let max_p = samples
        .iter()
        .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))?;
    if (max_p.0 - min_p.0) < 0.50 || (max_p.1 - min_p.1).abs() < 0.20 {
        return None;
    }
    let ascending_pos = max_p.1 >= min_p.1;
    if is_x {
        Some(if ascending_pos {
            ([x0, cy], [x1, cy])
        } else {
            ([x1, cy], [x0, cy])
        })
    } else {
        Some(if ascending_pos {
            ([cx, y0], [cx, y1])
        } else {
            ([cx, y1], [cx, y0])
        })
    }
}

fn resolve_element_storey(
    refs: &[u64],
    z0: f64,
    z1: f64,
    kind: &BimElementKind,
    storey_elevs: &[(String, f64)],
    storey_names_by_id: &BTreeMap<String, String>,
    level_lookup_by_eid: &BTreeMap<u64, (String, f64)>,
) -> (String, f64) {
    let mut ref_hits: Vec<(String, f64)> = Vec::new();
    for r in refs {
        if let Some((sid, lev)) = level_lookup_by_eid.get(r) {
            let valid = if matches!(kind, BimElementKind::Ceiling) {
                (z0 - *lev) >= -0.5 && (z0 - *lev) <= 4.5
            } else {
                (z0 - *lev).abs() <= 1.65
            };
            if valid && !ref_hits.iter().any(|(s, _)| s == sid) {
                ref_hits.push((sid.clone(), *lev));
            }
        }
    }
    if !ref_hits.is_empty() {
        return ref_hits
            .into_iter()
            .min_by(|a, b| {
                (z0 - a.1)
                    .abs()
                    .partial_cmp(&(z0 - b.1).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
    }
    // Fallback: highest storey whose elevation is <= z0 + 0.55 m (or lowest storey if below all).
    let (sid, lev) = storey_elevs
        .iter()
        .filter(|(_, lz)| *lz <= z0 + 0.55)
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(s, l)| (s.clone(), *l))
        .unwrap_or_else(|| nearest_storey(storey_elevs, z0));
    if lev < -0.25
        && matches!(
            kind,
            BimElementKind::Wall
                | BimElementKind::CurtainWall
                | BimElementKind::Door
                | BimElementKind::Window
                | BimElementKind::Fixture
                | BimElementKind::Room
                | BimElementKind::Railing
                | BimElementKind::Stair
        )
    {
        let nm = storey_names_by_id
            .get(&sid)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_foundation = nm.contains("foundation")
            || nm.contains("footing")
            || nm.contains("יסוד")
            || nm.contains("כלונס");
        if is_foundation {
            if let Some(upper) = storey_elevs
                .iter()
                .find(|(_, ulev)| *ulev >= -0.10 && z1 >= *ulev + 0.50)
            {
                return upper.clone();
            }
        }
    }
    (sid, lev)
}

fn nearest_storey(storeys: &[(String, f64)], z_m: f64) -> (String, f64) {
    let mut best = &storeys[0];
    let mut best_d = (best.1 - z_m).abs();
    for s in storeys.iter().skip(1) {
        let d = (s.1 - z_m).abs();
        if d < best_d {
            best = s;
            best_d = d;
        }
    }
    (best.0.clone(), best.1)
}

/// Extract length-prefixed UTF-16LE strings supporting ASCII and full Hebrew (`U+0590..U+05FF`).
pub fn extract_utf16_strings(buf: &[u8], min_len: usize, max_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let n = buf.len();
    while i + 6 < n {
        let slen = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
        if (min_len..=max_len).contains(&slen) && i + 4 + slen * 2 <= n {
            let slice = &buf[i + 4..i + 4 + slen * 2];
            let mut ok = true;
            let mut has_alpha = false;
            let mut units = Vec::with_capacity(slen);
            for c in slice.chunks_exact(2) {
                let u = u16::from_le_bytes([c[0], c[1]]);
                let is_ascii = (32..=126).contains(&u);
                let is_hebrew = (0x0590..=0x05FF).contains(&u);
                let is_latin1 = (0x00A0..=0x00FF).contains(&u) || matches!(u, 0x2013 | 0x2014);
                if !(is_ascii || is_hebrew || is_latin1) {
                    ok = false;
                    break;
                }
                if (65..=90).contains(&u)
                    || (97..=122).contains(&u)
                    || (0x05D0..=0x05EA).contains(&u)
                {
                    has_alpha = true;
                }
                units.push(u);
            }
            if ok && has_alpha {
                if let Ok(s) = String::from_utf16(&units) {
                    out.push((i, s));
                    i += 4 + slen * 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn is_uniformat_code(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=6).contains(&b.len())
        && matches!(b[0], b'A'..=b'G')
        && b[1..].iter().all(|c| c.is_ascii_digit())
}

fn extract_clean_labels(body: &[u8]) -> Vec<String> {
    extract_utf16_strings(body, 2, 72)
        .into_iter()
        .map(|(_, s)| s.trim().to_string())
        .filter(|s| {
            let low = s.to_ascii_lowercase();
            !low.ends_with(".fbx")
                && !low.ends_with(".xml")
                && !low.ends_with(".png")
                && !low.ends_with(".jpg")
                && !low.ends_with(".jpeg")
                && !low.ends_with(".bmp")
                && !low.ends_with(".tga")
                && !low.ends_with(".tif")
                && !low.ends_with(".tiff")
                && !low.contains("sunandsky")
                && !low.contains("assetlibrary")
                && !low.contains("assetlibrary_base")
                && !low.contains("implementation")
                && !low.contains("parameter.group:")
                && !low.contains(".parameter.group:")
                && !low.contains("group:analyticalproperties")
                && !low.contains("spec.aec:")
                && !low.contains(".spec.aec:")
                && !low.contains(".unit.unit:")
                && !low.contains("local.family:")
                && !low.contains("wall hight")
                && !low.contains("wall width")
                && !low.contains("sink offset")
                && !low.contains("stove offset")
                && !low.contains("number of racks")
                && !low.contains("door swing")
                && !low.contains("extention")
                && !low.contains("extension")
                && !low.contains("lenght")
                && !low.contains("avd_rcp")
                && !low.contains("schemas")
                && !low.contains("wallpaintschema")
                && !low.contains("genericschema")
                && !low.contains("metalschema")
                && !low.contains("glazingschema")
                && !low.contains("plasticvinylschema")
                && !low.contains("unassigned")
                && !low.contains(".x:")
                && !low.contains(":\\")
                && !low.starts_with("\\\\")
                && !is_uniformat_code(s)
                && !is_datum_head_label(s)
                && !matches!(
                    low.as_str(),
                    "<none>"
                        | "{3d}"
                        | "view 1"
                        | "opening angle"
                        | "ground floor"
                        | "working drawings"
                        | "front"
                        | "back"
                        | "left"
                        | "right"
                        | "project"
                        | "internal"
                        | "shared"
                        | "survey point"
                )
        })
        .collect()
}

fn is_room_tag(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.chars().count() <= 8 && t.chars().any(|c| c.is_ascii_digit())
}

fn pick_room_name_and_number(lbls: &[String], eid: u64) -> (String, Option<String>) {
    if lbls.len() >= 2 && is_room_tag(&lbls[0]) {
        let cand = lbls[1].trim();
        let letters = cand
            .chars()
            .filter(|c| c.is_ascii_alphabetic() || ('\u{05D0}'..='\u{05EA}').contains(c))
            .count();
        if !is_room_tag(cand) || letters >= 2 {
            return (cand.to_string(), Some(lbls[0].trim().to_string()));
        }
    }
    (
        lbls.first()
            .cloned()
            .unwrap_or_else(|| format!("Room {eid}")),
        None,
    )
}

fn dist_point_to_segment(pt: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    let dx = b[0] - a[0];
    let dy = b[1] - a[1];
    let len_sq = dx * dx + dy * dy;
    if len_sq <= 1e-9 {
        return (pt[0] - a[0]).hypot(pt[1] - a[1]);
    }
    let t = (((pt[0] - a[0]) * dx + (pt[1] - a[1]) * dy) / len_sq).clamp(0.0, 1.0);
    let px = a[0] + t * dx;
    let py = a[1] + t * dy;
    (pt[0] - px).hypot(pt[1] - py)
}

fn extract_level_elevation_ft(body: &[u8], base_off: usize) -> (Option<usize>, f64) {
    if body.len() >= 400 {
        let z_off = body.len() - 56;
        let mut v = read_f64_le(body, z_off);
        if v.is_finite() && v.abs() <= 50_000.0 {
            let valid = if v.abs() < 1e-8 {
                v = 0.0;
                true
            } else {
                let exp = (v.to_bits() >> 52) & 0x7FF;
                (975..=1042).contains(&exp)
            };
            if valid {
                let n1 = read_f64_le(body, body.len() - 48).abs();
                let n2 = read_f64_le(body, body.len() - 24).abs();
                if (0.99..=1.01).contains(&n1) || (0.99..=1.01).contains(&n2) {
                    return (Some(base_off + z_off), v);
                }
            }
        }
    }
    let lim = body.len().min(512);
    for o in 0..lim.saturating_sub(8) {
        if body.len() >= 400 && (160..270).contains(&o) {
            continue;
        }
        let v = read_f64_le(body, o);
        let bits = v.to_bits();
        let exp = (bits >> 52) & 0x7FF;
        if (1021..=1032).contains(&exp) && v.is_finite() && (6.0..=300.0).contains(&v.abs()) {
            let metric_clean = (v * 0.3048 * 100.0 - (v * 0.3048 * 100.0).round()).abs() < 1e-2;
            let imperial_clean = (v * 12.0 - (v * 12.0).round()).abs() < 1e-3;
            let is_clean = (bits & 0xFFF) == 0 || metric_clean || imperial_clean;
            if is_clean {
                return (Some(base_off + o), v);
            }
        }
    }
    (None, 0.0)
}

fn extract_first_f64_off(body: &[u8], base_off: usize) -> Option<usize> {
    let (off, _) = extract_architectural_doubles(body, base_off);
    off
}

fn extract_architectural_doubles(body: &[u8], base_off: usize) -> (Option<usize>, Vec<f64>) {
    let mut vals = Vec::new();
    let mut first_off = None;
    let lim = body.len().min(4096);
    for o in 0..lim.saturating_sub(8) {
        let bits = u64::from_le_bytes([
            body[o],
            body[o + 1],
            body[o + 2],
            body[o + 3],
            body[o + 4],
            body[o + 5],
            body[o + 6],
            body[o + 7],
        ]);
        let exp = (bits >> 52) & 0x7FF;
        if (1016..=1034).contains(&exp) {
            let v = f64::from_bits(bits);
            if v.is_finite() && (0.05..=500.0).contains(&v.abs()) {
                let is_clean =
                    (bits & 0xFFF) == 0 || (v * 100.0 - (v * 100.0).round()).abs() < 1e-4;
                if is_clean {
                    if first_off.is_none() {
                        first_off = Some(base_off + o);
                    }
                    vals.push(v);
                    if vals.len() >= 24 {
                        break;
                    }
                }
            }
        }
    }
    (first_off, vals)
}

fn parse_dim_from_name_m(name: &str) -> Option<f64> {
    let mut cur = String::new();
    let mut nums = Vec::new();
    for ch in name.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(v) = cur.parse::<f64>() {
                nums.push(v);
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        if let Ok(v) = cur.parse::<f64>() {
            nums.push(v);
        }
    }
    for v in nums {
        if (60.0..=300.0).contains(&v) {
            return Some((v / 100.0 * 1000.0).round() / 1000.0);
        }
        if (500.0..=3000.0).contains(&v) {
            return Some((v / 1000.0 * 1000.0).round() / 1000.0);
        }
    }
    None
}

fn read_f64_le(buf: &[u8], off: usize) -> f64 {
    f64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_bbox_ft(buf: &[u8], off: usize) -> [f64; 6] {
    [
        read_f64_le(buf, off),
        read_f64_le(buf, off + 8),
        read_f64_le(buf, off + 16),
        read_f64_le(buf, off + 24),
        read_f64_le(buf, off + 32),
        read_f64_le(buf, off + 40),
    ]
}

fn write_bbox_ft(b: &[f64; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    for v in b {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}
