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

use crate::adapters::{
    CanonicalDimension, CanonicalDimensionSegment, CanonicalGrid, CanonicalSpotElevation,
    CanonicalTextNote,
};
use crate::db::{
    classify_fixture_kind, ft_to_m, m_to_ft, BimElement, BimElementKind, CompoundLayer,
    ElemTableEntry, FamilySymbolRecord, PartitionTableEntry,
};
use crate::error::{BimError, BimResult};
use crate::grep::{build_wall_grep, extrude_polygon_prism, GRepGeometry};
use crate::paging::{
    decode_multi_member_deflate, reencode_multi_member_deflate, PagedDeflateStream,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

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
pub const CAT_GRIDS: i32 = -2_000_220;
pub const CAT_LEVELS: i32 = -2_000_240;
pub const CAT_DIMENSIONS: i32 = -2_000_260;
pub const CAT_SPOT_ELEVATIONS: i32 = -2_000_262;
pub const CAT_VIEWS: i32 = -2_000_279;
pub const CAT_TEXT_NOTES: i32 = -2_000_300;
pub const CAT_MATERIALS: i32 = -2_000_700;
pub const CAT_STAIRS_RUNS: i32 = -2_000_919;
pub const CAT_STAIRS_LANDINGS: i32 = -2_000_921;
pub const CAT_CASEWORK: i32 = -2_001_000;
pub const CAT_PLUMBING: i32 = -2_001_160;
pub const CAT_WALL_SWEEPS: i32 = -2_001_268;
pub const CAT_FRAMING: i32 = -2_001_320;
pub const CAT_STRUCTURAL_COLUMNS: i32 = -2_001_330;
pub const CAT_SPECIALITY: i32 = -2_001_350;

// Built-in negative numeric parameter identifiers verified from `[f64][-1][param_id]` tuples.
pub const BIP_FAMILY_HEIGHT: i64 = -1_001_300;
pub const BIP_FAMILY_WIDTH: i64 = -1_001_301;
pub const BIP_FAMILY_THICKNESS: i64 = -1_001_302;
pub const BIP_ROUGH_HEIGHT: i64 = -1_001_304;
pub const BIP_ROUGH_WIDTH: i64 = -1_001_305;
pub const BIP_SILL_HEIGHT: i64 = -1_001_306;
pub const BIP_RAILING_HEIGHT: i64 = -1_001_320;
pub const BIP_STAIR_WIDTH: i64 = -1_005_430;
pub const BIP_STAIR_RISER_HEIGHT: i64 = -1_005_432;
pub const BIP_STAIR_TREAD_DEPTH: i64 = -1_005_433;

/// Numeric binary parameters extracted from `[val_ft: f64][sentinel: -1][param_id]` tuples.
#[derive(Debug, Clone, Default)]
pub struct BinaryParamMap {
    pub builtin: BTreeMap<i64, Vec<(f64, usize)>>,
    pub custom: BTreeMap<u64, Vec<(f64, usize)>>,
}

impl BinaryParamMap {
    pub fn is_empty(&self) -> bool {
        self.builtin.is_empty() && self.custom.is_empty()
    }

    pub fn first_m(&self, bip: i64, lo_m: f64, hi_m: f64) -> Option<f64> {
        self.builtin.get(&bip).and_then(|entries| {
            entries.iter().find_map(|&(raw_ft, _)| {
                let m = ft_to_m(raw_ft);
                (m >= lo_m && m <= hi_m).then_some((m * 10000.0).round() / 10000.0)
            })
        })
    }

    pub fn all_m(&self, bip: i64, lo_m: f64, hi_m: f64) -> Vec<f64> {
        let mut out = Vec::new();
        if let Some(entries) = self.builtin.get(&bip) {
            for &(raw_ft, _) in entries {
                let m = ft_to_m(raw_ft);
                if m >= lo_m && m <= hi_m {
                    let r = (m * 10000.0).round() / 10000.0;
                    if !out.iter().any(|&v: &f64| (v - r).abs() < 1e-4) {
                        out.push(r);
                    }
                }
            }
        }
        out
    }

    pub fn closest_m(
        &self,
        bip: i64,
        target_m: f64,
        max_diff_m: f64,
        lo_m: f64,
        hi_m: f64,
    ) -> Option<f64> {
        self.all_m(bip, lo_m, hi_m)
            .into_iter()
            .filter(|v| (v - target_m).abs() <= max_diff_m)
            .min_by(|a, b| {
                (a - target_m)
                    .abs()
                    .partial_cmp(&(b - target_m).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    }
}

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
    /// Primary owning view element ID (`body[22..30]` on 64-bit, `body[10..14]` on 32-bit).
    pub owner_view_id: i64,
    /// Alternate view-ID slot (`body[14..22]` on 64-bit, `body[14..18]` on 32-bit).
    pub owner_view_alt_id: i64,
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
    pub dimensions: Vec<CanonicalDimension>,
    pub grids: Vec<CanonicalGrid>,
    pub text_notes: Vec<CanonicalTextNote>,
    pub spot_elevations: Vec<CanonicalSpotElevation>,
    pub opaque_record_count: usize,
    pub truncated: bool,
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
        let is_valid_dup_row = |buf: &[u8], pos: usize| -> Option<u64> {
            if pos + 40 > buf.len() {
                return None;
            }
            let a = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
            let b = u64::from_le_bytes(buf[pos + 20..pos + 28].try_into().unwrap());
            (a > 0 && a < 500_000_000 && a == b).then_some(a)
        };
        while off + 40 <= data.len() && entries.len() < count.saturating_add(4096) {
            if let Some(id) = is_valid_dup_row(data, off) {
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
                // Require two consecutive valid dup-ID rows when resyncing so repeated zero/tag
                // bytes inside inter-block gaps cannot falsely lock alignment.
                let max_scan = (off + 16_384).min(data.len().saturating_sub(80));
                let mut found = false;
                let mut scan = off + 1;
                while scan <= max_scan {
                    if is_valid_dup_row(data, scan).is_some()
                        && is_valid_dup_row(data, scan + 40).is_some()
                    {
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

/// Cross-partition label, category, parameter, view, and reference graph gathered in pass 1.
#[derive(Debug, Clone, Default)]
pub struct GlobalLabelGraph {
    pub labels_by_eid: BTreeMap<u64, Vec<String>>,
    pub refs_by_eid: BTreeMap<u64, Vec<u64>>,
    pub datum_eids: BTreeSet<u64>,
    pub param_def_eids: BTreeSet<u64>,
    pub param_names_by_eid: BTreeMap<u64, String>,
    pub cat_by_eid: BTreeMap<u64, i32>,
    pub is_type_by_eid: BTreeSet<u64>,
    pub params_by_eid: BTreeMap<u64, BinaryParamMap>,
    pub views_by_eid: BTreeMap<u64, String>,
    pub level_elev_m_by_eid: BTreeMap<u64, (String, f64)>,
    pub origin_box_eids: BTreeSet<u64>,
    pub far_placed_count: usize,
}

/// Finalize cross-partition type inference after all partitions have been prescanned.
/// Promotes origin-sandbox prototype records (when the placed building is away from the origin)
/// and same-category elements referenced by placed Door/Window instances to `is_type_by_eid`.
pub fn finalize_global_label_graph(graph: &mut GlobalLabelGraph) {
    if graph.far_placed_count >= 10 {
        for &eid in &graph.origin_box_eids {
            let cat = graph.cat_by_eid.get(&eid).copied().unwrap_or(0);
            if !matches!(cat, CAT_LEVELS | CAT_GRIDS | CAT_VIEWS | CAT_ROOMS) {
                graph.is_type_by_eid.insert(eid);
            }
        }
    }
    let mut promoted: Vec<u64> = Vec::new();
    for (&eid, refs) in &graph.refs_by_eid {
        if graph.origin_box_eids.contains(&eid) {
            continue;
        }
        let Some(&cat) = graph.cat_by_eid.get(&eid) else {
            continue;
        };
        if matches!(cat, CAT_DOORS | CAT_WINDOWS) {
            for &r in refs {
                if r != eid && graph.cat_by_eid.get(&r).copied() == Some(cat) {
                    promoted.push(r);
                }
            }
        }
    }
    for eid in promoted {
        graph.is_type_by_eid.insert(eid);
    }
}

/// Identify auxiliary ceiling reference datum planes (`Ceiling`, `תקרה`, `הנמכת תקרה`)
/// that are not building storeys and must not capture upper-floor walls or rooms.
pub(crate) fn is_auxiliary_ceiling_datum_name(name: &str) -> bool {
    let t = normalize_hebrew_bim_text(name).trim().to_ascii_lowercase();
    t == "ceiling"
        || t.starts_with("ceiling ")
        || t.ends_with(" ceiling")
        || t == "תקרה"
        || t.starts_with("הנמכת תקרה")
        || t.starts_with("t.o. ceiling")
        || t.starts_with("b.o. ceiling")
}

/// Pass 1: collect clean UTF-16LE labels, category/type indices, binary parameters, view names,
/// and `ElemTable`-validated header references from a partition stream, then immediately drop the
/// inflated buffer to keep memory bounded.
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
    let s1_eids: Option<HashSet<u64>> = if has_s1_headers {
        Some(headers.iter().map(|h| h.eid).collect())
    } else {
        None
    };
    let blocks = if has_s1_headers {
        walk_framed_blocks_in_ranges(data, &s2_ranges, is_64bit, s1_eids.as_ref())
    } else {
        walk_framed_blocks(data, 0, is_64bit)
    };
    let mut blocks_by_eid: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for &(eid, _fs, bstart, bend, _fe) in &blocks {
        blocks_by_eid.insert(eid, (bstart, bend));
        let body = &data[bstart..bend];
        let raw_strs = extract_utf16_strings(body, 2, 128);
        let lbls = extract_clean_labels(body);
        if body.len() <= 1024
            && lbls.len() <= 2
            && raw_strs.iter().any(|(_, s)| is_parameter_schema_string(s))
        {
            graph.param_def_eids.insert(eid);
            if let Some((_, pname)) = raw_strs.iter().find(|(_, s)| {
                let t = s.trim();
                !t.is_empty() && !is_parameter_schema_string(t)
            }) {
                graph
                    .param_names_by_eid
                    .entry(eid)
                    .or_insert_with(|| pname.trim().to_string());
            }
            continue;
        }
        if !lbls.is_empty() {
            graph.labels_by_eid.entry(eid).or_insert(lbls);
        }
    }
    for h in headers {
        graph.cat_by_eid.entry(h.eid).or_insert(h.cat);
        let in_origin_box = h.bbox_m.is_some_and(|bb| {
            ((bb[0] + bb[3]) * 0.5).abs() <= 4.0 && ((bb[1] + bb[4]) * 0.5).abs() <= 4.0
        });
        if h.bbox_m
            .is_some_and(|bb| ((bb[0] + bb[3]) * 0.5).hypot((bb[1] + bb[4]) * 0.5) > 10.0)
        {
            graph.far_placed_count += 1;
        }
        if in_origin_box {
            graph.origin_box_eids.insert(h.eid);
        }
        if h.bbox_m.is_none() {
            graph.is_type_by_eid.insert(h.eid);
        }
        if (h.bbox_m.is_none() || in_origin_box)
            && !graph.param_def_eids.contains(&h.eid)
            && (h.cat == -1 || h.cat == CAT_MATERIALS || is_known_category(h.cat))
            && !matches!(
                h.cat,
                CAT_DIMENSIONS | CAT_TEXT_NOTES | CAT_SPOT_ELEVATIONS | CAT_VIEWS | CAT_GRIDS
            )
        {
            if let Some(&(bs, be)) = blocks_by_eid.get(&h.eid) {
                let blen = be.saturating_sub(bs);
                if (120..=131_072).contains(&blen) {
                    let pmap = extract_binary_params(&data[bs..be], bs, is_64bit, true);
                    if !pmap.is_empty() {
                        graph.params_by_eid.entry(h.eid).or_insert(pmap);
                    }
                }
            }
        }
        if h.cat == CAT_VIEWS {
            if let Some(lbls) = graph.labels_by_eid.get(&h.eid) {
                if let Some(vname) = lbls.first() {
                    graph
                        .views_by_eid
                        .entry(h.eid)
                        .or_insert_with(|| vname.clone());
                }
            }
        }
        if matches!(h.cat, CAT_LEVELS | CAT_ROOMS | CAT_GRIDS) {
            graph.datum_eids.insert(h.eid);
            if h.cat == CAT_LEVELS && h.owner_view_is_none && (is_64bit || h.class_tag != -32768) {
                if is_64bit {
                    if let Some(live) = valid_eids.filter(|s| s.len() >= 64) {
                        if !live.contains(&h.eid) {
                            continue;
                        }
                    }
                }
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
                            if is_auxiliary_ceiling_datum_name(&name) {
                                continue;
                            }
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
    let s1_eids: Option<HashSet<u64>> = if has_s1_headers {
        Some(headers.iter().map(|h| h.eid).collect())
    } else {
        None
    };
    let blocks = if has_s1_headers {
        walk_framed_blocks_in_ranges(data, &s2_ranges, is_64bit, s1_eids.as_ref())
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
    // Index Section 2 body blocks by element id for O(1) lookup, isolating parameter schema definitions.
    let mut blocks_by_eid: BTreeMap<u64, (usize, usize, usize, usize)> = BTreeMap::new();
    let mut all_body_spans_by_eid: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
    let mut labels_by_eid: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut local_param_def_eids: BTreeSet<u64> = BTreeSet::new();
    for &(eid, fstart, bstart, bend, fend) in blocks {
        blocks_by_eid.insert(eid, (fstart, bstart, bend, fend));
        all_body_spans_by_eid
            .entry(eid)
            .or_default()
            .push((bstart, bend));
        let body = &data[bstart..bend];
        let raw_strs = extract_utf16_strings(body, 2, 128);
        let lbls = extract_clean_labels(body);
        if body.len() <= 1024
            && lbls.len() <= 2
            && raw_strs.iter().any(|(_, s)| is_parameter_schema_string(s))
        {
            local_param_def_eids.insert(eid);
            continue;
        }
        if !lbls.is_empty() {
            labels_by_eid.insert(eid, lbls);
        }
    }

    // Build local category/type/view/parameter indices so single-partition reads work without a global graph.
    let mut local_cat_by_eid: BTreeMap<u64, i32> = BTreeMap::new();
    let mut local_is_type: BTreeSet<u64> = BTreeSet::new();
    let mut local_origin_box: BTreeSet<u64> = BTreeSet::new();
    let mut local_far_placed = 0usize;
    let mut local_params_by_eid: BTreeMap<u64, BinaryParamMap> = BTreeMap::new();
    let mut local_views_by_eid: BTreeMap<u64, String> = BTreeMap::new();
    for h in headers {
        local_cat_by_eid.insert(h.eid, h.cat);
        let in_origin_box = h.bbox_m.is_some_and(|bb| {
            ((bb[0] + bb[3]) * 0.5).abs() <= 4.0 && ((bb[1] + bb[4]) * 0.5).abs() <= 4.0
        });
        if h.bbox_m
            .is_some_and(|bb| ((bb[0] + bb[3]) * 0.5).hypot((bb[1] + bb[4]) * 0.5) > 10.0)
        {
            local_far_placed += 1;
        }
        if in_origin_box {
            local_origin_box.insert(h.eid);
        }
        if h.bbox_m.is_none() {
            local_is_type.insert(h.eid);
        }
        if (h.bbox_m.is_none() || in_origin_box)
            && !local_param_def_eids.contains(&h.eid)
            && (h.cat == -1 || h.cat == CAT_MATERIALS || is_known_category(h.cat))
            && !matches!(
                h.cat,
                CAT_DIMENSIONS | CAT_TEXT_NOTES | CAT_SPOT_ELEVATIONS | CAT_VIEWS | CAT_GRIDS
            )
        {
            if let Some(&(_, bs, be, _)) = blocks_by_eid.get(&h.eid) {
                let blen = be.saturating_sub(bs);
                if (120..=131_072).contains(&blen) {
                    let pmap = extract_binary_params(&data[bs..be], bs, is_64bit, true);
                    if !pmap.is_empty() {
                        local_params_by_eid.insert(h.eid, pmap);
                    }
                }
            }
        }
        if h.cat == CAT_VIEWS {
            if let Some(lbls) = labels_by_eid.get(&h.eid) {
                if let Some(vname) = lbls.first() {
                    local_views_by_eid.insert(h.eid, vname.clone());
                }
            }
        }
    }
    if local_far_placed >= 10 {
        for &eid in &local_origin_box {
            let cat = local_cat_by_eid.get(&eid).copied().unwrap_or(0);
            if !matches!(cat, CAT_LEVELS | CAT_GRIDS | CAT_VIEWS | CAT_ROOMS) {
                local_is_type.insert(eid);
            }
        }
    }
    let mut referenced_type_eids: BTreeSet<u64> = BTreeSet::new();
    for h in headers {
        if !local_origin_box.contains(&h.eid) {
            if matches!(h.cat, CAT_DOORS | CAT_WINDOWS) {
                for &r in &h.refs {
                    if r != h.eid && local_cat_by_eid.get(&r).copied() == Some(h.cat) {
                        local_is_type.insert(r);
                        referenced_type_eids.insert(r);
                    }
                }
            } else if matches!(
                h.cat,
                CAT_CURTAIN_PANELS
                    | CAT_CURTAIN_MULLIONS
                    | CAT_FURNITURE
                    | CAT_FURNITURE_SYSTEMS
                    | CAT_CASEWORK
                    | CAT_PLUMBING
                    | CAT_SPECIALITY
                    | CAT_COLUMNS
                    | CAT_STRUCTURAL_COLUMNS
            ) {
                for &r in &h.refs {
                    if r != h.eid && local_cat_by_eid.get(&r).copied() == Some(h.cat) {
                        referenced_type_eids.insert(r);
                    }
                }
            }
        }
    }

    // Collect non-bbox architectural headers as family/type catalog definitions (including Hebrew names).
    let mut family_symbols: Vec<FamilySymbolRecord> = Vec::new();
    let mut levels: Vec<(u64, String, f64, Option<usize>)> = Vec::new();
    let mut physical_headers: Vec<&HeaderInfo> = Vec::new();
    let mut annotation_headers: Vec<&HeaderInfo> = Vec::new();
    let mut local_datum_eids: BTreeSet<u64> = BTreeSet::new();
    let mut opaque_count = 0usize;
    let mut truncated = false;

    for h in headers {
        if matches!(h.cat, CAT_LEVELS | CAT_ROOMS | CAT_GRIDS) {
            local_datum_eids.insert(h.eid);
        }
        if matches!(h.cat, CAT_DIMENSIONS | CAT_TEXT_NOTES | CAT_SPOT_ELEVATIONS) {
            annotation_headers.push(h);
            continue;
        }
        let Some(kind) = category_to_kind(h.cat) else {
            opaque_count += 1;
            continue;
        };
        if matches!(kind, BimElementKind::Grid) {
            annotation_headers.push(h);
            continue;
        }
        if matches!(kind, BimElementKind::Level) {
            if !h.owner_view_is_none || (!is_64bit && h.class_tag == -32768) {
                continue;
            }
            if is_64bit {
                if let Some(live) = valid_eids.filter(|s| s.len() >= 64) {
                    if !live.contains(&h.eid) {
                        continue;
                    }
                }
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
            if is_auxiliary_ceiling_datum_name(&lbl) {
                continue;
            }
            let (f64_off, elev_ft) = blocks_by_eid
                .get(&h.eid)
                .map(|&(_, bs, be, _)| extract_level_elevation_ft(&data[bs..be], bs))
                .unwrap_or((None, (levels.len() as f64) * 10.0));
            let _ = f64_off;
            levels.push((h.eid, lbl, ft_to_m(elev_ft), f64_off));
            continue;
        }
        if let Some(_bb) = h.bbox_m {
            let is_proto_def = referenced_type_eids.contains(&h.eid)
                && (h.refs.is_empty() || local_origin_box.contains(&h.eid));
            if !is_proto_def {
                physical_headers.push(h);
            } else {
                opaque_count += 1;
            }
        } else {
            // Type / family symbol entry (no placed 3D world bbox).
            let (_tid, lbls) = resolve_type_and_labels(
                h,
                &labels_by_eid,
                global_graph,
                &local_cat_by_eid,
                &local_is_type,
                &local_datum_eids,
                &local_param_def_eids,
            );
            if let Some(tname) = lbls.first() {
                if family_symbols.len() < 512 {
                    let pmap = local_params_by_eid
                        .get(&h.eid)
                        .or_else(|| global_graph.and_then(|g| g.params_by_eid.get(&h.eid)));
                    let (lw, lh) = parse_opening_dims_from_label_m(tname);
                    let w_sym = pmap
                        .and_then(|pm| pm.first_m(BIP_FAMILY_WIDTH, 0.05, 12.0))
                        .or(lw)
                        .or_else(|| parse_dim_from_name_m(tname));
                    let h_sym = pmap
                        .and_then(|pm| pm.first_m(BIP_FAMILY_HEIGHT, 0.05, 12.0))
                        .or(lh);
                    let d_sym = pmap.and_then(|pm| pm.first_m(BIP_FAMILY_THICKNESS, 0.01, 2.0));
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
                        width_m: w_sym,
                        height_m: h_sym,
                        depth_m: d_sym,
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
            annotation_headers.retain(|h| live.contains(&h.eid));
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
    let norm_lvl_key = |s: &str| normalize_hebrew_bim_text(s).trim().to_ascii_lowercase();
    let mut lvl_votes: BTreeMap<(String, i64), usize> = BTreeMap::new();
    for lv in &levels {
        let key = (norm_lvl_key(&lv.1), (lv.2 * 20.0).round() as i64);
        *lvl_votes.entry(key).or_insert(0) += 1;
    }
    let vote_of = |name: &str, elev: f64| -> usize {
        lvl_votes
            .get(&(norm_lvl_key(name), (elev * 20.0).round() as i64))
            .copied()
            .unwrap_or(0)
    };
    let mut dedup_levels: Vec<(u64, String, f64, Option<usize>)> = Vec::new();
    for lv in levels {
        let is_generic = is_generic_level_name(&lv.1);
        let lv_norm = norm_lvl_key(&lv.1);
        if let Some(existing) = dedup_levels.iter_mut().find(|e| {
            let dz = (e.2 - lv.2).abs();
            dz <= 0.18 || (!is_generic && norm_lvl_key(&e.1) == lv_norm && dz <= 0.45)
        }) {
            let ex_gen = is_generic_level_name(&existing.1);
            let lv_votes_n = vote_of(&lv.1, lv.2);
            let ex_votes_n = vote_of(&existing.1, existing.2);
            if lv_votes_n > ex_votes_n || (lv_votes_n == ex_votes_n && ex_gen && !is_generic) {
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

    // Compute floor-to-floor heights between consecutive sorted levels so datum storeys
    // like Foundation (-0.80 m) -> Level 1 (0.00 m) get exact 0.80 m height instead of 3.0 m.
    for (idx, (eid, name, elev_m, f64_off)) in levels.iter().enumerate() {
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
        if idx + 1 < levels.len() {
            let f2f = (levels[idx + 1].2 - *elev_m).max(0.25);
            el.height_m = Some((f2f * 10_000.0).round() / 10_000.0);
        } else if idx > 0 {
            let prev_f2f = (*elev_m - levels[idx - 1].2).clamp(2.4, 5.0);
            el.height_m = Some((prev_f2f * 10_000.0).round() / 10_000.0);
        }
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
    let mut opening_bbox_xy: BTreeMap<String, (f64, f64, Option<f64>)> = BTreeMap::new();
    let mut opening_refs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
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
            if (rcx.abs() < 0.5 && rcy.abs() < 0.5 && rz0.abs() < 0.5)
                || (matches!(kind, BimElementKind::Door | BimElementKind::Window)
                    && h.refs.is_empty()
                    && rcx.abs() < 1.5
                    && rcy.abs() < 1.5)
            {
                continue;
            }
        }
        let id = format!("bim-{partition_id}-{eid}", eid = h.eid);
        let (resolved_type_eid, lbls) = if matches!(kind, BimElementKind::Room) {
            (None, labels_by_eid.get(&h.eid).cloned().unwrap_or_default())
        } else {
            resolve_type_and_labels(
                h,
                &labels_by_eid,
                global_graph,
                &local_cat_by_eid,
                &local_is_type,
                &local_datum_eids,
                &local_param_def_eids,
            )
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
        let (primary_name, room_number, instance_mark) = if matches!(kind, BimElementKind::Room) {
            let (rn, num) = pick_room_name_and_number(&lbls, h.eid);
            (rn, num, None)
        } else {
            let own_mark = labels_by_eid.get(&h.eid).and_then(|v| {
                v.iter()
                    .find(|s| {
                        let t = s.trim();
                        !t.is_empty()
                            && t.chars().count() <= 8
                            && t.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                            && t.chars().any(|c| c.is_ascii_digit())
                    })
                    .cloned()
            });
            let chosen = lbls
                .iter()
                .find(|s| parse_opening_dims_from_label_m(s).0.is_some())
                .or_else(|| {
                    lbls.iter().find(|s| {
                        !(matches!(kind, BimElementKind::Door | BimElementKind::Window)
                            && own_mark.as_deref() == Some(s.as_str()))
                    })
                })
                .or_else(|| lbls.first())
                .cloned()
                .unwrap_or_else(|| default_kind_label(&kind, h.eid));
            (chosen, None, own_mark)
        };
        let fam_name = lbls
            .iter()
            .find(|s| s.as_str() != primary_name.as_str())
            .cloned()
            .or_else(|| {
                if matches!(
                    kind,
                    BimElementKind::Door | BimElementKind::Window | BimElementKind::Fixture
                ) {
                    Some(primary_name.clone())
                } else {
                    None
                }
            });
        let s2_slice = blocks_by_eid
            .get(&h.eid)
            .map(|&(_, bs, be, _)| &data[bs..be]);
        let s2_placement = s2_slice
            .map(|body| extract_s2_instance_placement(body, [x0, y0, z0, x1, y1, z1], ox, oy));
        let inst_params = s2_slice.and_then(|body| {
            let p = extract_binary_params(body, 0, is_64bit, false);
            (!p.is_empty()).then_some(p)
        });
        let type_params = resolved_type_eid.and_then(|tid| {
            local_params_by_eid
                .get(&tid)
                .or_else(|| global_graph.and_then(|g| g.params_by_eid.get(&tid)))
        });
        let fam_params_list: Vec<&BinaryParamMap> = {
            let mut out = Vec::new();
            let mut seen_p = BTreeSet::new();
            let mut push_ref = |r: u64| {
                if !seen_p.insert(r) || resolved_type_eid == Some(r) {
                    return;
                }
                let cat = local_cat_by_eid
                    .get(&r)
                    .copied()
                    .or_else(|| global_graph.and_then(|g| g.cat_by_eid.get(&r).copied()))
                    .unwrap_or(0);
                if cat == -1 {
                    if let Some(pm) = local_params_by_eid
                        .get(&r)
                        .or_else(|| global_graph.and_then(|g| g.params_by_eid.get(&r)))
                    {
                        out.push(pm);
                    }
                }
            };
            for &r in &h.refs {
                push_ref(r);
            }
            if let Some(tid) = resolved_type_eid {
                if let Some(trefs) = global_graph.and_then(|g| g.refs_by_eid.get(&tid)) {
                    for &r in trefs {
                        push_ref(r);
                    }
                }
            }
            out
        };

        let (storey_id, level_elev) = resolve_element_storey(
            &h.refs,
            z0,
            z1,
            &kind,
            &storey_elevs,
            &storey_names_by_id,
            &level_lookup_by_eid,
        );
        if matches!(kind, BimElementKind::Window) {
            let fam_l = fam_name
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            // Skip standalone shutter cover families (`Triss_Cover`), never real window families
            // whose type name merely indicates an integrated cover (`..._w Triss_Cover`).
            if fam_l == "triss_cover"
                || fam_l.starts_with("triss_cover ")
                || fam_l.starts_with("triss_cover_")
                || fam_l == "shutter box"
                || fam_l.starts_with("ארגז תריס")
            {
                opaque_count += 1;
                continue;
            }
        }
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
        el.family_symbol_id = resolved_type_eid.map(|tid| format!("sym-{tid}"));
        el.family_name = fam_name.clone();
        el.type_name = Some(primary_name.clone());
        if let Some(rn) = room_number {
            el.parameters
                .insert("room_number".into(), serde_json::json!(rn));
        }
        if let Some(mk) = instance_mark {
            el.parameters.insert("mark".into(), serde_json::json!(mk));
        }

        let joined_all = normalize_hebrew_bim_text(&lbls.join(" "));
        let low = joined_all.to_ascii_lowercase();
        let is_mamad = is_israeli_shelter_label(&joined_all) || low.contains("4422");

        let dx = (x1 - x0).max(0.05);
        let dy = (y1 - y0).max(0.05);
        let dz = (z1 - z0).max(0.05);

        match kind {
            BimElementKind::Wall | BimElementKind::CurtainWall => {
                let brep_wall = s2_slice.and_then(|body| {
                    extract_wall_brep_axis_and_thickness_m(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                });
                let (a, b, thick) = if let Some((pa, pb, bt)) = brep_wall {
                    let parsed_t = parse_wall_thickness_m(&primary_name)
                        .or_else(|| fam_name.as_deref().and_then(parse_wall_thickness_m));
                    let eff_t = if bt > 0.45 {
                        parsed_t.unwrap_or(bt)
                    } else {
                        bt
                    };
                    (pa, pb, eff_t.clamp(0.05, 0.80))
                } else {
                    // Only treat an AABB-fallback wall as diagonal when its aspect ratio
                    // genuinely indicates a non-axis-aligned wall (> ~12 deg), never when a
                    // straight orthogonal wall has a 0.65-1.10 m AABB padding/trim margin.
                    let is_diagonal = dx > 0.65 && dy > 0.65 && (dx.min(dy) / dx.max(dy)) > 0.22;
                    if is_diagonal {
                        let parsed_t = parse_wall_thickness_m(&primary_name)
                            .or_else(|| fam_name.as_deref().and_then(parse_wall_thickness_m))
                            .unwrap_or(0.20);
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
                            .or_else(|| fam_name.as_deref().and_then(parse_wall_thickness_m))
                            .unwrap_or_else(|| {
                                if dy > 0.45 {
                                    0.20
                                } else {
                                    dy.clamp(0.05, 0.45)
                                }
                            });
                        ([x0, cy], [x1, cy], t.clamp(0.05, 0.80))
                    } else {
                        let cx = (x0 + x1) * 0.5;
                        let t = parse_wall_thickness_m(&primary_name)
                            .or_else(|| fam_name.as_deref().and_then(parse_wall_thickness_m))
                            .unwrap_or_else(|| {
                                if dx > 0.45 {
                                    0.20
                                } else {
                                    dx.clamp(0.05, 0.45)
                                }
                            });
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
                } else if thick >= 0.18 || (is_struct_label && thick >= 0.18) {
                    "load_bearing".into()
                } else {
                    "partition".into()
                });
                el.is_external = low.contains("exterior") || primary_name.contains("חוץ");
                let extracted_layers = resolved_type_eid
                    .and_then(|tid| blocks_by_eid.get(&tid).map(|&(_, bs, be, _)| &data[bs..be]))
                    .and_then(|tbody| {
                        extract_compound_wall_layers(
                            tbody,
                            thick,
                            is_64bit,
                            &labels_by_eid,
                            global_graph,
                        )
                    });
                el.layers = extracted_layers.unwrap_or_else(|| {
                    vec![CompoundLayer {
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
                    }]
                });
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
                let is_carpentry_cover = lbls_low.contains("nagarut") || lbls_he.contains("נגרות");
                let is_blast = !is_carpentry_cover
                    && (is_mamad || lbls.iter().any(|s| is_israeli_blast_opening_label(s)));
                let bbox_w = if matches!(kind, BimElementKind::Door) && tdx > 0.65 && tdy > 0.65 {
                    tdx.min(tdy).clamp(0.45, 2.40)
                } else {
                    tdx.max(tdy).clamp(0.45, 6.0)
                };
                let (label_w, label_h) = lbls.iter().fold((None, None), |(aw, ah), s| {
                    let (lw, lh) = parse_opening_dims_from_label_m(s);
                    (aw.or(lw), ah.or(lh))
                });
                // Strict priority: instance BIP -> type BIP -> label-verified family-table BIP -> family BIP -> B-Rep bbox.
                let bin_inst_w = inst_params.as_ref().and_then(|pm| {
                    pm.first_m(BIP_FAMILY_WIDTH, 0.40, 6.0)
                        .or_else(|| pm.first_m(BIP_ROUGH_WIDTH, 0.40, 6.0))
                });
                let bin_inst_h = inst_params.as_ref().and_then(|pm| {
                    pm.first_m(BIP_FAMILY_HEIGHT, 0.35, 5.0)
                        .or_else(|| pm.first_m(BIP_ROUGH_HEIGHT, 0.35, 5.0))
                });
                let bin_type_w = type_params.and_then(|pm| {
                    pm.first_m(BIP_FAMILY_WIDTH, 0.40, 6.0)
                        .or_else(|| pm.first_m(BIP_ROUGH_WIDTH, 0.40, 6.0))
                });
                let bin_type_h = type_params.and_then(|pm| {
                    pm.first_m(BIP_FAMILY_HEIGHT, 0.35, 5.0)
                        .or_else(|| pm.first_m(BIP_ROUGH_HEIGHT, 0.35, 5.0))
                });
                let fam_matched_w = if let Some(lw) = label_w {
                    fam_params_list.iter().find_map(|pm| {
                        pm.closest_m(BIP_FAMILY_WIDTH, lw, 0.02, 0.40, 6.0)
                            .or_else(|| pm.closest_m(BIP_ROUGH_WIDTH, lw, 0.02, 0.40, 6.0))
                    })
                } else {
                    None
                };
                let fam_matched_h = if let Some(lh) = label_h {
                    fam_params_list.iter().find_map(|pm| {
                        pm.closest_m(BIP_FAMILY_HEIGHT, lh, 0.02, 0.35, 5.0)
                            .or_else(|| pm.closest_m(BIP_ROUGH_HEIGHT, lh, 0.02, 0.35, 5.0))
                    })
                } else {
                    None
                };
                let fam_fallback_w = fam_params_list.iter().find_map(|pm| {
                    let all = pm.all_m(BIP_FAMILY_WIDTH, 0.40, 6.0);
                    if all.len() == 1 {
                        Some(all[0])
                    } else {
                        pm.closest_m(BIP_FAMILY_WIDTH, bbox_w, 0.35, 0.40, 6.0)
                    }
                });
                let fam_fallback_h = fam_params_list.iter().find_map(|pm| {
                    let all = pm.all_m(BIP_FAMILY_HEIGHT, 0.35, 5.0);
                    if all.len() == 1 {
                        Some(all[0])
                    } else {
                        pm.closest_m(BIP_FAMILY_HEIGHT, raw_h, 0.25, 0.35, 5.0)
                    }
                });
                let explicit_w = bin_inst_w
                    .or(bin_type_w)
                    .or(fam_matched_w)
                    .or(label_w)
                    .or(fam_fallback_w);
                // Guard against multi-type family BIPs leaking a wrong sibling type width/height
                // when the explicit type/instance label states dimensions (e.g. `100/210`).
                let explicit_w = match (explicit_w, label_w) {
                    (Some(ew), Some(lw)) if (ew - lw).abs() > 0.35 => Some(lw),
                    (ew, _) => ew,
                };
                let mut w = explicit_w.unwrap_or(bbox_w);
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
                let raw_h_choice = bin_inst_h
                    .or(bin_type_h)
                    .or(fam_matched_h)
                    .or(label_h)
                    .or(fam_fallback_h);
                let raw_h_choice = match (raw_h_choice, label_h) {
                    (Some(eh), Some(lh)) if (eh - lh).abs() > 0.35 => Some(lh),
                    (eh, _) => eh,
                };
                let h_m = raw_h_choice.unwrap_or(raw_h).max(0.35).clamp(0.35, 5.0);
                // Sill priority: instance BIP -> placement-struct sill (windows) -> type BIP ->
                // family BIP (single value) -> bbox base.
                // Observed layout on 64-bit window instance bodies: a non-zero u16 tag at
                // `+115`, four zero bytes at `+117`, then the sill offset from the host level
                // as an `f64` in feet at `+121`. Every instance whose sill BIP tuple is present
                // carries the identical value in this slot, so it is used when the tuple is absent.
                // The element may carry several Section 2 bodies; every body of this element is
                // checked for the tag layout (largest first).
                let placement_sill = if matches!(kind, BimElementKind::Window) && is_64bit {
                    all_body_spans_by_eid
                        .get(&h.eid)
                        .and_then(|spans| extract_64bit_window_placement_sill_m(data, spans))
                } else {
                    None
                };
                let sill = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_SILL_HEIGHT, 0.0, 4.0))
                    .or(placement_sill)
                    .or_else(|| type_params.and_then(|pm| pm.first_m(BIP_SILL_HEIGHT, 0.0, 4.0)))
                    .or_else(|| {
                        fam_params_list.iter().find_map(|pm| {
                            let all = pm.all_m(BIP_SILL_HEIGHT, 0.0, 4.0);
                            (all.len() == 1).then(|| all[0])
                        })
                    })
                    .unwrap_or_else(|| (tz0 - level_elev).max(0.0));
                if bin_inst_w.is_some()
                    || bin_type_w.is_some()
                    || fam_matched_w.is_some()
                    || bin_inst_h.is_some()
                    || bin_type_h.is_some()
                    || fam_matched_h.is_some()
                {
                    el.parameters
                        .insert("dim_source".into(), serde_json::json!("binary_param"));
                }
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
                if s2_placement.as_ref().is_some_and(|p| p.is_mirrored) {
                    el.parameters
                        .insert("is_mirrored".into(), serde_json::json!(true));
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
                if matches!(kind, BimElementKind::Door) {
                    let is_service_label = lbls_he.contains("נישת מערכות")
                        || lbls_he.contains("נישת גז")
                        || lbls_he.contains("ארון חשמל")
                        || lbls_he.contains("ארון תקשורת")
                        || lbls_he.contains("ח.בריכה")
                        || lbls_he.contains("דלת שירות")
                        || lbls_low.contains("service door")
                        || lbls_low.contains("access panel");
                    if is_service_label || h_m <= 1.30 || w <= 0.55 {
                        el.parameters
                            .insert("is_service_hatch".into(), serde_json::json!(true));
                    }
                }
                opening_bbox_xy.insert(id.clone(), (tdx, tdy, eff_explicit_w));
                opening_refs.insert(id.clone(), h.refs.clone());
            }
            BimElementKind::Floor | BimElementKind::Ceiling | BimElementKind::Roof => {
                let is_landing = h.cat == CAT_STAIRS_LANDINGS;
                let brep_slab = if !is_landing {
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
                let pitched_grep = if matches!(kind, BimElementKind::Roof) && dz > 0.45 {
                    s2_slice.and_then(|body| {
                        extract_pitched_roof_grep(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                    })
                } else {
                    None
                };
                el.grep =
                    Some(pitched_grep.unwrap_or_else(|| {
                        extrude_polygon_prism(&poly, z0, z0 + thick, "concrete")
                    }));
            }
            BimElementKind::Room => {
                let exact_poly = s2_slice.and_then(|body| {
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
                let param_tread = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_STAIR_TREAD_DEPTH, 0.20, 0.45))
                    .or_else(|| {
                        type_params.and_then(|pm| pm.first_m(BIP_STAIR_TREAD_DEPTH, 0.20, 0.45))
                    });
                let param_riser = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_STAIR_RISER_HEIGHT, 0.12, 0.23))
                    .or_else(|| {
                        type_params.and_then(|pm| pm.first_m(BIP_STAIR_RISER_HEIGHT, 0.12, 0.23))
                    });
                let param_width = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_STAIR_WIDTH, 0.70, 3.5))
                    .or_else(|| type_params.and_then(|pm| pm.first_m(BIP_STAIR_WIDTH, 0.70, 3.5)));
                if h.cat == CAT_STAIRS_RUNS {
                    if let Some(metrics) = s2_slice.and_then(|body| {
                        extract_stair_brep_metrics_m(body, [x0, y0, z0, x1, y1, z1], ox, oy)
                    }) {
                        let riser_h = param_riser.unwrap_or(metrics.riser_height_m);
                        let tread = param_tread.unwrap_or(metrics.tread_depth_m);
                        let width_m = param_width.unwrap_or(metrics.width_m).clamp(0.75, 3.0);
                        let risers = metrics.riser_count.clamp(2, 32);
                        let flight_h = (risers as f64) * riser_h;
                        el.line_xy = vec![metrics.start_xy, metrics.end_xy];
                        el.width_m = Some((width_m * 1000.0).round() / 1000.0);
                        el.height_m = Some((flight_h * 1000.0).round() / 1000.0);
                        el.riser_count = Some(risers);
                        el.tread_depth_m = Some((tread * 10000.0).round() / 10000.0);
                        el.parameters.insert(
                            "riser_height_m".into(),
                            serde_json::json!((riser_h * 10000.0).round() / 10000.0),
                        );
                        el.parameters
                            .insert("dim_source".into(), serde_json::json!("brep_steps"));
                        el.parameters
                            .insert("is_stair_run".into(), serde_json::json!(true));
                        el.grep = Some(build_stepped_stair_grep(&metrics, width_m, riser_h, tread));
                    } else {
                        let is_x = dx >= dy;
                        let run_len = dx.max(dy);
                        let riser_h = param_riser.unwrap_or(0.172);
                        let risers = ((dz / riser_h).round() as u32).clamp(3, 28);
                        let tread = param_tread.unwrap_or_else(|| {
                            (run_len / (risers.saturating_sub(1).max(1) as f64)).clamp(0.24, 0.36)
                        });
                        let (mut p0, mut p1) = if is_x {
                            ([x0, (y0 + y1) * 0.5], [x1, (y0 + y1) * 0.5])
                        } else {
                            ([(x0 + x1) * 0.5, y0], [(x0 + x1) * 0.5, y1])
                        };
                        if let Some(body) = s2_slice {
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
                        el.width_m =
                            Some(param_width.unwrap_or_else(|| dx.min(dy)).clamp(0.75, 2.40));
                        el.height_m = Some(dz.clamp(0.5, 6.0));
                        el.riser_count = Some(risers);
                        el.tread_depth_m = Some(tread);
                        el.parameters.insert(
                            "riser_height_m".into(),
                            serde_json::json!((dz / risers as f64 * 10000.0).round() / 10000.0),
                        );
                        el.parameters
                            .insert("is_stair_run".into(), serde_json::json!(true));
                    }
                } else {
                    let riser_h = param_riser.unwrap_or(0.175);
                    let risers = ((dz / riser_h).round() as u32).clamp(6, 40);
                    el.width_m = Some(param_width.unwrap_or_else(|| dx.min(dy)).clamp(0.8, 3.0));
                    el.height_m = Some(dz.clamp(1.0, 12.0));
                    el.riser_count = Some(risers);
                    el.tread_depth_m = Some(param_tread.unwrap_or(0.28));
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
                let r_h = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_RAILING_HEIGHT, 0.70, 1.80))
                    .or_else(|| {
                        type_params.and_then(|pm| pm.first_m(BIP_RAILING_HEIGHT, 0.70, 1.80))
                    })
                    .unwrap_or(dz)
                    .clamp(0.85, 1.50);
                el.height_m = Some(r_h);
            }
            BimElementKind::Fixture | BimElementKind::Column | BimElementKind::Beam => {
                let (fx0, fy0, fz0, fx1, fy1, fz1, hand_xy, facing_xy, insert_xy) =
                    if let Some(pl) = &s2_placement {
                        let tbb = pl.tight_bb_m.unwrap_or([x0, y0, z0, x1, y1, z1]);
                        (
                            tbb[0],
                            tbb[1],
                            tbb[2],
                            tbb[3],
                            tbb[4],
                            tbb[5],
                            pl.hand_xy,
                            pl.facing_xy,
                            pl.insert_xy,
                        )
                    } else {
                        (x0, y0, z0, x1, y1, z1, None, None, None)
                    };
                let mut cx = (fx0 + fx1) * 0.5;
                let mut cy = (fy0 + fy1) * 0.5;
                let fdx = (fx1 - fx0).max(0.08).clamp(0.08, 12.0);
                let fdy = (fy1 - fy0).max(0.08).clamp(0.08, 12.0);
                let h_m = inst_params
                    .as_ref()
                    .and_then(|pm| pm.first_m(BIP_FAMILY_HEIGHT, 0.08, 8.0))
                    .or_else(|| type_params.and_then(|pm| pm.first_m(BIP_FAMILY_HEIGHT, 0.08, 8.0)))
                    .unwrap_or_else(|| (fz1 - fz0).max(0.08))
                    .clamp(0.08, 8.0);
                let mut rot_rad = hand_xy.map(|hv| hv[1].atan2(hv[0])).unwrap_or(0.0);
                let mut geometry_adjusted = false;
                let (mut w, mut d) = if let (Some(bw), Some(bd)) = (
                    inst_params
                        .as_ref()
                        .and_then(|pm| pm.first_m(BIP_FAMILY_WIDTH, 0.08, 12.0))
                        .or_else(|| {
                            type_params.and_then(|pm| pm.first_m(BIP_FAMILY_WIDTH, 0.08, 12.0))
                        }),
                    inst_params
                        .as_ref()
                        .and_then(|pm| pm.first_m(BIP_FAMILY_THICKNESS, 0.08, 12.0))
                        .or_else(|| {
                            type_params.and_then(|pm| pm.first_m(BIP_FAMILY_THICKNESS, 0.08, 12.0))
                        }),
                ) {
                    (bw, bd)
                } else if let Some(hv) = hand_xy {
                    if let Some(body) = s2_slice {
                        extract_oriented_fixture_span_m(
                            body,
                            [fx0, fy0, fz0, fx1, fy1, fz1],
                            ox,
                            oy,
                            hv,
                        )
                        .unwrap_or_else(|| {
                            let (rw, rd, adj) =
                                recover_unrotated_dims_from_world_aabb(fdx, fdy, rot_rad);
                            geometry_adjusted |= adj;
                            (rw, rd)
                        })
                    } else {
                        let (rw, rd, adj) =
                            recover_unrotated_dims_from_world_aabb(fdx, fdy, rot_rad);
                        geometry_adjusted |= adj;
                        (rw, rd)
                    }
                } else {
                    (fdx, fdy)
                };
                let primary_low = primary_name.to_ascii_lowercase();
                let fam_low = fam_name.as_deref().unwrap_or("").to_ascii_lowercase();
                let fkind = if let Some(forced) = curtain_fixture_kind.take() {
                    forced
                } else {
                    let joined_low = lbls.join(" ").to_ascii_lowercase();
                    let joined_he = lbls.join(" ");
                    let is_clutter = joined_low.contains("floor drain")
                        || joined_low.contains("floor gill")
                        || joined_low.contains("gully")
                        || joined_he.contains("ניקוז")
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
                        || (h.cat == CAT_PLUMBING && w <= 0.35 && d <= 0.35 && h_m <= 0.55)
                        || (h.cat == CAT_PLUMBING && w <= 0.35 && d <= 0.35 && h_m >= 2.10);
                    if is_clutter || is_parallel_array_wrapper(&primary_low, &fam_low, fdx, fdy) {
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
                let mut unanchored_s1_bb_xy: Option<[f64; 4]> = None;
                // Align fixture pose/axes with nimer-geom local conventions and clamp
                // embedded accessibility-clearance bboxes on plumbing families.
                match fkind.as_str() {
                    "wardrobe" => {
                        rot_rad =
                            resolve_wardrobe_rotation_rad(rot_rad, [cx, cy], facing_xy, insert_xy);
                    }
                    "dining_table" => {
                        if primary_low.contains("round") || fam_low.contains("round") {
                            if let Some(diam_m) = parse_round_dining_diameter_m(
                                &primary_name,
                                fam_name.as_deref().unwrap_or(""),
                            ) {
                                if w > diam_m + 0.05 || d > diam_m + 0.05 {
                                    w = diam_m;
                                    d = diam_m;
                                    geometry_adjusted = true;
                                }
                            }
                        }
                    }
                    "bed_single" | "bed_double" | "bed" => {
                        let (bw, bd, brot, swapped) = resolve_bed_dims_and_rotation_rad(
                            w,
                            d,
                            rot_rad,
                            [cx, cy],
                            facing_xy,
                            insert_xy,
                        );
                        w = bw;
                        d = bd;
                        rot_rad = brot;
                        geometry_adjusted |= swapped;
                    }
                    "wc" | "toilet" => {
                        if let Some((ncx, ncy, nw, nd, nrot, adj)) = normalize_plumbing_fixture_pose(
                            PlumbingClampKind::Wc,
                            h.cat == CAT_PLUMBING,
                            [cx, cy],
                            [fx0, fy0, fx1, fy1],
                            w,
                            d,
                            rot_rad,
                            hand_xy,
                            facing_xy,
                            insert_xy,
                        ) {
                            cx = ncx;
                            cy = ncy;
                            w = nw;
                            d = nd;
                            rot_rad = nrot;
                            geometry_adjusted |= adj;
                            if adj && insert_xy.is_none() {
                                unanchored_s1_bb_xy = Some([fx0, fy0, fx1, fy1]);
                            }
                        }
                    }
                    "basin" | "sink" => {
                        if let Some((ncx, ncy, nw, nd, nrot, adj)) = normalize_plumbing_fixture_pose(
                            PlumbingClampKind::Basin,
                            h.cat == CAT_PLUMBING,
                            [cx, cy],
                            [fx0, fy0, fx1, fy1],
                            w,
                            d,
                            rot_rad,
                            hand_xy,
                            facing_xy,
                            insert_xy,
                        ) {
                            cx = ncx;
                            cy = ncy;
                            w = nw;
                            d = nd;
                            rot_rad = nrot;
                            geometry_adjusted |= adj;
                            if adj && insert_xy.is_none() {
                                unanchored_s1_bb_xy = Some([fx0, fy0, fx1, fy1]);
                            }
                        }
                    }
                    "bath" => {
                        if let Some((ncx, ncy, nw, nd, nrot, adj)) = normalize_plumbing_fixture_pose(
                            PlumbingClampKind::Bath,
                            h.cat == CAT_PLUMBING,
                            [cx, cy],
                            [fx0, fy0, fx1, fy1],
                            w,
                            d,
                            rot_rad,
                            hand_xy,
                            facing_xy,
                            insert_xy,
                        ) {
                            cx = ncx;
                            cy = ncy;
                            w = nw;
                            d = nd;
                            rot_rad = nrot;
                            geometry_adjusted |= adj;
                            if adj && insert_xy.is_none() {
                                unanchored_s1_bb_xy = Some([fx0, fy0, fx1, fy1]);
                            }
                        }
                    }
                    _ => {}
                }
                // Clamp large shower floor-slope/clearance symbols to realistic tray dimensions
                // so showers never bleed through bathroom partition walls.
                if h.cat == CAT_PLUMBING && (fkind == "shower") {
                    if w > 1.35 && d <= 1.25 {
                        w = 1.20;
                        geometry_adjusted = true;
                    } else if d > 1.35 && w <= 1.25 {
                        d = 1.20;
                        geometry_adjusted = true;
                    } else if w > 1.35 && d > 1.35 {
                        w = w.min(1.20);
                        d = d.min(1.20);
                        geometry_adjusted = true;
                    }
                }
                let rel_z = (fz0 - level_elev).max(0.0);
                let fkind = reclassify_elevated_fixture(fkind, rel_z);
                let mat = if matches!(fkind.as_str(), "column" | "beam") {
                    "concrete"
                } else if matches!(fkind.as_str(), "facade_panel" | "mullion") {
                    "facade_dark"
                } else {
                    "wood"
                };
                el.kind = kind.clone();
                el.fixture_kind = Some(fkind);
                el.line_xy = vec![[cx, cy]];
                el.width_m = Some(w);
                el.depth_m = Some(d);
                el.height_m = Some(h_m);
                el.sill_m = Some(rel_z);
                el.rotation_rad = Some(rot_rad);
                if matches!(kind, BimElementKind::Fixture)
                    && s2_placement.as_ref().and_then(|p| p.tight_bb_m).is_some()
                {
                    el.parameters
                        .insert("has_tight_bb".into(), serde_json::json!(true));
                }
                if let Some(bb) = unanchored_s1_bb_xy {
                    el.parameters
                        .insert("unanchored_s1_bb_xy".into(), serde_json::json!(bb));
                }
                if s2_placement.as_ref().is_some_and(|p| p.is_mirrored) {
                    el.parameters
                        .insert("is_mirrored".into(), serde_json::json!(true));
                }
                if !geometry_adjusted && rot_rad.sin().abs() <= 0.01 {
                    let poly = [[fx0, fy0], [fx1, fy0], [fx1, fy1], [fx0, fy1]];
                    el.grep = Some(extrude_polygon_prism(&poly, fz0, fz1, mat));
                } else {
                    el.grep = None;
                }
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
            truncated = true;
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

    type WallSegFinal = (String, u64, String, [f64; 2], [f64; 2], f64);
    type WallSegByEid<'a> = (&'a str, &'a str, [f64; 2], [f64; 2], f64);
    let wall_segs_final: Vec<WallSegFinal> = elements
        .iter()
        .filter(|e| {
            matches!(e.kind, BimElementKind::Wall | BimElementKind::CurtainWall)
                && e.line_xy.len() >= 2
        })
        .map(|w| {
            (
                w.id.clone(),
                w.element_id,
                w.storey_id.clone().unwrap_or_default(),
                w.line_xy[0],
                w.line_xy[1],
                w.thickness_m.unwrap_or(0.20),
            )
        })
        .collect();
    let wall_segs_by_id: BTreeMap<String, ([f64; 2], [f64; 2])> = wall_segs_final
        .iter()
        .map(|(wid, _, _, a, b, _)| (wid.clone(), (*a, *b)))
        .collect();
    let wall_by_eid: BTreeMap<u64, WallSegByEid<'_>> = wall_segs_final
        .iter()
        .map(|(wid, weid, wsid, a, b, wt)| (*weid, (wid.as_str(), wsid.as_str(), *a, *b, *wt)))
        .collect();
    let opening_orient_score = |a: [f64; 2],
                                b: [f64; 2],
                                wt: f64,
                                hand_xy: Option<[f64; 2]>,
                                facing_xy: Option<[f64; 2]>,
                                bbox_dims: Option<(f64, f64, Option<f64>)>|
     -> (f64, bool) {
        let wdx = b[0] - a[0];
        let wdy = b[1] - a[1];
        let wlen = wdx.hypot(wdy).max(1e-6);
        let wux = wdx / wlen;
        let wuy = wdy / wlen;
        let mut ok = true;
        let orient_penalty = if let Some([hx, hy]) = hand_xy {
            let align = (wux * hx + wuy * hy).abs();
            if align < 0.50 {
                ok = false;
            }
            (1.0 - align) * 0.45
        } else if let Some([fx, fy]) = facing_xy {
            let perp = (wux * fx + wuy * fy).abs();
            if perp > 0.50 {
                ok = false;
            }
            perp * 0.45
        } else if let Some((odx, ody, _)) = bbox_dims {
            if odx.max(ody) >= 0.65 && odx.min(ody) <= 0.45 {
                let (oux, ouy) = if odx >= ody { (1.0, 0.0) } else { (0.0, 1.0) };
                (1.0 - (wux * oux + wuy * ouy).abs()) * 0.35
            } else {
                0.0
            }
        } else {
            0.0
        };
        let thin_penalty = if wt < 0.08 { 0.35 } else { 0.0 };
        (orient_penalty + thin_penalty, ok)
    };
    let indoor_room_polys: Vec<(String, Vec<[f64; 2]>)> = elements
        .iter()
        .filter(|rm| {
            matches!(rm.kind, BimElementKind::Room)
                && rm.polygon_xy.len() >= 3
                && !rm.name.contains("מרפסת")
                && !rm.name.contains("גג")
                && !rm.name.contains("חצר")
                && !rm.name.to_ascii_lowercase().contains("balcony")
                && !rm.name.to_ascii_lowercase().contains("terrace")
        })
        .map(|rm| {
            (
                rm.storey_id.clone().unwrap_or_default(),
                rm.polygon_xy.clone(),
            )
        })
        .collect();
    type CurtainPanelItem = (usize, [f64; 2], f64, f64, f64, f64);
    let mut unhosted_curtain_panels: Vec<(String, CurtainPanelItem)> = Vec::new();
    for (el_idx, el) in elements.iter_mut().enumerate() {
        if matches!(el.kind, BimElementKind::Door | BimElementKind::Window) {
            if let Some(&pt) = el.line_xy.first() {
                let hand_xy = el
                    .parameters
                    .get("hand_xy")
                    .and_then(|v| v.as_array())
                    .and_then(|a| Some([a.first()?.as_f64()?, a.get(1)?.as_f64()?]));
                let facing_xy = el
                    .parameters
                    .get("facing_xy")
                    .and_then(|v| v.as_array())
                    .and_then(|a| Some([a.first()?.as_f64()?, a.get(1)?.as_f64()?]));
                let bbox_dims = opening_bbox_xy.get(&el.id).copied();
                let is_curtain_panel = el
                    .parameters
                    .get("is_curtain_panel")
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if el.host_id.is_none() {
                    let sid = el.storey_id.as_deref().unwrap_or("");
                    // Priority 1: binary `h.refs` pointing directly to a host wall on this storey,
                    // guarded by distance, orientation sanity, and thin-wall checks.
                    if let Some(orefs) = opening_refs.get(&el.id) {
                        el.host_id = orefs
                            .iter()
                            .filter_map(|r| wall_by_eid.get(r))
                            .filter(|(_, wsid, _, _, _)| *wsid == sid)
                            .filter_map(|(wid, _, a, b, wt)| {
                                let d = dist_point_to_segment(pt, *a, *b);
                                let max_d = if *wt < 0.08 { 0.35 } else { 0.85 };
                                if d > max_d {
                                    return None;
                                }
                                let (penalty, orient_ok) = opening_orient_score(
                                    *a, *b, *wt, hand_xy, facing_xy, bbox_dims,
                                );
                                if !orient_ok && d > 0.15 {
                                    return None;
                                }
                                Some((*wid, d + penalty))
                            })
                            .min_by(|x, y| {
                                x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal)
                            })
                            .map(|(wid, _)| wid.to_string());
                    }
                    // Priority 2: orientation-aware geometric fallback using binary `hand_xy`/`facing_xy`.
                    if el.host_id.is_none() {
                        el.host_id = wall_segs_final
                            .iter()
                            .filter(|(_, _, wsid, _, _, _)| wsid == sid)
                            .filter_map(|(wid, _, _, a, b, wt)| {
                                let d = dist_point_to_segment(pt, *a, *b);
                                if d > 0.65 || (*wt < 0.08 && d > 0.25) {
                                    return None;
                                }
                                let (penalty, orient_ok) = opening_orient_score(
                                    *a, *b, *wt, hand_xy, facing_xy, bbox_dims,
                                );
                                if !orient_ok && d > 0.20 {
                                    return None;
                                }
                                Some((wid, d + penalty))
                            })
                            .min_by(|x, y| {
                                x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal)
                            })
                            .map(|(wid, _)| wid.clone());
                    }
                }
                if el.host_id.is_none() && is_curtain_panel {
                    let sid = el.storey_id.clone().unwrap_or_default();
                    let rot = el.rotation_rad.unwrap_or(0.0);
                    let w_m = el.width_m.unwrap_or(1.20);
                    let sill = el.sill_m.unwrap_or(0.0);
                    let h_m = el.height_m.unwrap_or(2.60);
                    unhosted_curtain_panels.push((sid, (el_idx, pt, rot, w_m, sill, h_m)));
                }
                if let Some(hid) = el.host_id.as_deref() {
                    if let Some(&(wa, wb)) = wall_segs_by_id.get(hid) {
                        let wdx = wb[0] - wa[0];
                        let wdy = wb[1] - wa[1];
                        let wlen_sq = wdx * wdx + wdy * wdy;
                        let rot = wdy.atan2(wdx);
                        el.rotation_rad = Some(rot);
                        // Project opening point onto the host wall centerline [wa, wb].
                        if wlen_sq > 1e-9 {
                            let t = (((pt[0] - wa[0]) * wdx + (pt[1] - wa[1]) * wdy) / wlen_sq)
                                .clamp(0.0, 1.0);
                            let proj = [wa[0] + t * wdx, wa[1] + t * wdy];
                            let off_m = (pt[0] - proj[0]).hypot(pt[1] - proj[1]);
                            if off_m > 1e-4 {
                                el.parameters.insert(
                                    "unprojected_xy".into(),
                                    serde_json::json!([pt[0], pt[1]]),
                                );
                                el.parameters.insert(
                                    "projection_offset_m".into(),
                                    serde_json::json!((off_m * 10000.0).round() / 10000.0),
                                );
                                el.line_xy[0] = proj;
                            }
                            let wlen = wlen_sq.sqrt();
                            let nx = -wdy / wlen;
                            let ny = wdx / wlen;
                            if let Some([fx, fy]) = facing_xy {
                                let side = if fx * nx + fy * ny >= 0.0 { 1 } else { -1 };
                                el.parameters
                                    .insert("swing_side".into(), serde_json::json!(side));
                            } else if off_m > 0.02 {
                                let side = if (pt[0] - proj[0]) * nx + (pt[1] - proj[1]) * ny >= 0.0
                                {
                                    1
                                } else {
                                    -1
                                };
                                el.parameters
                                    .insert("swing_side".into(), serde_json::json!(side));
                            }
                        }
                        if let Some(&(odx, ody, explicit_w)) = opening_bbox_xy.get(&el.id) {
                            let ux = rot.cos().abs();
                            let uy = rot.sin().abs();
                            let raw_proj = odx * ux + ody * uy;
                            if explicit_w.is_some() {
                                el.width_m = explicit_w;
                            } else if !(matches!(el.kind, BimElementKind::Door)
                                && raw_proj < 0.62
                                && odx.max(ody) >= 0.65)
                            {
                                el.width_m = Some(raw_proj.clamp(0.45, 6.0));
                            }
                        }
                    }
                }
            }
        } else if matches!(el.kind, BimElementKind::Railing) {
            if let Some(&[x0, y0, x1, y1]) = railing_bboxes.get(&el.id) {
                let r_low = el.name.to_ascii_lowercase();
                let is_stair_handrail = el.name.contains("מאחז יד")
                    || el.name.contains("מדרגות")
                    || r_low.contains("handrail")
                    || r_low.contains("stair");
                if (x1 - x0) > 0.45 && (y1 - y0) > 0.45 {
                    let sid = el.storey_id.as_deref().unwrap_or("");
                    if is_stair_handrail {
                        // Never fabricate a 4-sided bbox cage around stair handrails;
                        // mark empty so callers keep stair-run railings aligned to actual flights.
                        el.line_xy.clear();
                        continue;
                    }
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
                                wall_segs_final.iter().any(|(_, _, wsid, wa, wb, _)| {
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
                    if free_count == 0 {
                        el.line_xy.clear();
                    } else if free_count == 4 {
                        // Prefer the single open balcony edge (or clear when inside an indoor room).
                        let inside_indoor = indoor_room_polys.iter().any(|(rsid, rpoly)| {
                            rsid == sid && {
                                let px = (x0 + x1) * 0.5;
                                let py = (y0 + y1) * 0.5;
                                let mut inside = false;
                                let n = rpoly.len();
                                for i in 0..n {
                                    let a = rpoly[i];
                                    let b = rpoly[(i + 1) % n];
                                    if (a[1] > py) != (b[1] > py)
                                        && px < a[0] + (py - a[1]) * (b[0] - a[0]) / (b[1] - a[1])
                                    {
                                        inside = !inside;
                                    }
                                }
                                inside
                            }
                        });
                        if inside_indoor {
                            el.line_xy.clear();
                        } else {
                            el.line_xy = vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1], [x0, y0]];
                        }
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

    // Synthesize `CurtainWall` hosts for collinear clusters of unhosted curtain-wall panels
    // so glass panels never float unhosted as standalone windows.
    if !unhosted_curtain_panels.is_empty() {
        let mut by_storey: BTreeMap<String, Vec<CurtainPanelItem>> = BTreeMap::new();
        for (sid, item) in unhosted_curtain_panels {
            by_storey.entry(sid).or_default().push(item);
        }
        let mut synth_seq = 0u64;
        for (sid, mut panels) in by_storey {
            let mut visited = vec![false; panels.len()];
            panels.sort_by(|a, b| {
                a.1[0]
                    .partial_cmp(&b.1[0])
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| {
                        a.1[1]
                            .partial_cmp(&b.1[1])
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
            for i in 0..panels.len() {
                if visited[i] {
                    continue;
                }
                visited[i] = true;
                let (_, p0, rot0, _, _, _) = panels[i];
                let (ux, uy) = if rot0.cos().abs() >= rot0.sin().abs() {
                    (rot0.cos().signum(), 0.0)
                } else {
                    (0.0, rot0.sin().signum())
                };
                let nx = -uy;
                let ny = ux;
                let mut cluster = vec![panels[i]];
                for j in (i + 1)..panels.len() {
                    if visited[j] {
                        continue;
                    }
                    let (_, pj, rotj, _, _, _) = panels[j];
                    let jux = rotj.cos();
                    let juy = rotj.sin();
                    let orient_ok = (ux * jux + uy * juy).abs() >= 0.85;
                    let perp = ((pj[0] - p0[0]) * nx + (pj[1] - p0[1]) * ny).abs();
                    if orient_ok && perp <= 0.35 {
                        visited[j] = true;
                        cluster.push(panels[j]);
                    }
                }
                cluster.sort_by(|a, b| {
                    let ta = (a.1[0] - p0[0]) * ux + (a.1[1] - p0[1]) * uy;
                    let tb = (b.1[0] - p0[0]) * ux + (b.1[1] - p0[1]) * uy;
                    ta.partial_cmp(&tb).unwrap_or(std::cmp::Ordering::Equal)
                });
                let mut sub_runs: Vec<Vec<CurtainPanelItem>> = Vec::new();
                for item in cluster {
                    let t_cur = (item.1[0] - p0[0]) * ux + (item.1[1] - p0[1]) * uy;
                    if let Some(last_run) = sub_runs.last_mut() {
                        let prev = last_run.last().unwrap();
                        let t_prev = (prev.1[0] - p0[0]) * ux + (prev.1[1] - p0[1]) * uy;
                        let gap = (t_cur - t_prev) - 0.5 * (prev.3 + item.3);
                        if gap <= 2.5 {
                            last_run.push(item);
                            continue;
                        }
                    }
                    sub_runs.push(vec![item]);
                }
                for run in sub_runs {
                    let n = run.len() as f64;
                    let mean_perp = run
                        .iter()
                        .map(|it| (it.1[0] - p0[0]) * nx + (it.1[1] - p0[1]) * ny)
                        .sum::<f64>()
                        / n;
                    let mut t_min = f64::INFINITY;
                    let mut t_max = f64::NEG_INFINITY;
                    let mut z_min = f64::INFINITY;
                    let mut z_max = f64::NEG_INFINITY;
                    for it in &run {
                        let t = (it.1[0] - p0[0]) * ux + (it.1[1] - p0[1]) * uy;
                        t_min = t_min.min(t - it.3 * 0.5);
                        t_max = t_max.max(t + it.3 * 0.5);
                        z_min = z_min.min(it.4);
                        z_max = z_max.max(it.4 + it.5);
                    }
                    let wa = [
                        p0[0] + ux * t_min + nx * mean_perp,
                        p0[1] + uy * t_min + ny * mean_perp,
                    ];
                    let wb = [
                        p0[0] + ux * t_max + nx * mean_perp,
                        p0[1] + uy * t_max + ny * mean_perp,
                    ];
                    let cw_id = format!("cw-synth-{partition_id}-{sid}-{synth_seq}");
                    synth_seq += 1;
                    let cw_eid = 950_000u64 + (partition_id as u64) * 1000 + synth_seq;
                    let mut params = BTreeMap::new();
                    params.insert("synthesized_curtain_host".into(), serde_json::json!(true));
                    params.insert("panel_count".into(), serde_json::json!(run.len()));
                    let wall_rot = (wb[1] - wa[1]).atan2(wb[0] - wa[0]);
                    for (el_idx, pt, _, _, _, _) in &run {
                        let el = &mut elements[*el_idx];
                        el.host_id = Some(cw_id.clone());
                        el.rotation_rad = Some(wall_rot);
                        let wdx = wb[0] - wa[0];
                        let wdy = wb[1] - wa[1];
                        let wlen_sq = wdx * wdx + wdy * wdy;
                        if wlen_sq > 1e-9 {
                            let t = (((pt[0] - wa[0]) * wdx + (pt[1] - wa[1]) * wdy) / wlen_sq)
                                .clamp(0.0, 1.0);
                            let proj = [wa[0] + t * wdx, wa[1] + t * wdy];
                            let off_m = (pt[0] - proj[0]).hypot(pt[1] - proj[1]);
                            if off_m > 1e-4 {
                                el.parameters.insert(
                                    "unprojected_xy".into(),
                                    serde_json::json!([pt[0], pt[1]]),
                                );
                                el.line_xy[0] = proj;
                            }
                        }
                    }
                    let _ = &wall_segs_by_id;
                    elements.push(BimElement {
                        id: cw_id.clone(),
                        element_id: cw_eid,
                        unique_id: format!("uid-{cw_id}"),
                        kind: BimElementKind::CurtainWall,
                        category: "OST_CurtainWalls".into(),
                        name: "Curtain Wall".into(),
                        storey_id: (!sid.is_empty()).then(|| sid.clone()),
                        family_symbol_id: None,
                        family_name: None,
                        type_name: Some("Curtain Wall".into()),
                        host_id: None,
                        structural_role: Some("curtain".into()),
                        is_external: true,
                        locked: false,
                        is_opaque: false,
                        original_blob_hex: None,
                        elevation_m: Some(0.0),
                        height_m: Some(z_max.max(0.5)),
                        thickness_m: Some(0.08),
                        width_m: None,
                        depth_m: None,
                        sill_m: None,
                        rotation_rad: None,
                        fixture_kind: None,
                        line_xy: vec![wa, wb],
                        polygon_xy: Vec::new(),
                        holes_xy: Vec::new(),
                        layers: Vec::new(),
                        riser_count: None,
                        tread_depth_m: None,
                        parameters: params,
                        grep: None,
                    });
                }
            }
        }
    }

    // Drop cleared synthetic stair-handrail bboxes and deduplicate identical railings.
    {
        let mut seen_rails: Vec<(String, [f64; 2], [f64; 2])> = Vec::new();
        elements.retain(|el| {
            if !matches!(el.kind, BimElementKind::Railing) {
                return true;
            }
            if el.line_xy.len() < 2 {
                return false;
            }
            let sid = el.storey_id.clone().unwrap_or_default();
            let p0 = el.line_xy[0];
            let p1 = el.line_xy[el.line_xy.len() - 1];
            let dup = seen_rails.iter().any(|(rsid, a, b)| {
                rsid == &sid
                    && (((p0[0] - a[0]).hypot(p0[1] - a[1]) <= 0.10
                        && (p1[0] - b[0]).hypot(p1[1] - b[1]) <= 0.10)
                        || ((p0[0] - b[0]).hypot(p0[1] - b[1]) <= 0.10
                            && (p1[0] - a[0]).hypot(p1[1] - a[1]) <= 0.10))
            });
            if dup {
                return false;
            }
            seen_rails.push((sid, p0, p1));
            true
        });
    }

    // Per-storey wall endpoint L/T join pass: close small 0.02..0.28 m centerline slits
    // at wall intersections without bridging real openings.
    {
        let wall_indices: Vec<usize> = elements
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                matches!(e.kind, BimElementKind::Wall | BimElementKind::CurtainWall)
                    && e.line_xy.len() == 2
            })
            .map(|(i, _)| i)
            .collect();
        type WallSnap = (usize, String, [f64; 2], [f64; 2], f64);
        let snap: Vec<WallSnap> = wall_indices
            .iter()
            .map(|&i| {
                (
                    i,
                    elements[i].storey_id.clone().unwrap_or_default(),
                    elements[i].line_xy[0],
                    elements[i].line_xy[1],
                    elements[i].thickness_m.unwrap_or(0.20),
                )
            })
            .collect();
        let mut updates: Vec<(usize, usize, [f64; 2])> = Vec::new();
        for &(i, ref sid, a, b, th) in &snap {
            let dx = b[0] - a[0];
            let dy = b[1] - a[1];
            let len = dx.hypot(dy);
            if len < 0.25 {
                continue;
            }
            let ux = dx / len;
            let uy = dy / len;
            for (end_idx, (pt, dir_x, dir_y)) in
                [(a, -ux, -uy), (b, ux, uy)].into_iter().enumerate()
            {
                let mut best_ext: Option<(f64, [f64; 2])> = None;
                let mut already_joined = false;
                for &(j, ref osid, oa, ob, oth) in &snap {
                    if i == j || sid != osid {
                        continue;
                    }
                    let d_edge = dist_point_to_segment(pt, oa, ob) - (oth * 0.5 + th * 0.15);
                    if d_edge <= 0.025 {
                        already_joined = true;
                        break;
                    }
                    if d_edge > 0.28 {
                        continue;
                    }
                    let odx = ob[0] - oa[0];
                    let ody = ob[1] - oa[1];
                    let olen = odx.hypot(ody);
                    if olen < 0.15 {
                        continue;
                    }
                    let denom = dir_x * ody - dir_y * odx;
                    if denom.abs() < 0.15 * olen {
                        continue;
                    }
                    let qx = oa[0] - pt[0];
                    let qy = oa[1] - pt[1];
                    let t = (qx * ody - qy * odx) / denom;
                    let u = (qx * dir_y - qy * dir_x) / denom;
                    if (0.015..=0.45).contains(&t) && (-0.25..=1.25).contains(&u) {
                        let cand_pt = [pt[0] + dir_x * t, pt[1] + dir_y * t];
                        if best_ext.is_none_or(|(bt, _)| t < bt) {
                            best_ext = Some((t, cand_pt));
                        }
                    }
                }
                if !already_joined {
                    if let Some((_, new_pt)) = best_ext {
                        updates.push((i, end_idx, new_pt));
                    }
                }
            }
        }
        for (i, end_idx, new_pt) in updates {
            elements[i].line_xy[end_idx] = new_pt;
        }
    }

    let mut dimensions: Vec<CanonicalDimension> = Vec::new();
    let mut grids: Vec<CanonicalGrid> = Vec::new();
    let mut text_notes: Vec<CanonicalTextNote> = Vec::new();
    let mut spot_elevations: Vec<CanonicalSpotElevation> = Vec::new();

    for ah in annotation_headers {
        let Some(&(_, bs, be, _)) = blocks_by_eid.get(&ah.eid) else {
            continue;
        };
        let s2 = &data[bs..be];
        let vname = [ah.owner_view_id, ah.owner_view_alt_id]
            .into_iter()
            .filter(|&vid| vid > 0)
            .map(|vid| vid as u64)
            .chain(ah.refs.iter().copied())
            .find_map(|u| {
                local_views_by_eid
                    .get(&u)
                    .or_else(|| global_graph.and_then(|g| g.views_by_eid.get(&u)))
                    .cloned()
            });
        match ah.cat {
            CAT_DIMENSIONS => {
                if let Some(v) = vname.as_deref() {
                    if is_non_plan_view_name(v) {
                        continue;
                    }
                }
                if let Some(dim) = extract_dimension_chain_m(
                    ah.eid,
                    partition_id,
                    s2,
                    ox,
                    oy,
                    median_xy,
                    vname.as_deref(),
                    &storey_elevs,
                    &storey_names_by_id,
                ) {
                    let drop_orphan = dim.storey_id.is_none() && !storey_elevs.is_empty() && {
                        let lo = storey_elevs
                            .iter()
                            .map(|(_, z)| *z)
                            .fold(f64::INFINITY, f64::min);
                        let hi = storey_elevs
                            .iter()
                            .map(|(_, z)| *z)
                            .fold(f64::NEG_INFINITY, f64::max);
                        dim.elevation_m < lo - 2.5 || dim.elevation_m > hi + 2.5
                    };
                    if !drop_orphan {
                        dimensions.push(dim);
                    }
                }
            }
            CAT_GRIDS => {
                if let Some(g) = extract_grid_line_m(
                    ah.eid,
                    partition_id,
                    ah.bbox_m,
                    s2,
                    ox,
                    oy,
                    median_xy,
                    labels_by_eid.get(&ah.eid),
                ) {
                    grids.push(g);
                }
            }
            CAT_TEXT_NOTES => {
                if let Some(v) = vname.as_deref() {
                    if is_non_plan_view_name(v) {
                        continue;
                    }
                }
                if let Some(tn) = extract_text_note_m(
                    ah.eid,
                    partition_id,
                    ah.bbox_m,
                    s2,
                    ox,
                    oy,
                    median_xy,
                    vname.as_deref(),
                    &storey_elevs,
                    &storey_names_by_id,
                ) {
                    text_notes.push(tn);
                }
            }
            CAT_SPOT_ELEVATIONS => {
                if let Some(v) = vname.as_deref() {
                    if is_non_plan_view_name(v) {
                        continue;
                    }
                }
                if let Some(sp) = extract_spot_elevation_m(
                    ah.eid,
                    partition_id,
                    s2,
                    ox,
                    oy,
                    median_xy,
                    vname.as_deref(),
                    &storey_elevs,
                    &storey_names_by_id,
                ) {
                    spot_elevations.push(sp);
                }
            }
            _ => {}
        }
    }

    Some(DecodedRealPartition {
        stream_path: stream_path.to_string(),
        partition_id,
        survey_offset_m,
        elements,
        family_symbols,
        dimensions,
        grids,
        text_notes,
        spot_elevations,
        opaque_record_count: opaque_count,
        truncated,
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
        let is_mamad = is_israeli_shelter_label(&primary_name);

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
        dimensions: Vec::new(),
        grids: Vec::new(),
        text_notes: Vec::new(),
        spot_elevations: Vec::new(),
        opaque_record_count: opaque_count,
        truncated: false,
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
                            let old_bb = read_bbox_ft(&paged.inflated, boff);
                            let mut cur = old_bb;
                            let dx_ft = m_to_ft(*dx_m);
                            let dy_ft = m_to_ft(*dy_m);
                            cur[0] += dx_ft;
                            cur[3] += dx_ft;
                            cur[1] += dy_ft;
                            cur[4] += dy_ft;
                            push_non_overlapping(&mut edits, boff, boff + 48, write_bbox_ft(&cur));
                            // Synchronize matching Section-2 tight bbox, B-Rep face origins, and insert_xy.
                            if span.body_end > span.body_start + 72
                                && span.body_end <= paged.inflated.len()
                                && (span.body_end <= boff || span.body_start >= boff + 48)
                            {
                                let s2 = &paged.inflated[span.body_start..span.body_end];
                                let in_bb = |px: f64, py: f64, pz: f64, pad: f64| -> bool {
                                    px.is_finite()
                                        && py.is_finite()
                                        && pz.is_finite()
                                        && px >= old_bb[0] - pad
                                        && px <= old_bb[3] + pad
                                        && py >= old_bb[1] - pad
                                        && py <= old_bb[4] + pad
                                        && pz >= old_bb[2] - pad
                                        && pz <= old_bb[5] + pad
                                };
                                // 1. Tight Section-2 bbox at offset 80 (when close to Section-1 bbox).
                                if s2.len() >= 128 {
                                    if let Some(mut tbb) = valid_bbox_ft(&s2[80..128]) {
                                        let close = tbb[0] >= old_bb[0] - 3.0
                                            && tbb[3] <= old_bb[3] + 3.0
                                            && tbb[1] >= old_bb[1] - 3.0
                                            && tbb[4] <= old_bb[4] + 3.0;
                                        if close {
                                            tbb[0] += dx_ft;
                                            tbb[3] += dx_ft;
                                            tbb[1] += dy_ft;
                                            tbb[4] += dy_ft;
                                            push_non_overlapping(
                                                &mut edits,
                                                span.body_start + 80,
                                                span.body_start + 128,
                                                write_bbox_ft(&tbb),
                                            );
                                        }
                                    }
                                }
                                // 2. Planar 72-byte B-Rep face origins `(px, py, pz, u, v)`.
                                let mut o = 128usize;
                                let lim = s2.len().saturating_sub(72);
                                while o <= lim {
                                    let px = read_f64_le(s2, o);
                                    let py = read_f64_le(s2, o + 8);
                                    let pz = read_f64_le(s2, o + 16);
                                    let ux = read_f64_le(s2, o + 24);
                                    let uy = read_f64_le(s2, o + 32);
                                    let uz = read_f64_le(s2, o + 40);
                                    let vx = read_f64_le(s2, o + 48);
                                    let vy = read_f64_le(s2, o + 56);
                                    let vz = read_f64_le(s2, o + 64);
                                    if in_bb(px, py, pz, 2.0)
                                        && ux.is_finite()
                                        && uy.is_finite()
                                        && uz.is_finite()
                                        && vx.is_finite()
                                        && vy.is_finite()
                                        && vz.is_finite()
                                        && ((ux * ux + uy * uy + uz * uz) - 1.0).abs() < 1e-3
                                        && ((vx * vx + vy * vy + vz * vz) - 1.0).abs() < 1e-3
                                        && (ux * vx + uy * vy + uz * vz).abs() < 1e-3
                                    {
                                        let mut xy = Vec::with_capacity(16);
                                        xy.extend_from_slice(&(px + dx_ft).to_le_bytes());
                                        xy.extend_from_slice(&(py + dy_ft).to_le_bytes());
                                        push_non_overlapping(
                                            &mut edits,
                                            span.body_start + o,
                                            span.body_start + o + 16,
                                            xy,
                                        );
                                        o += 72;
                                        continue;
                                    }
                                    o += 1;
                                }
                                // 3. Instance insertion point at offset 260 (if not overlapped by a B-Rep face edit).
                                if s2.len() >= 276 {
                                    let ix = read_f64_le(s2, 260);
                                    let iy = read_f64_le(s2, 268);
                                    if ix.is_finite()
                                        && iy.is_finite()
                                        && ix >= old_bb[0] - 2.0
                                        && ix <= old_bb[3] + 2.0
                                        && iy >= old_bb[1] - 2.0
                                        && iy <= old_bb[4] + 2.0
                                    {
                                        let mut xy = Vec::with_capacity(16);
                                        xy.extend_from_slice(&(ix + dx_ft).to_le_bytes());
                                        xy.extend_from_slice(&(iy + dy_ft).to_le_bytes());
                                        push_non_overlapping(
                                            &mut edits,
                                            span.body_start + 260,
                                            span.body_start + 276,
                                            xy,
                                        );
                                    }
                                }
                            }
                            applied += 1;
                        }
                    } else if let Some(off) = span.primary_f64_off {
                        if off + 8 <= paged.inflated.len() {
                            let old_ft = read_f64_le(&paged.inflated, off);
                            push_non_overlapping(
                                &mut edits,
                                off,
                                off + 8,
                                (old_ft + m_to_ft(*dx_m)).to_le_bytes().to_vec(),
                            );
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
    let check_hdr_at = |cand: usize| -> Option<([u8; 4], usize)> {
        if cand + id_sz + 16 > data.len() {
            return None;
        }
        let eid_i = if is_64bit {
            i64::from_le_bytes([
                data[cand],
                data[cand + 1],
                data[cand + 2],
                data[cand + 3],
                data[cand + 4],
                data[cand + 5],
                data[cand + 6],
                data[cand + 7],
            ])
        } else {
            i32::from_le_bytes([data[cand], data[cand + 1], data[cand + 2], data[cand + 3]]) as i64
        };
        if eid_i < 0 {
            return None;
        }
        let rlen = u32::from_le_bytes([
            data[cand + id_sz],
            data[cand + id_sz + 1],
            data[cand + id_sz + 2],
            data[cand + id_sz + 3],
        ]) as usize;
        if !(16..=65_536).contains(&rlen) || cand + id_sz + 4 + rlen > data.len() {
            return None;
        }
        let hm = [
            data[cand + id_sz + 4],
            data[cand + id_sz + 5],
            data[cand + id_sz + 6],
            data[cand + id_sz + 7],
        ];
        if hm[3] != 0 || hm[2] > 8 || (hm[0] == 0 && hm[1] == 0) {
            return None;
        }
        let ta = cand + id_sz + rlen;
        let tb = cand + id_sz + 4 + rlen;
        let tail_ok = (ta + 4 <= data.len()
            && u32::from_le_bytes([data[ta], data[ta + 1], data[ta + 2], data[ta + 3]]) as usize
                == rlen)
            || (tb + 4 <= data.len()
                && u32::from_le_bytes([data[tb], data[tb + 1], data[tb + 2], data[tb + 3]])
                    as usize
                    == rlen);
        tail_ok.then_some((hm, cand))
    };
    let lead_limit = data.len().min(65_536).saturating_sub(id_sz + 16);
    let Some((hdr_magic, start_pos)) =
        check_hdr_at(0).or_else(|| (1..=lead_limit).find_map(check_hdr_at))
    else {
        return (out, s2_ranges);
    };
    if start_pos > 16 {
        s2_ranges.push((0, start_pos));
    }

    let mut pos = start_pos;
    let mut last_good_end = start_pos;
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
                let (owner_view_is_none, owner_view_id, owner_view_alt_id) = if is_64bit {
                    let v1 = if body.len() >= 22 {
                        i64::from_le_bytes([
                            body[14], body[15], body[16], body[17], body[18], body[19], body[20],
                            body[21],
                        ])
                    } else {
                        -1
                    };
                    let v2 = if body.len() >= 30 {
                        i64::from_le_bytes([
                            body[22], body[23], body[24], body[25], body[26], body[27], body[28],
                            body[29],
                        ])
                    } else {
                        -1
                    };
                    let primary = if (1..100_000_000).contains(&v2) {
                        v2
                    } else if (1..100_000_000).contains(&v1) {
                        v1
                    } else {
                        -1
                    };
                    let alt = if primary == v2 { v1 } else { v2 };
                    (v1 == -1, primary, alt)
                } else {
                    let v1 = if body.len() >= 14 {
                        i32::from_le_bytes([body[10], body[11], body[12], body[13]]) as i64
                    } else {
                        -1
                    };
                    let v2 = if body.len() >= 18 {
                        i32::from_le_bytes([body[14], body[15], body[16], body[17]]) as i64
                    } else {
                        -1
                    };
                    let primary = if (1..100_000_000).contains(&v1) {
                        v1
                    } else if (1..100_000_000).contains(&v2) {
                        v2
                    } else {
                        -1
                    };
                    let alt = if primary == v1 { v2 } else { v1 };
                    (v1 == -1, primary, alt)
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
                    owner_view_id,
                    owner_view_alt_id,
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
                .position(|w| w[0..2] == hdr_magic[0..2] && w[3] == 0 && w[2] <= 8)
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

fn push_non_overlapping(
    edits: &mut Vec<(usize, usize, Vec<u8>)>,
    start: usize,
    end: usize,
    bytes: Vec<u8>,
) {
    if end <= start {
        return;
    }
    if edits.iter().any(|(s, e, _)| start < *e && end > *s) {
        return;
    }
    edits.push((start, end, bytes));
}

fn is_parameter_schema_string(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("parameter.group:")
        || low.contains("spec.aec:")
        || low.contains("local.family:")
        || low.contains(".unit.unit:")
}

fn is_non_plan_view_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        "מסגרות",
        "נגרות",
        "חתך",
        "חזית",
        "פרט",
        "אלומיניום",
        "section",
        "elevation",
        "detail",
        "schedule",
        "legend",
        "drafting",
        "{3d}",
    ]
    .iter()
    .any(|tok| name.contains(tok) || low.contains(tok))
}

/// Extract numeric `[val_ft: f64][sentinel: -1][param_id]` parameter tuples from a Section-2 body.
pub fn extract_binary_params(
    body: &[u8],
    base_off: usize,
    is_64bit: bool,
    include_custom: bool,
) -> BinaryParamMap {
    let mut map = BinaryParamMap::default();
    let cap = if include_custom { 32_768 } else { 8_192 };
    let lim = body.len().min(cap);
    if is_64bit {
        if lim < 24 {
            return map;
        }
        let mut i = 8usize;
        while i + 16 <= lim {
            if body[i..i + 8] == [0xFF; 8] {
                let val_raw = read_f64_le(body, i - 8);
                let exp = (val_raw.to_bits() >> 52) & 0x7FF;
                let val_ok =
                    val_raw.is_finite() && (val_raw.abs() < 1e-9 || (970..=1050).contains(&exp));
                if val_ok {
                    let pid = i64::from_le_bytes([
                        body[i + 8],
                        body[i + 9],
                        body[i + 10],
                        body[i + 11],
                        body[i + 12],
                        body[i + 13],
                        body[i + 14],
                        body[i + 15],
                    ]);
                    if (-1_200_000..=-1_000_000).contains(&pid) {
                        let slot = map.builtin.entry(pid).or_default();
                        if slot.len() < 16 {
                            slot.push((val_raw, base_off + i - 8));
                        }
                        i += 16;
                        continue;
                    } else if include_custom
                        && pid > 10
                        && pid < 100_000_000
                        && val_raw.abs() >= 1e-4
                        && val_raw.abs() <= 200.0
                    {
                        let slot = map.custom.entry(pid as u64).or_default();
                        if slot.len() < 8 {
                            slot.push((val_raw, base_off + i - 8));
                        }
                        i += 16;
                        continue;
                    }
                }
                i += 4;
            } else {
                i += 1;
            }
        }
    } else {
        if lim < 16 {
            return map;
        }
        let mut i = 8usize;
        while i + 8 <= lim {
            if body[i..i + 4] == [0xFF; 4] {
                let val_raw = read_f64_le(body, i - 8);
                let exp = (val_raw.to_bits() >> 52) & 0x7FF;
                let val_ok =
                    val_raw.is_finite() && (val_raw.abs() < 1e-9 || (970..=1050).contains(&exp));
                if val_ok {
                    let pid =
                        i32::from_le_bytes([body[i + 4], body[i + 5], body[i + 6], body[i + 7]])
                            as i64;
                    if (-1_200_000..=-1_000_000).contains(&pid) {
                        let slot = map.builtin.entry(pid).or_default();
                        if slot.len() < 16 {
                            slot.push((val_raw, base_off + i - 8));
                        }
                        i += 8;
                        continue;
                    } else if include_custom
                        && pid > 10
                        && pid < 100_000_000
                        && val_raw.abs() >= 1e-4
                        && val_raw.abs() <= 200.0
                    {
                        let slot = map.custom.entry(pid as u64).or_default();
                        if slot.len() < 8 {
                            slot.push((val_raw, base_off + i - 8));
                        }
                        i += 8;
                        continue;
                    }
                }
                i += 4;
            } else {
                i += 1;
            }
        }
    }
    map
}

/// Resolve same-category type element ID first, then collect clean labels without pulling
/// parameter-schema strings or unrelated physical category labels (e.g. a door's host wall).
#[allow(clippy::too_many_arguments)]
fn resolve_type_and_labels(
    h: &HeaderInfo,
    labels_by_eid: &BTreeMap<u64, Vec<String>>,
    global_graph: Option<&GlobalLabelGraph>,
    local_cat_by_eid: &BTreeMap<u64, i32>,
    local_is_type: &BTreeSet<u64>,
    local_datum_eids: &BTreeSet<u64>,
    local_param_def_eids: &BTreeSet<u64>,
) -> (Option<u64>, Vec<String>) {
    // Never treat a known physical/symbol category element as an excluded parameter definition.
    let is_excluded = |eid: u64| -> bool {
        let cat = local_cat_by_eid
            .get(&eid)
            .copied()
            .or_else(|| global_graph.and_then(|g| g.cat_by_eid.get(&eid).copied()));
        let is_param_def = cat.is_none_or(|c| c == -1)
            && (local_param_def_eids.contains(&eid)
                || global_graph.is_some_and(|g| g.param_def_eids.contains(&eid)));
        is_param_def
            || local_datum_eids.contains(&eid)
            || global_graph.is_some_and(|g| g.datum_eids.contains(&eid))
    };
    let cat_of = |eid: u64| -> Option<i32> {
        local_cat_by_eid
            .get(&eid)
            .copied()
            .or_else(|| global_graph.and_then(|g| g.cat_by_eid.get(&eid).copied()))
    };
    let is_type = |eid: u64| -> bool {
        local_is_type.contains(&eid)
            || global_graph.is_some_and(|g| g.is_type_by_eid.contains(&eid))
    };
    let get_lbls = |eid: u64| -> Option<&[String]> {
        labels_by_eid
            .get(&eid)
            .map(|v| v.as_slice())
            .or_else(|| global_graph.and_then(|g| g.labels_by_eid.get(&eid).map(|v| v.as_slice())))
    };

    let mut out: Vec<String> = Vec::new();
    let push_unique = |dst: &mut Vec<String>, src: &[String], cap: usize| {
        for s in src {
            if dst.len() >= cap {
                break;
            }
            if !dst.iter().any(|e| e == s) {
                dst.push(s.clone());
            }
        }
    };

    // 1. Find same-category type record among direct header references.
    let type_eid = h
        .refs
        .iter()
        .copied()
        .find(|&r| r != h.eid && !is_excluded(r) && cat_of(r) == Some(h.cat) && is_type(r));

    if let Some(tid) = type_eid {
        if let Some(lbls) = get_lbls(tid) {
            push_unique(&mut out, lbls, 8);
        }
    }

    // 2. Pull family-level (`cat == -1`) labels referenced by the type record or instance header.
    let is_physical_instance = h.bbox_m.is_some()
        && matches!(
            h.cat,
            CAT_DOORS
                | CAT_WINDOWS
                | CAT_WALLS
                | CAT_FLOORS
                | CAT_ROOFS
                | CAT_CEILINGS
                | CAT_STAIRS
                | CAT_STAIRS_RUNS
                | CAT_RAILINGS
                | CAT_FURNITURE
                | CAT_FURNITURE_SYSTEMS
                | CAT_PLUMBING
                | CAT_CASEWORK
                | CAT_COLUMNS
                | CAT_STRUCTURAL_COLUMNS
                | CAT_FRAMING
                | CAT_SPECIALITY
        );
    for &r in &h.refs {
        if out.len() >= 8 {
            break;
        }
        if r == h.eid || Some(r) == type_eid || is_excluded(r) {
            continue;
        }
        let rcat = cat_of(r);
        if is_physical_instance {
            // Never pull labels from a different physical category (e.g. host wall of a door).
            if rcat.is_some_and(|c| c != -1 && c != h.cat) {
                continue;
            }
            if rcat == Some(h.cat) && !is_type(r) {
                continue;
            }
        }
        if let Some(lbls) = get_lbls(r) {
            push_unique(&mut out, lbls, 8);
        }
    }

    // 3. Follow one hop through `type_eid` references for family-table names.
    if out.len() < 4 {
        if let Some(tid) = type_eid {
            if let Some(trefs) = global_graph.and_then(|g| g.refs_by_eid.get(&tid)) {
                for &r2 in trefs {
                    if out.len() >= 8 {
                        break;
                    }
                    if r2 == h.eid || r2 == tid || is_excluded(r2) {
                        continue;
                    }
                    let r2cat = cat_of(r2);
                    if r2cat.is_some_and(|c| c != -1 && c != h.cat) {
                        continue;
                    }
                    if let Some(lbls) = get_lbls(r2) {
                        push_unique(&mut out, lbls, 8);
                    }
                }
            }
        }
    }

    // 4. Instance own labels (kept last so Mark tags like "109" never overwrite type names).
    if let Some(lbls) = get_lbls(h.eid) {
        push_unique(&mut out, lbls, 8);
    }

    (type_eid, out)
}

#[derive(Debug, Clone, Default)]
struct S2InstancePlacement {
    tight_bb_m: Option<[f64; 6]>,
    insert_xy: Option<[f64; 2]>,
    facing_xy: Option<[f64; 2]>,
    hand_xy: Option<[f64; 2]>,
    is_mirrored: bool,
}

fn extract_s2_instance_placement(
    s2_body: &[u8],
    s1_bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> S2InstancePlacement {
    let mut pl = S2InstancePlacement::default();
    if s2_body.len() < 128 {
        return pl;
    }
    let check_tbb = |off: usize| -> Option<[f64; 6]> {
        if off + 48 > s2_body.len() {
            return None;
        }
        let tbb_ft = valid_bbox_ft(&s2_body[off..off + 48])?;
        let mut tbb = bbox_ft_to_m(tbb_ft);
        tbb[0] -= ox;
        tbb[3] -= ox;
        tbb[1] -= oy;
        tbb[4] -= oy;
        let close = tbb[0] >= s1_bb_m[0] - 0.8
            && tbb[3] <= s1_bb_m[3] + 0.8
            && tbb[1] >= s1_bb_m[1] - 0.8
            && tbb[4] <= s1_bb_m[4] + 0.8;
        if !close {
            return None;
        }
        if tbb[2] < s1_bb_m[2] - 0.8 || tbb[5] > s1_bb_m[5] + 0.8 {
            tbb[2] = s1_bb_m[2];
            tbb[5] = s1_bb_m[5];
        }
        Some(tbb)
    };
    pl.tight_bb_m = check_tbb(80).or_else(|| {
        let mut off = 32usize;
        let lim = 160usize.min(s2_body.len().saturating_sub(48));
        while off <= lim {
            if let Some(tbb) = check_tbb(off) {
                return Some(tbb);
            }
            off += 4;
        }
        None
    });
    if s2_body.len() >= 276 {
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
    }
    if pl.insert_xy.is_none() {
        let mut off = 120usize;
        let lim = 300usize.min(s2_body.len().saturating_sub(24));
        while off <= lim {
            let ix = ft_to_m(read_f64_le(s2_body, off)) - ox;
            let iy = ft_to_m(read_f64_le(s2_body, off + 8)) - oy;
            let iz = ft_to_m(read_f64_le(s2_body, off + 16));
            if ix.is_finite()
                && iy.is_finite()
                && iz.is_finite()
                && ix >= s1_bb_m[0] - 0.4
                && ix <= s1_bb_m[3] + 0.4
                && iy >= s1_bb_m[1] - 0.4
                && iy <= s1_bb_m[4] + 0.4
                && iz >= s1_bb_m[2] - 0.6
                && iz <= s1_bb_m[5] + 0.6
            {
                pl.insert_xy = Some([ix, iy]);
                break;
            }
            off += 4;
        }
    }
    // Parse a coherent 12-double Transform block `(basis_x, basis_y, basis_z, origin)`
    // across `120..s2_body.len().min(1024)`. Verify unit length, pairwise orthogonality,
    // `|basis_z| ≈ (0, 0, ±1)`, and record `det < 0` mirrored flag.
    let ref_bb = pl.tight_bb_m.unwrap_or(s1_bb_m);
    let tf_lim = s2_body.len().min(1024).saturating_sub(96);
    let mut found_tf = false;
    let mut fallback_tf: Option<([f64; 2], [f64; 2], bool)> = None;
    let mut o = 120usize;
    while o <= tf_lim {
        let bx = [
            read_f64_le(s2_body, o),
            read_f64_le(s2_body, o + 8),
            read_f64_le(s2_body, o + 16),
        ];
        let by = [
            read_f64_le(s2_body, o + 24),
            read_f64_le(s2_body, o + 32),
            read_f64_le(s2_body, o + 40),
        ];
        let bz = [
            read_f64_le(s2_body, o + 48),
            read_f64_le(s2_body, o + 56),
            read_f64_le(s2_body, o + 64),
        ];
        let org = [
            read_f64_le(s2_body, o + 72),
            read_f64_le(s2_body, o + 80),
            read_f64_le(s2_body, o + 88),
        ];
        let all_fin = bx
            .iter()
            .chain(by.iter())
            .chain(bz.iter())
            .chain(org.iter())
            .all(|v| v.is_finite());
        if all_fin {
            let nx = (bx[0] * bx[0] + bx[1] * bx[1] + bx[2] * bx[2]).sqrt();
            let ny = (by[0] * by[0] + by[1] * by[1] + by[2] * by[2]).sqrt();
            let nz = (bz[0] * bz[0] + bz[1] * bz[1] + bz[2] * bz[2]).sqrt();
            let unit_ok =
                (nx - 1.0).abs() < 1e-3 && (ny - 1.0).abs() < 1e-3 && (nz - 1.0).abs() < 1e-3;
            let z_ok = bz[0].abs() < 0.05 && bz[1].abs() < 0.05 && (bz[2].abs() - 1.0).abs() < 1e-3;
            if unit_ok && z_ok {
                let dxy = (bx[0] * by[0] + bx[1] * by[1] + bx[2] * by[2]).abs();
                let dxz = (bx[0] * bz[0] + bx[1] * bz[1] + bx[2] * bz[2]).abs();
                let dyz = (by[0] * bz[0] + by[1] * bz[1] + by[2] * bz[2]).abs();
                if dxy < 1e-3 && dxz < 1e-3 && dyz < 1e-3 {
                    let det = bx[0] * (by[1] * bz[2] - by[2] * bz[1])
                        - bx[1] * (by[0] * bz[2] - by[2] * bz[0])
                        + bx[2] * (by[0] * bz[1] - by[1] * bz[0]);
                    let ix = ft_to_m(org[0]) - ox;
                    let iy = ft_to_m(org[1]) - oy;
                    let iz = ft_to_m(org[2]);
                    let in_bb = ix >= ref_bb[0] - 0.8
                        && ix <= ref_bb[3] + 0.8
                        && iy >= ref_bb[1] - 0.8
                        && iy <= ref_bb[4] + 0.8
                        && iz >= ref_bb[2] - 1.0
                        && iz <= ref_bb[5] + 1.0;
                    if in_bb {
                        pl.hand_xy = Some([bx[0], bx[1]]);
                        pl.facing_xy = Some([by[0], by[1]]);
                        pl.insert_xy = Some([ix, iy]);
                        pl.is_mirrored = det < 0.0;
                        found_tf = true;
                        break;
                    } else if fallback_tf.is_none()
                        && org[0].abs() < 50_000.0
                        && org[1].abs() < 50_000.0
                        && org[2].abs() < 50_000.0
                    {
                        fallback_tf = Some(([bx[0], bx[1]], [by[0], by[1]], det < 0.0));
                    }
                }
            }
        }
        o += 4;
    }
    if !found_tf {
        if let Some((hx, fy, mir)) = fallback_tf {
            pl.hand_xy = Some(hx);
            pl.facing_xy = Some(fy);
            pl.is_mirrored = mir;
        } else {
            let mut o2 = 120usize;
            let lim2 = 1024usize.min(s2_body.len().saturating_sub(24));
            while o2 <= lim2 {
                let vx = read_f64_le(s2_body, o2);
                let vy = read_f64_le(s2_body, o2 + 8);
                let vz = read_f64_le(s2_body, o2 + 16);
                if vx.is_finite() && vy.is_finite() && vz.is_finite() && vz.abs() < 0.05 {
                    let norm2 = vx * vx + vy * vy + vz * vz;
                    if (norm2 - 1.0).abs() < 1e-4 {
                        let v = [vx, vy];
                        if pl.hand_xy.is_none() {
                            pl.hand_xy = Some(v);
                            o2 += 24;
                            continue;
                        } else if let Some(hv) = pl.hand_xy {
                            if (hv[0] * v[0] + hv[1] * v[1]).abs() < 0.15 {
                                pl.facing_xy = Some(v);
                                break;
                            }
                        }
                    }
                }
                o2 += 4;
            }
        }
    }
    pl
}

fn parse_opening_dims_from_label_m(label: &str) -> (Option<f64>, Option<f64>) {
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
                if let (Ok(w_cm), Ok(h_cm)) =
                    (label[l..i].parse::<f64>(), label[i + 1..r].parse::<f64>())
                {
                    if (40.0..=450.0).contains(&w_cm) && (40.0..=350.0).contains(&h_cm) {
                        return (
                            Some((w_cm / 100.0 * 1000.0).round() / 1000.0),
                            Some((h_cm / 100.0 * 1000.0).round() / 1000.0),
                        );
                    }
                }
            }
        }
    }
    (parse_opening_width_from_label_m(label), None)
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
    let is_door_or_blast =
        label.contains("דלת") || low.contains("door") || is_israeli_blast_opening_label(label);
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

fn is_fire_equipment_label(low: &str, he: &str) -> bool {
    low.contains("fhr")
        || low.contains("fire hose")
        || low.contains("hose reel")
        || low.contains("fire cabinet")
        || low.contains("hydrant")
        || low.contains("extinguisher")
        || he.contains("כיבוי")
        || he.contains("גלגלון")
        || he.contains("ע.כ.א")
}

fn is_parallel_array_wrapper(primary_low: &str, fam_low: &str, fdx: f64, fdy: f64) -> bool {
    primary_low.contains("parallel ")
        || fam_low.contains("parallel ")
        || ((primary_low.contains("seating ") || fam_low.contains("seating "))
            && fdx.min(fdy) > 0.95)
}

fn recover_unrotated_dims_from_world_aabb(fdx: f64, fdy: f64, rot_rad: f64) -> (f64, f64, bool) {
    let c = rot_rad.cos().abs();
    let s = rot_rad.sin().abs();
    let k = c + s;
    let det = c * c - s * s;
    if k > 1.04 {
        if (fdx - fdy).abs() <= 0.035 * fdx.max(fdy).max(0.1) {
            let side = (0.5 * (fdx + fdy) / k).max(0.08);
            return (side, side, true);
        }
        if det.abs() >= 0.25 {
            let rw = (c * fdx - s * fdy) / det;
            let rd = (c * fdy - s * fdx) / det;
            if rw >= 0.12 && rd >= 0.12 {
                return (rw, rd, true);
            }
        }
    }
    if s > 0.707 {
        (fdy, fdx, false)
    } else {
        (fdx, fdy, false)
    }
}

fn reclassify_elevated_fixture(fkind: String, rel_z: f64) -> String {
    if rel_z >= 1.05 && matches!(fkind.as_str(), "desk" | "furniture") {
        "shelf".into()
    } else {
        fkind
    }
}

fn parse_round_dining_diameter_m(primary_name: &str, fam_name: &str) -> Option<f64> {
    for raw in [primary_name, fam_name] {
        let low = raw.to_ascii_lowercase();
        let bytes = low.as_bytes();
        if low.contains("diameter") || low.contains("diam") || low.contains("dia") {
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    let start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let mut j = i;
                    if j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if low[j..].starts_with("mm") {
                        let after = j + 2;
                        if after == bytes.len() || !bytes[after].is_ascii_alphabetic() {
                            if let Ok(mm) = low[start..i].parse::<f64>() {
                                if (300.0..=3500.0).contains(&mm) {
                                    return Some((mm / 1000.0).clamp(0.50, 2.60));
                                }
                            }
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
        // Shorthand type labels like "160di" (160 cm diameter).
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
                if prev_ok && low[i..].starts_with("di") {
                    let after = i + 2;
                    if after == bytes.len() || !bytes[after].is_ascii_alphabetic() {
                        if let Ok(cm) = low[start..i].parse::<f64>() {
                            if (50.0..=260.0).contains(&cm) {
                                return Some((cm / 100.0).clamp(0.50, 2.60));
                            }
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
    let primary_low = primary_name.to_ascii_lowercase();
    let fam_low = fam_name.to_ascii_lowercase();
    let own_low = format!("{primary_low} {fam_low}");
    let own_he = format!("{primary_name} {fam_name}");
    let joined = lbls.join(" ").to_ascii_lowercase();
    let joined_he = lbls.join(" ");
    // Fire hose reels / cabinets must be classified before plumbing's toilet fallback.
    if is_fire_equipment_label(&own_low, &own_he) || is_fire_equipment_label(&joined, &joined_he) {
        return "shelf".into();
    }
    if own_low.contains("rangehood")
        || own_low.contains("range hood")
        || own_low.contains("cooker hood")
        || joined.contains("rangehood")
        || joined.contains("range hood")
        || joined_he.contains("קולט אדים")
    {
        return "light".into();
    }
    if own_low.contains("flat screen")
        || joined.contains("m_tv")
        || (joined.contains("tv")
            && !joined.contains("console")
            && !joined.contains("stand")
            && !joined.contains("פינת"))
    {
        return "tv".into();
    }
    if own_low.contains("vase")
        || own_low.contains("flower")
        || own_low.contains("wine bottle")
        || fam_low.contains("wine bottle")
        || fam_low.contains("vase")
    {
        return "plant".into();
    }
    if own_low.contains("oven") || own_low.contains("microwave") || joined_he.contains("תנור") {
        return "shelf".into();
    }
    // Rugs must be detected before beds/tables (rugs frequently share height ~0.15 m with bbox area >= 3 m^2).
    if joined.contains("rug")
        || joined.contains("fu_rug")
        || joined.contains("carpet")
        || joined_he.contains("שטיח")
        || (cat_id == CAT_FURNITURE && h_m <= 0.20 && w.min(d) >= 1.10)
    {
        return "rug".into();
    }
    // Wall-mounted clothes-drying racks must be classified as shelf accessories before washer.
    if joined_he.contains("מתלה")
        || joined.contains("drying rack")
        || joined.contains("clothes rack")
        || joined.contains("clothesline")
        || (joined_he.contains("כביסה") && h_m <= 0.28)
    {
        return "shelf".into();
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
    // Large kitchen casework assemblies: NEVER classify tall wardrobes/closets (h_m >= 1.75 m)
    // as kitchen counters, and require explicit kitchen tokens for low casework so bedroom
    // dressers, nightstands, and bathroom vanities never get cooktop burners stamped on them.
    if cat_id == CAT_CASEWORK && h_m >= 1.75 {
        return "wardrobe".into();
    }
    if (joined.contains("kitchen")
        || joined_he.contains("מטבח")
        || joined.contains("stove offset")
        || joined.contains("sink offset")
        || joined.contains("island"))
        && h_m < 1.50
        && w.max(d) >= 1.10
    {
        return "kitchen_counter".into();
    }
    // Prefer the element's own type/family labels before parent-concatenated labels so nested
    // chairs inside dining tables and low 1-seater sofas are not hijacked as coffee tables.
    if own_low.contains("chair")
        || own_low.contains("stool")
        || own_he.contains("כסא")
        || own_he.contains("כיסא")
    {
        return "chair".into();
    }
    if own_low.contains("sofa")
        || own_low.contains("couch")
        || own_low.contains("armchair")
        || own_he.contains("ספה")
        || own_he.contains("כורס")
    {
        return "sofa".into();
    }
    if own_low.contains("dining") || own_he.contains("פינת אוכל") {
        return "dining_table".into();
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
    if !joined.contains("dining")
        && (h_m <= 0.58 || joined.contains("coffee"))
        && (joined.contains("table - round")
            || (joined.contains("round") && joined.contains("table"))
            || (cat_id == CAT_FURNITURE
                && h_m <= 0.48
                && (w - d).abs() <= 0.18
                && (0.55..=1.35).contains(&w)))
    {
        return "coffee_table_round".into();
    }
    if joined.contains("chair")
        || joined_he.contains("כסא")
        || joined_he.contains("כיסא")
        || (cat_id == CAT_FURNITURE
            && (0.42..=0.68).contains(&w)
            && (0.42..=0.68).contains(&d)
            && (0.70..=1.10).contains(&h_m))
    {
        return "chair".into();
    }
    if joined.contains("parallel ")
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
            } else if joined.contains("tank")
                || joined.contains("cistern")
                || joined.contains("rainwater")
                || joined.contains("water heater")
                || joined.contains("boiler")
                || joined.contains("5000l")
                || joined.contains("1000l")
                || joined.contains("pf_dud")
                || joined.contains("_dud")
                || joined
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|tok| tok == "dud")
                || joined_he.contains("מיכל")
                || joined_he.contains("מאגר")
                || joined_he.contains("דוד")
                || (w.max(d) >= 1.5 && h_m >= 1.2)
            {
                "tank".into()
            } else if joined.contains("toilet")
                || joined.contains("wc")
                || joined.contains("water closet")
                || joined.contains("asla")
                || joined_he.contains("אסל")
                || joined_he.contains("שירותים")
            {
                "toilet".into()
            } else if ((0.10..=0.38).contains(&h_m)
                && (0.35..=1.35).contains(&w.max(d))
                && (0.28..=0.78).contains(&w.min(d)))
                || (joined.contains("kohler") && h_m <= 0.42)
            {
                "kitchen_sink".into()
            } else if h_m >= 0.35 && w.max(d) <= 1.0 {
                "basin".into()
            } else {
                "equipment".into()
            }
        }
        CAT_CASEWORK => {
            if h_m >= 1.75 {
                "wardrobe".into()
            } else if joined.contains("vanity")
                || joined.contains("basin")
                || joined_he.contains("כיור")
            {
                "vanity_sink".into()
            } else if joined.contains("tv")
                || joined.contains("media")
                || joined_he.contains("מזנון")
            {
                "media_console".into()
            } else if joined.contains("kitchen")
                || joined_he.contains("מטבח")
                || joined.contains("counter")
            {
                "kitchen_counter".into()
            } else {
                "cabinet".into()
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
    walk_framed_blocks_in_ranges(data, &[(start_pos, data.len())], is_64bit, None)
}

fn read_framed_eid(data: &[u8], pre_off: usize, is_64bit: bool) -> u64 {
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
}

fn has_next_framed_block_at(data: &[u8], next_pre: usize, limit: usize, is_64bit: bool) -> bool {
    let id_sz = if is_64bit { 8 } else { 4 };
    let len_off = next_pre + id_sz + 4;
    if len_off + 4 > limit {
        return false;
    }
    let next_eid = read_framed_eid(data, next_pre, is_64bit);
    if next_eid == 0 || next_eid >= 100_000_000 {
        return false;
    }
    let next_rlen = u32::from_le_bytes([
        data[len_off],
        data[len_off + 1],
        data[len_off + 2],
        data[len_off + 3],
    ]) as usize;
    if !(12..=64_000_000).contains(&next_rlen) || len_off + 4 + next_rlen + 4 > limit {
        return false;
    }
    let tail_off = len_off + 4 + next_rlen;
    u32::from_le_bytes([
        data[tail_off],
        data[tail_off + 1],
        data[tail_off + 2],
        data[tail_off + 3],
    ]) as usize
        == next_rlen
}

/// Walk self-framed `[eid][hash][rlen][body][rlen]` blocks across multiple byte ranges.
fn walk_framed_blocks_in_ranges(
    data: &[u8],
    ranges: &[(usize, usize)],
    is_64bit: bool,
    known_eids: Option<&HashSet<u64>>,
) -> Vec<(u64, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    let id_sz = if is_64bit { 8 } else { 4 };
    let max_blocks = 1_200_000usize;
    for &(range_start, range_end) in ranges {
        let mut pos = range_start.min(data.len());
        let n = range_end.min(data.len());
        let mut synced = false;
        while pos + 12 <= n && out.len() < max_blocks {
            let rlen = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            if (12..=64_000_000).contains(&rlen) && pos + 4 + rlen + 4 <= n && pos >= id_sz + 4 {
                let tail = u32::from_le_bytes([
                    data[pos + 4 + rlen],
                    data[pos + 4 + rlen + 1],
                    data[pos + 4 + rlen + 2],
                    data[pos + 4 + rlen + 3],
                ]) as usize;
                if tail == rlen {
                    let pre_off = pos - (id_sz + 4);
                    let eid = read_framed_eid(data, pre_off, is_64bit);
                    if eid > 0 && eid < 100_000_000 {
                        let end = pos + 4 + rlen + 4;
                        let next_ok = has_next_framed_block_at(data, end, n, is_64bit);
                        let eid_known = known_eids.is_none_or(|s| s.contains(&eid));
                        let at_range_end = end + id_sz + 12 > n;
                        let accepted = if synced {
                            eid_known || at_range_end || next_ok
                        } else {
                            match known_eids {
                                Some(_) => eid_known && (next_ok || at_range_end),
                                None => next_ok || at_range_end,
                            }
                        };
                        if accepted {
                            out.push((eid, pre_off, pos + 4, pos + 4 + rlen, end));
                            pos = if next_ok { end + id_sz + 4 } else { end };
                            synced = next_ok;
                            continue;
                        }
                    }
                }
            }
            synced = false;
            pos += 1;
        }
        if out.len() >= max_blocks {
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
            | CAT_DIMENSIONS
            | CAT_TEXT_NOTES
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
        CAT_DIMENSIONS => Some(BimElementKind::Dimension),
        CAT_TEXT_NOTES => Some(BimElementKind::TextNote),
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
        CAT_DIMENSIONS => "OST_Dimensions",
        CAT_SPOT_ELEVATIONS => "OST_SpotElevations",
        CAT_VIEWS => "OST_Views",
        CAT_TEXT_NOTES => "OST_TextNotes",
        CAT_MATERIALS => "OST_Materials",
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

/// Extract exact closed room boundary polygon stored at a constant backward stride (174 bytes
/// in 64-bit records; auto-detected stride in 96..=200 bytes for 32-bit records) near the end of
/// a `CAT_ROOMS` Section 2 payload, falling back to B-Rep vertical face chaining.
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
    let low_lim = s2_body.len().saturating_sub(2400).max(64);
    let try_stride = |off: usize, target_plane_z: f64, stride: usize| -> Option<Vec<[f64; 2]>> {
        if off < 64 + stride * 2 {
            return None;
        }
        let x2 = read_f64_le(s2_body, off - stride);
        let y2 = read_f64_le(s2_body, off - stride + 8);
        let z2 = read_f64_le(s2_body, off - stride + 16);
        let x3 = read_f64_le(s2_body, off - stride * 2);
        let y3 = read_f64_le(s2_body, off - stride * 2 + 8);
        let z3 = read_f64_le(s2_body, off - stride * 2 + 16);
        if !(x2.is_finite()
            && y2.is_finite()
            && z2.is_finite()
            && x3.is_finite()
            && y3.is_finite()
            && z3.is_finite()
            && (ft_to_m(z2) - target_plane_z).abs() <= 0.10
            && (ft_to_m(z3) - target_plane_z).abs() <= 0.10)
        {
            return None;
        }
        let mut pts = Vec::new();
        let mut p = off;
        while p >= 64 && pts.len() < 128 {
            let px = read_f64_le(s2_body, p);
            let py = read_f64_le(s2_body, p + 8);
            let pz = read_f64_le(s2_body, p + 16);
            if !(px.is_finite() && py.is_finite() && pz.is_finite()) {
                break;
            }
            let pxm = ft_to_m(px) - ox;
            let pym = ft_to_m(py) - oy;
            let pzm = ft_to_m(pz);
            if (pzm - target_plane_z).abs() > 0.10
                || pxm < x0 - 0.30
                || pxm > x1 + 0.30
                || pym < y0 - 0.30
                || pym > y1 + 0.30
            {
                break;
            }
            let pt = [pxm, pym];
            if pts
                .last()
                .is_none_or(|prev: &[f64; 2]| (pt[0] - prev[0]).hypot(pt[1] - prev[1]) > 0.015)
            {
                pts.push(pt);
            }
            if p < stride {
                break;
            }
            p -= stride;
        }
        if pts.len() >= 2
            && (pts[0][0] - pts[pts.len() - 1][0]).hypot(pts[0][1] - pts[pts.len() - 1][1]) <= 0.02
        {
            pts.pop();
        }
        let cleaned = simplify_collinear_2d(pts);
        let area = poly_shoelace_area_abs(&cleaned);
        if cleaned.len() >= 3 && area >= 0.15 * bbox_area && area <= 1.08 * bbox_area {
            Some(cleaned)
        } else {
            None
        }
    };

    // Fast path: 64-bit fixed 174-byte backward stride (prefer top plane z1 before z0).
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
                if in_xy && (zm - target_plane_z).abs() <= 0.10 {
                    if let Some(poly) = try_stride(off, zm, 174) {
                        return Some(poly);
                    }
                }
            }
            if off == 0 {
                break;
            }
            off -= 1;
        }
    }

    // 32-bit fallback: auto-detect constant backward stride in 96..=200 bytes.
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
                if in_xy && (zm - target_plane_z).abs() <= 0.10 {
                    for stride in (96..=200).step_by(1) {
                        if stride == 174 {
                            continue;
                        }
                        if let Some(poly) = try_stride(off, zm, stride) {
                            return Some(poly);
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

    // Final B-Rep fallback: chain vertical planar face rays around the room volume.
    extract_slab_brep_loops_m(s2_body, bb_m, ox, oy).map(|(outer, _)| outer)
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
        .saturating_sub(131_072)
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
        let horiz_tangent = if px.is_finite() && py.is_finite() && pz.is_finite() {
            if ux.abs() < 0.02
                && uy.abs() < 0.02
                && (uz.abs() - 1.0).abs() < 1e-3
                && vz.abs() < 0.02
                && ((vx * vx + vy * vy) - 1.0).abs() < 1e-3
            {
                Some((vx, vy))
            } else if vx.abs() < 0.02
                && vy.abs() < 0.02
                && (vz.abs() - 1.0).abs() < 1e-3
                && uz.abs() < 0.02
                && ((ux * ux + uy * uy) - 1.0).abs() < 1e-3
            {
                Some((ux, uy))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((hx, hy)) = horiz_tangent {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            if xm >= x0 - 0.45 && xm <= x1 + 0.45 && ym >= y0 - 0.45 && ym <= y1 + 0.45 {
                let (tx, ty) = if hx < -1e-4 || (hx.abs() <= 1e-4 && hy < 0.0) {
                    (-hx, -hy)
                } else {
                    (hx, hy)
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

#[derive(Debug, Clone)]
struct StairBrepMetrics {
    riser_height_m: f64,
    tread_depth_m: f64,
    riser_count: u32,
    width_m: f64,
    start_xy: [f64; 2],
    end_xy: [f64; 2],
    base_z_m: f64,
    dir_xy: [f64; 2],
}

fn median_f64(mut vals: Vec<f64>) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = vals.len() / 2;
    Some(if vals.len() % 2 == 1 {
        vals[mid]
    } else {
        (vals[mid - 1] + vals[mid]) * 0.5
    })
}

/// Extract exact per-flight riser height, tread depth, step count, direction, and perpendicular
/// flight width from 72-byte horizontal planar B-Rep tread faces `(origin, u, v)` with `uz=vz=0`.
fn extract_stair_brep_metrics_m(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> Option<StairBrepMetrics> {
    if s2_body.len() < 120 {
        return None;
    }
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let mut faces: Vec<[f64; 3]> = Vec::new();
    let mut o = 0usize;
    let end_lim = s2_body.len().saturating_sub(72);
    while o <= end_lim && faces.len() < 512 {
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
            && uz.abs() < 1e-3
            && vz.abs() < 1e-3
            && ((ux * ux + uy * uy) - 1.0).abs() < 1e-3
            && ((vx * vx + vy * vy) - 1.0).abs() < 1e-3
            && (ux * vx + uy * vy).abs() < 1e-3
        {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            let zm = ft_to_m(pz);
            if xm >= x0 - 0.35
                && xm <= x1 + 0.35
                && ym >= y0 - 0.35
                && ym <= y1 + 0.35
                && zm >= z0 - 0.35
                && zm <= z1 + 0.35
            {
                let dup = faces
                    .iter()
                    .any(|f| (f[0] - xm).hypot(f[1] - ym) < 0.015 && (f[2] - zm).abs() < 0.008);
                if !dup {
                    faces.push([xm, ym, zm]);
                }
                o += 72;
                continue;
            }
        }
        o += 1;
    }
    if faces.len() < 3 {
        return None;
    }
    faces.sort_by(|a, b| a[2].partial_cmp(&b[2]).unwrap_or(std::cmp::Ordering::Equal));

    // Find longest monotonic `(dz, dxy)` step chain, tie-breaking toward higher finished tread Z.
    let mut best_chain: Vec<[f64; 3]> = Vec::new();
    for i in 0..faces.len() {
        let a = faces[i];
        for j in (i + 1)..faces.len() {
            let b = faces[j];
            let dz = b[2] - a[2];
            if dz < 0.12 {
                continue;
            }
            if dz > 0.23 {
                break;
            }
            let dxy = (b[0] - a[0]).hypot(b[1] - a[1]);
            if !(0.18..=0.48).contains(&dxy) {
                continue;
            }
            let dir_x = (b[0] - a[0]) / dxy;
            let dir_y = (b[1] - a[1]) / dxy;
            let mut chain = vec![a, b];
            let mut cur = b;
            for &cand in &faces[j + 1..] {
                let cdz = cand[2] - cur[2];
                if cdz < dz - 0.015 {
                    continue;
                }
                if cdz > dz + 0.015 {
                    continue;
                }
                let vx = cand[0] - cur[0];
                let vy = cand[1] - cur[1];
                let vlen = vx.hypot(vy);
                if (0.18..=0.48).contains(&vlen)
                    && ((vx * dir_x + vy * dir_y) / vlen) >= 0.85
                    && (vlen - dxy).abs() <= 0.06
                {
                    chain.push(cand);
                    cur = cand;
                }
            }
            let better = chain.len() > best_chain.len()
                || (chain.len() == best_chain.len()
                    && !best_chain.is_empty()
                    && chain[0][2] > best_chain[0][2] + 0.01);
            if better {
                best_chain = chain;
            }
        }
    }
    if best_chain.len() < 2 {
        // Allow tight 2-step connecting flights only with standard architectural step geometry.
        for i in 0..faces.len() {
            for j in (i + 1)..faces.len() {
                let dz = faces[j][2] - faces[i][2];
                let dxy = (faces[j][0] - faces[i][0]).hypot(faces[j][1] - faces[i][1]);
                if (0.14..=0.20).contains(&dz)
                    && (0.22..=0.36).contains(&dxy)
                    && (best_chain.is_empty() || faces[i][2] > best_chain[0][2] + 0.01)
                {
                    best_chain = vec![faces[i], faces[j]];
                }
            }
        }
    }
    if best_chain.len() < 2 {
        return None;
    }

    let dzs: Vec<f64> = best_chain.windows(2).map(|w| w[1][2] - w[0][2]).collect();
    let riser_h = median_f64(dzs)?.clamp(0.12, 0.23);
    let first = best_chain[0];
    let last = best_chain[best_chain.len() - 1];
    let tx = last[0] - first[0];
    let ty = last[1] - first[1];
    let tlen = tx.hypot(ty);
    if tlen < 0.25 {
        return None;
    }
    let dir_xy = [tx / tlen, ty / tlen];
    let dss: Vec<f64> = best_chain
        .windows(2)
        .map(|w| (w[1][0] - w[0][0]) * dir_xy[0] + (w[1][1] - w[0][1]) * dir_xy[1])
        .filter(|&d| (0.18..=0.48).contains(&d))
        .collect();
    let tread_d = median_f64(dss)?.clamp(0.20, 0.45);

    // Derive perpendicular flight width from bbox corners projected onto `(-dir_y, dir_x)`.
    let nx = -dir_xy[1];
    let ny = dir_xy[0];
    let corners = [[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
    let n_min = corners
        .iter()
        .map(|c| c[0] * nx + c[1] * ny)
        .fold(f64::INFINITY, f64::min);
    let n_max = corners
        .iter()
        .map(|c| c[0] * nx + c[1] * ny)
        .fold(f64::NEG_INFINITY, f64::max);
    let width_m = (n_max - n_min).clamp(0.75, 3.5);
    let n_mid = (n_min + n_max) * 0.5;

    let s0 = first[0] * dir_xy[0] + first[1] * dir_xy[1];
    let s1 = last[0] * dir_xy[0] + last[1] * dir_xy[1] + tread_d;
    let start_xy = [dir_xy[0] * s0 + nx * n_mid, dir_xy[1] * s0 + ny * n_mid];
    let end_xy = [dir_xy[0] * s1 + nx * n_mid, dir_xy[1] * s1 + ny * n_mid];
    let span_z = last[2] - first[2];
    let mut risers = ((span_z / riser_h).round() as u32) + 1;
    if z1 - last[2] >= 0.5 * riser_h && z1 - last[2] <= 1.6 * riser_h {
        risers += 1;
    }
    let base_z_m = (first[2] - riser_h).max(z0 - 0.15);

    Some(StairBrepMetrics {
        riser_height_m: riser_h,
        tread_depth_m: tread_d,
        riser_count: risers.clamp(2, 32),
        width_m,
        start_xy,
        end_xy,
        base_z_m,
        dir_xy,
    })
}

fn build_stepped_stair_grep(
    metrics: &StairBrepMetrics,
    width_m: f64,
    riser_h: f64,
    tread_d: f64,
) -> GRepGeometry {
    let mut out = GRepGeometry {
        material: "concrete".into(),
        ..Default::default()
    };
    let nx = -metrics.dir_xy[1] * width_m * 0.5;
    let ny = metrics.dir_xy[0] * width_m * 0.5;
    let steps = metrics.riser_count.clamp(2, 28) as usize;
    for i in 0..steps {
        let sx0 = metrics.start_xy[0] + metrics.dir_xy[0] * (i as f64) * tread_d;
        let sy0 = metrics.start_xy[1] + metrics.dir_xy[1] * (i as f64) * tread_d;
        let sx1 = sx0 + metrics.dir_xy[0] * tread_d;
        let sy1 = sy0 + metrics.dir_xy[1] * tread_d;
        let z_top = metrics.base_z_m + ((i + 1) as f64) * riser_h;
        let z_bot = (z_top - riser_h - 0.12).max(metrics.base_z_m);
        let poly = [
            [sx0 - nx, sy0 - ny],
            [sx1 - nx, sy1 - ny],
            [sx1 + nx, sy1 + ny],
            [sx0 + nx, sy0 + ny],
        ];
        let step_g = extrude_polygon_prism(&poly, z_bot, z_top, "concrete");
        let base = out.vertices.len() as u32;
        out.vertices.extend(step_g.vertices);
        for t in step_g.triangles {
            out.triangles.push([t[0] + base, t[1] + base, t[2] + base]);
        }
    }
    out
}

/// Extract ordered compound wall layers from a `WallType` body when consecutive positive layer
/// thickness doubles in `(0.005..=0.50 m)` sum cleanly to `total_thick_m` (±6 mm).
fn extract_compound_wall_layers(
    type_body: &[u8],
    total_thick_m: f64,
    is_64bit: bool,
    labels_by_eid: &BTreeMap<u64, Vec<String>>,
    global_graph: Option<&GlobalLabelGraph>,
) -> Option<Vec<CompoundLayer>> {
    if type_body.len() < 32 || total_thick_m < 0.05 {
        return None;
    }
    let lim = type_body.len().min(8192);
    let id_sz = if is_64bit { 8 } else { 4 };
    let mut cands: Vec<(usize, f64, Option<String>)> = Vec::new();
    let mut o = 0usize;
    while o + 8 + id_sz <= lim {
        let bits = u64::from_le_bytes([
            type_body[o],
            type_body[o + 1],
            type_body[o + 2],
            type_body[o + 3],
            type_body[o + 4],
            type_body[o + 5],
            type_body[o + 6],
            type_body[o + 7],
        ]);
        let exp = (bits >> 52) & 0x7FF;
        if (1014..=1026).contains(&exp) {
            let v_ft = f64::from_bits(bits);
            let vm = ft_to_m(v_ft);
            if (0.005..=0.50).contains(&vm) && (vm * 1000.0 - (vm * 1000.0).round()).abs() < 0.25 {
                let mut mat_name: Option<String> = None;
                for rel in [8usize, 12, 16] {
                    if o + rel + id_sz <= lim {
                        let ref_id = if is_64bit {
                            u64::from_le_bytes([
                                type_body[o + rel],
                                type_body[o + rel + 1],
                                type_body[o + rel + 2],
                                type_body[o + rel + 3],
                                type_body[o + rel + 4],
                                type_body[o + rel + 5],
                                type_body[o + rel + 6],
                                type_body[o + rel + 7],
                            ])
                        } else {
                            u32::from_le_bytes([
                                type_body[o + rel],
                                type_body[o + rel + 1],
                                type_body[o + rel + 2],
                                type_body[o + rel + 3],
                            ]) as u64
                        };
                        if let Some(g) = global_graph {
                            if g.cat_by_eid.get(&ref_id) == Some(&CAT_MATERIALS) {
                                mat_name = labels_by_eid
                                    .get(&ref_id)
                                    .or_else(|| g.labels_by_eid.get(&ref_id))
                                    .and_then(|v| v.first().cloned());
                                if mat_name.is_some() {
                                    break;
                                }
                            }
                        }
                    }
                }
                cands.push((o, (vm * 1000.0).round() / 1000.0, mat_name));
                o += 8;
                continue;
            }
        }
        o += 1;
    }
    if cands.len() < 2 {
        return None;
    }
    // Find a contiguous run (spacing <= 160 B) of 2..=8 layers whose sum matches `total_thick_m`.
    for i in 0..cands.len() {
        let mut sum = cands[i].1;
        let mut run = vec![&cands[i]];
        for j in (i + 1)..cands.len().min(i + 8) {
            if cands[j].0 - cands[j - 1].0 > 160 {
                break;
            }
            sum += cands[j].1;
            run.push(&cands[j]);
            if (sum - total_thick_m).abs() <= 0.006 {
                let core_idx = run
                    .iter()
                    .enumerate()
                    .max_by(|a, b| {
                        a.1 .1
                            .partial_cmp(&b.1 .1)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .map(|(idx, _)| idx)
                    .unwrap_or(0);
                let layers = run
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (_, tm, mat))| {
                        let is_core = idx == core_idx;
                        let mname = mat.clone().unwrap_or_else(|| {
                            if is_core {
                                "concrete".into()
                            } else {
                                "plaster".into()
                            }
                        });
                        CompoundLayer {
                            name: if is_core {
                                format!("Core ({:.0}mm)", tm * 1000.0)
                            } else {
                                format!("Finish ({:.0}mm)", tm * 1000.0)
                            },
                            material: mname,
                            thickness_m: *tm,
                            is_core,
                            function: if is_core { "structure" } else { "finish" }.into(),
                        }
                    })
                    .collect();
                return Some(layers);
            }
            if sum > total_thick_m + 0.01 {
                break;
            }
        }
    }
    None
}

/// Extract inclined planar face geometry for pitched roofs when `dz > 0.45 m`.
fn extract_pitched_roof_grep(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
) -> Option<GRepGeometry> {
    if s2_body.len() < 144 {
        return None;
    }
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let mut sloped_pts: Vec<[f64; 3]> = Vec::new();
    let mut o = 0usize;
    let end_lim = s2_body.len().saturating_sub(72);
    while o <= end_lim && sloped_pts.len() < 256 {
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
            && ((ux * ux + uy * uy + uz * uz) - 1.0).abs() < 1e-3
            && ((vx * vx + vy * vy + vz * vz) - 1.0).abs() < 1e-3
            && (ux * vx + uy * vy + uz * vz).abs() < 1e-3
        {
            let nz = ux * vy - uy * vx;
            if nz.abs() > 0.05 && nz.abs() < 0.995 {
                let xm = ft_to_m(px) - ox;
                let ym = ft_to_m(py) - oy;
                let zm = ft_to_m(pz);
                if xm >= x0 - 0.35
                    && xm <= x1 + 0.35
                    && ym >= y0 - 0.35
                    && ym <= y1 + 0.35
                    && zm >= z0 - 0.35
                    && zm <= z1 + 0.35
                {
                    sloped_pts.push([xm, ym, zm]);
                    o += 72;
                    continue;
                }
            }
        }
        o += 1;
    }
    if sloped_pts.len() < 2 {
        return None;
    }
    // Build a pitched prism spanning the sloped roof height from eave `z0` to ridge `z1`.
    let poly = [[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
    let ridge_z = sloped_pts
        .iter()
        .map(|p| p[2])
        .fold(z0, f64::max)
        .clamp(z0 + 0.35, z1);
    let eave_z = z0;
    let dx = x1 - x0;
    let dy = y1 - y0;
    let vertices = if dx >= dy {
        let my = (y0 + y1) * 0.5;
        vec![
            [poly[0][0], poly[0][1], eave_z],
            [poly[1][0], poly[1][1], eave_z],
            [poly[2][0], poly[2][1], eave_z],
            [poly[3][0], poly[3][1], eave_z],
            [x0, my, ridge_z],
            [x1, my, ridge_z],
        ]
    } else {
        let mx = (x0 + x1) * 0.5;
        vec![
            [poly[0][0], poly[0][1], eave_z],
            [poly[1][0], poly[1][1], eave_z],
            [poly[2][0], poly[2][1], eave_z],
            [poly[3][0], poly[3][1], eave_z],
            [mx, y0, ridge_z],
            [mx, y1, ridge_z],
        ]
    };
    let triangles = if dx >= dy {
        vec![
            [0, 1, 5],
            [0, 5, 4],
            [2, 3, 4],
            [2, 4, 5],
            [3, 0, 4],
            [1, 2, 5],
            [0, 2, 1],
            [0, 3, 2],
        ]
    } else {
        vec![
            [0, 1, 4],
            [1, 2, 5],
            [1, 5, 4],
            [2, 3, 5],
            [3, 0, 4],
            [3, 4, 5],
            [0, 2, 1],
            [0, 3, 2],
        ]
    };
    Some(GRepGeometry {
        vertices,
        triangles,
        material: "roof".into(),
        void_boxes: Vec::new(),
    })
}

fn resolve_wardrobe_rotation_rad(
    fallback_rot_rad: f64,
    center_xy: [f64; 2],
    facing_xy: Option<[f64; 2]>,
    insert_xy: Option<[f64; 2]>,
) -> f64 {
    let Some(fv) = facing_xy else {
        // Without a binary facing vector, flip the default 0° orientation so local -Y
        // (nimer-geom wardrobe doors) points toward +Y instead of into a -Y wall.
        return fallback_rot_rad + std::f64::consts::PI;
    };
    let flen = fv[0].hypot(fv[1]);
    if flen < 1e-6 {
        return fallback_rot_rad + std::f64::consts::PI;
    }
    let mut fx = fv[0] / flen;
    let mut fy = fv[1] / flen;
    // In placed casework records, the 12-double transform has det=+1 even when
    // flipped; the family origin (insert_xy) lies on the door side relative to center.
    if let Some(ins) = insert_xy {
        let dot = (ins[0] - center_xy[0]) * fx + (ins[1] - center_xy[1]) * fy;
        if dot < -0.05 {
            fx = -fx;
            fy = -fy;
        }
    }
    // nimer-geom puts wardrobe doors at local -Y; rotating (0, -1) by rot gives (sin rot, -cos rot).
    fx.atan2(-fy)
}

fn resolve_bed_dims_and_rotation_rad(
    w: f64,
    d: f64,
    fallback_rot_rad: f64,
    center_xy: [f64; 2],
    facing_xy: Option<[f64; 2]>,
    insert_xy: Option<[f64; 2]>,
) -> (f64, f64, f64, bool) {
    let Some(fv) = facing_xy else {
        if d > w * 1.25 {
            return (d, w, fallback_rot_rad + std::f64::consts::FRAC_PI_2, true);
        }
        return (w, d, fallback_rot_rad, false);
    };
    let flen = fv[0].hypot(fv[1]);
    if flen < 1e-6 {
        return (w, d, fallback_rot_rad, false);
    }
    let mut fx = fv[0] / flen;
    let mut fy = fv[1] / flen;
    // In placed bed records, facing_xy lies along the bed length axis while the family
    // origin (insert_xy) is shifted toward the headboard end; foot points away from insert_xy.
    if let Some(ins) = insert_xy {
        let dot = (ins[0] - center_xy[0]) * fx + (ins[1] - center_xy[1]) * fy;
        if dot > 0.05 {
            fx = -fx;
            fy = -fy;
        }
    }
    // nimer-geom expects bed length along local X (width_m), headboard at -X, foot at +X.
    (d, w, fy.atan2(fx), true)
}

#[derive(Clone, Copy)]
enum PlumbingClampKind {
    Wc,
    Basin,
    Bath,
}

#[allow(clippy::too_many_arguments)]
fn normalize_plumbing_fixture_pose(
    kind: PlumbingClampKind,
    is_plumbing_cat: bool,
    center_xy: [f64; 2],
    bb_xy: [f64; 4],
    w: f64,
    d: f64,
    rot_rad: f64,
    hand_xy: Option<[f64; 2]>,
    facing_xy: Option<[f64; 2]>,
    insert_xy: Option<[f64; 2]>,
) -> Option<(f64, f64, f64, f64, f64, bool)> {
    if !is_plumbing_cat {
        return None;
    }
    let (mut ncx, mut ncy) = (center_xy[0], center_xy[1]);
    let (mut nw, mut nd, mut nrot) = (w, d, rot_rad);
    let mut adjusted = false;

    let front_dir = facing_xy.and_then(|fv| {
        let flen = fv[0].hypot(fv[1]);
        if flen < 1e-6 {
            return None;
        }
        let mut fx = fv[0] / flen;
        let mut fy = fv[1] / flen;
        if let Some(ins) = insert_xy {
            // For wall-backed plumbing families, insert_xy sits on the back wall,
            // so (center - insert_xy) points into the room.
            let dot = (center_xy[0] - ins[0]) * fx + (center_xy[1] - ins[1]) * fy;
            if dot < -0.05 {
                fx = -fx;
                fy = -fy;
            }
        }
        Some([fx, fy])
    });

    let anchor_depth =
        |cx: &mut f64, cy: &mut f64, target_d: f64, fdir: [f64; 2], ins: [f64; 2]| {
            let proj = (ins[0] - center_xy[0]) * fdir[0] + (ins[1] - center_xy[1]) * fdir[1];
            if proj.abs() >= 0.05 {
                // Keep the component along the perpendicular axis unchanged; shift along fdir
                // so the back edge sits at ins.
                let shift = proj + target_d * 0.5;
                *cx += fdir[0] * shift;
                *cy += fdir[1] * shift;
            }
        };

    let anchor_width =
        |cx: &mut f64, cy: &mut f64, target_w: f64, hdir: [f64; 2], ins: [f64; 2], bb: [f64; 4]| {
            let hlen = hdir[0].hypot(hdir[1]);
            if hlen < 1e-6 {
                return;
            }
            let hx = hdir[0] / hlen;
            let hy = hdir[1] / hlen;
            let min_p = if hx.abs() >= hy.abs() {
                bb[0].min(bb[2]) * hx.signum()
            } else {
                bb[1].min(bb[3]) * hy.signum()
            };
            let max_p = if hx.abs() >= hy.abs() {
                bb[0].max(bb[2]) * hx.signum()
            } else {
                bb[1].max(bb[3]) * hy.signum()
            };
            let (lo, hi) = if min_p <= max_p {
                (min_p, max_p)
            } else {
                (max_p, min_p)
            };
            let c_p = center_xy[0] * hx + center_xy[1] * hy;
            let ins_p = ins[0] * hx + ins[1] * hy;
            let half = target_w * 0.5;
            if hi - lo > target_w {
                let target_p = ins_p.clamp(lo + half, hi - half);
                let delta = target_p - c_p;
                *cx += hx * delta;
                *cy += hy * delta;
            }
        };

    match kind {
        PlumbingClampKind::Wc => {
            if let Some(fdir) = front_dir {
                // nimer-geom puts WC cistern at local -Y and bowl at +Y; rotating (0, +1) gives (-sin rot, cos rot).
                nrot = (-fdir[0]).atan2(fdir[1]);
            }
            if nw.max(nd) > 0.85 {
                if let (Some(fdir), Some(ins)) = (front_dir, insert_xy) {
                    nw = 0.40;
                    nd = 0.66;
                    anchor_depth(&mut ncx, &mut ncy, nd, fdir, ins);
                    if let Some(hv) = hand_xy {
                        anchor_width(&mut ncx, &mut ncy, nw, hv, ins, bb_xy);
                    }
                } else if nw >= nd {
                    nw = 0.66;
                    nd = 0.40;
                } else {
                    nw = 0.40;
                    nd = 0.66;
                }
                adjusted = true;
            }
        }
        PlumbingClampKind::Basin => {
            // Accessibility clearance boxes in plumbing families inflate basin depth to ~1.25 m
            // (and sometimes width to 1.5-2.7 m). Clamp to standard basin proportions and anchor at wall origin.
            if nd > 0.85 {
                nd = 0.50;
                let was_wide = nw > 1.15;
                if was_wide {
                    nw = 0.65;
                }
                if let (Some(fdir), Some(ins)) = (front_dir, insert_xy) {
                    anchor_depth(&mut ncx, &mut ncy, nd, fdir, ins);
                    if was_wide {
                        if let Some(hv) = hand_xy {
                            anchor_width(&mut ncx, &mut ncy, nw, hv, ins, bb_xy);
                        }
                    }
                }
                adjusted = true;
            }
        }
        PlumbingClampKind::Bath => {
            // Accessibility clearance boxes inflate built-in bath depth from 0.70-0.80 m to ~1.45 m.
            if nd > 1.15 && (nw >= 1.20 || nd >= 1.35) {
                nd = 0.75;
                let was_wide = nw > 2.00;
                if was_wide {
                    nw = 1.70;
                }
                if let (Some(fdir), Some(ins)) = (front_dir, insert_xy) {
                    anchor_depth(&mut ncx, &mut ncy, nd, fdir, ins);
                    if was_wide {
                        if let Some(hv) = hand_xy {
                            anchor_width(&mut ncx, &mut ncy, nw, hv, ins, bb_xy);
                        }
                    }
                }
                adjusted = true;
            }
        }
    }
    if adjusted || (nrot - rot_rad).abs() > 1e-9 {
        Some((ncx, ncy, nw, nd, nrot, adjusted))
    } else {
        None
    }
}

fn extract_oriented_fixture_span_m(
    s2_body: &[u8],
    bb_m: [f64; 6],
    ox: f64,
    oy: f64,
    hand_xy: [f64; 2],
) -> Option<(f64, f64)> {
    let hlen = hand_xy[0].hypot(hand_xy[1]);
    if hlen < 1e-4 {
        return None;
    }
    let ux = hand_xy[0] / hlen;
    let uy = hand_xy[1] / hlen;
    let nx = -uy;
    let ny = ux;
    let [x0, y0, z0, x1, y1, z1] = bb_m;
    let mut u_min = f64::INFINITY;
    let mut u_max = f64::NEG_INFINITY;
    let mut n_min = f64::INFINITY;
    let mut n_max = f64::NEG_INFINITY;
    let mut hits = 0usize;
    let mut o = 128usize.min(s2_body.len());
    while o + 24 <= s2_body.len() && hits < 256 {
        let px = read_f64_le(s2_body, o);
        let py = read_f64_le(s2_body, o + 8);
        let pz = read_f64_le(s2_body, o + 16);
        if px.is_finite() && py.is_finite() && pz.is_finite() {
            let xm = ft_to_m(px) - ox;
            let ym = ft_to_m(py) - oy;
            let zm = ft_to_m(pz);
            if xm >= x0 - 0.15
                && xm <= x1 + 0.15
                && ym >= y0 - 0.15
                && ym <= y1 + 0.15
                && zm >= z0 - 0.15
                && zm <= z1 + 0.15
            {
                let su = xm * ux + ym * uy;
                let sn = xm * nx + ym * ny;
                u_min = u_min.min(su);
                u_max = u_max.max(su);
                n_min = n_min.min(sn);
                n_max = n_max.max(sn);
                hits += 1;
                o += 24;
                continue;
            }
        }
        o += 4;
    }
    if hits >= 4 && (u_max - u_min) >= 0.08 && (n_max - n_min) >= 0.08 {
        Some((
            (u_max - u_min).clamp(0.08, 12.0),
            (n_max - n_min).clamp(0.08, 12.0),
        ))
    } else {
        None
    }
}

fn resolve_annotation_storey(
    view_name: Option<&str>,
    z_m: Option<f64>,
    storey_elevs: &[(String, f64)],
    storey_names_by_id: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(vn) = view_name {
        let low = vn.to_ascii_lowercase();
        if let Some((sid, _)) = storey_elevs.iter().find(|(sid, _)| {
            let sn = storey_names_by_id.get(sid).map(|s| s.trim()).unwrap_or("");
            if sn.is_empty() {
                return false;
            }
            let sn_low = sn.to_ascii_lowercase();
            vn.contains(sn) || low.contains(&sn_low)
        }) {
            return Some(sid.clone());
        }
        if vn.contains("קרקע") || low.contains("ground") {
            if let Some((sid, _)) = storey_elevs.iter().min_by(|a, b| {
                a.1.abs()
                    .partial_cmp(&b.1.abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            }) {
                return Some(sid.clone());
            }
        }
    }
    if let Some(zm) = z_m {
        if let Some((sid, elev)) = storey_elevs.iter().min_by(|a, b| {
            (a.1 - zm)
                .abs()
                .partial_cmp(&(b.1 - zm).abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            if (elev - zm).abs() <= 0.45 {
                return Some(sid.clone());
            }
        }
    }
    None
}

/// Extract associative plan dimension chains from `CAT_DIMENSIONS` (`-2_000_260`) Section-2 bodies:
/// `[count: u32][count * <3d> witness_pts_ft]` followed by an optional line-anchor `<3d>` point.
#[allow(clippy::too_many_arguments)]
fn extract_dimension_chain_m(
    eid: u64,
    partition_id: u32,
    s2: &[u8],
    ox: f64,
    oy: f64,
    median_xy: Option<(f64, f64)>,
    view_name: Option<&str>,
    storey_elevs: &[(String, f64)],
    storey_names_by_id: &BTreeMap<String, String>,
) -> Option<CanonicalDimension> {
    if s2.len() < 72 {
        return None;
    }
    let valid_coord = |v: f64| -> bool {
        if !v.is_finite() || v.abs() > 50_000.0 {
            return false;
        }
        if v.abs() < 1e-8 {
            return true;
        }
        let exp = (v.to_bits() >> 52) & 0x7FF;
        (975..=1042).contains(&exp)
    };
    let try_at = |off: usize| -> Option<(usize, Vec<[f64; 3]>)> {
        if off + 4 > s2.len() {
            return None;
        }
        let cnt = u32::from_le_bytes([s2[off], s2[off + 1], s2[off + 2], s2[off + 3]]) as usize;
        if !(2..=64).contains(&cnt) || off + 4 + cnt * 24 > s2.len() {
            return None;
        }
        let mut pts = Vec::with_capacity(cnt);
        let mut min_z = f64::INFINITY;
        let mut max_z = f64::NEG_INFINITY;
        for k in 0..cnt {
            let p = off + 4 + k * 24;
            let xf = read_f64_le(s2, p);
            let yf = read_f64_le(s2, p + 8);
            let zf = read_f64_le(s2, p + 16);
            if !(valid_coord(xf) && valid_coord(yf) && valid_coord(zf)) {
                return None;
            }
            let xm_raw = ft_to_m(xf);
            let ym_raw = ft_to_m(yf);
            if let Some((mx, my)) = median_xy {
                if (xm_raw - mx).hypot(ym_raw - my) > 500.0 {
                    return None;
                }
            }
            let zm = ft_to_m(zf);
            min_z = min_z.min(zm);
            max_z = max_z.max(zm);
            pts.push([xm_raw - ox, ym_raw - oy, zm]);
        }
        // Keep horizontal plan dimensions (allow window-sill witness spread on named plan views).
        let max_z_spread = if view_name.is_some() { 2.80 } else { 0.15 };
        if max_z - min_z > max_z_spread {
            return None;
        }
        Some((off + 4 + cnt * 24, pts))
    };

    let (pts_end, pts) = try_at(105).or_else(|| {
        let lim = 180usize.min(s2.len().saturating_sub(52));
        for off in 48..=lim {
            if off == 105 {
                continue;
            }
            if let Some(hit) = try_at(off) {
                return Some(hit);
            }
        }
        None
    })?;

    let mut zs_sorted: Vec<f64> = pts.iter().map(|p| p[2]).collect();
    zs_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let z_plane = zs_sorted[zs_sorted.len() / 2];
    let mut xs: Vec<f64> = pts.iter().map(|p| p[0]).collect();
    let mut ys: Vec<f64> = pts.iter().map(|p| p[1]).collect();
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    ys.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_x = xs[0];
    let max_x = xs[xs.len() - 1];
    let min_y = ys[0];
    let max_y = ys[ys.len() - 1];
    let span_x = max_x - min_x;
    let span_y = max_y - min_y;
    // Locate dimension-line segment midpoints immediately after the witness array
    // (first point at pts_end + ~28 B, subsequent points at ~148-150 B stride). Stop as soon as
    // stride exceeds 190 B or a candidate leaves the collinear line (> 3 cm perpendicular).
    let mut anchor_pts: Vec<[f64; 2]> = Vec::new();
    let mut last_anchor_off: Option<usize> = None;
    let first_scan_end = (pts_end + 120).min(s2.len().saturating_sub(24));
    let full_scan_end = (pts_end + pts.len() * 180 + 120).min(s2.len().saturating_sub(24));
    let mut ao = pts_end;
    while ao <= full_scan_end && anchor_pts.len() < pts.len().saturating_sub(1).max(1) {
        if let Some(prev_ao) = last_anchor_off {
            if ao > prev_ao + 190 {
                break;
            }
        } else if ao > first_scan_end {
            break;
        }
        let ax = read_f64_le(s2, ao);
        let ay = read_f64_le(s2, ao + 8);
        let az = read_f64_le(s2, ao + 16);
        if valid_coord(ax) && valid_coord(ay) && valid_coord(az) {
            let amx = ft_to_m(ax) - ox;
            let amy = ft_to_m(ay) - oy;
            let amz = ft_to_m(az);
            if (amz - z_plane).abs() <= 0.15
                && (amx.abs() > 1e-4 || amy.abs() > 1e-4)
                && amx >= min_x - 25.0
                && amx <= max_x + 25.0
                && amy >= min_y - 25.0
                && amy <= max_y + 25.0
            {
                let on_line = if anchor_pts.len() >= 2 {
                    let p0 = anchor_pts[0];
                    let p1 = anchor_pts[anchor_pts.len() - 1];
                    let lx = p1[0] - p0[0];
                    let ly = p1[1] - p0[1];
                    let ll = lx.hypot(ly);
                    if ll >= 0.04 {
                        ((amx - p0[0]) * (-ly) + (amy - p0[1]) * lx).abs() / ll <= 0.03
                    } else {
                        true
                    }
                } else {
                    true
                };
                if on_line
                    && anchor_pts
                        .iter()
                        .all(|p| (p[0] - amx).hypot(p[1] - amy) >= 0.04)
                {
                    anchor_pts.push([amx, amy]);
                    last_anchor_off = Some(ao);
                    ao += 120;
                    continue;
                } else if !on_line {
                    break;
                }
            }
        }
        ao += 1;
    }
    let line_anchor_xy = anchor_pts
        .first()
        .copied()
        .unwrap_or([(min_x + max_x) * 0.5, (min_y + max_y) * 0.5]);

    let dx_end = pts[pts.len() - 1][0] - pts[0][0];
    let dy_end = pts[pts.len() - 1][1] - pts[0][1];
    let end_len = dx_end.hypot(dy_end);
    // Snap only near-exact orthogonal lines (< 0.23 deg) so genuinely angled facades (~1.4 deg)
    // stay aligned with their walls instead of drifting across long spans.
    let snap_dir = |dx: f64, dy: f64, len: f64| -> [f64; 2] {
        if (dy / len).abs() < 0.004 {
            [if dx >= 0.0 { 1.0 } else { -1.0 }, 0.0]
        } else if (dx / len).abs() < 0.004 {
            [0.0, if dy >= 0.0 { 1.0 } else { -1.0 }]
        } else {
            [dx / len, dy / len]
        }
    };
    let dir_xy = if anchor_pts.len() >= 2 {
        let adx = anchor_pts[anchor_pts.len() - 1][0] - anchor_pts[0][0];
        let ady = anchor_pts[anchor_pts.len() - 1][1] - anchor_pts[0][1];
        let alen = adx.hypot(ady);
        if alen >= 0.05 {
            let candidate = snap_dir(adx, ady, alen);
            if candidate[0] < 0.0 || (candidate[0] == 0.0 && candidate[1] < 0.0) {
                [-candidate[0], -candidate[1]]
            } else {
                candidate
            }
        } else if end_len >= 0.08 {
            snap_dir(dx_end, dy_end, end_len)
        } else {
            return None;
        }
    } else if end_len >= 0.08 {
        if (dy_end / end_len).abs() < 0.14 {
            [1.0, 0.0]
        } else if (dx_end / end_len).abs() < 0.14 {
            [0.0, 1.0]
        } else {
            [dx_end / end_len, dy_end / end_len]
        }
    } else if span_x >= span_y && span_x >= 0.08 {
        [1.0, 0.0]
    } else if span_y >= 0.08 {
        [0.0, 1.0]
    } else {
        return None;
    };

    let nx = -dir_xy[1];
    let ny = dir_xy[0];
    let anchor_n = line_anchor_xy[0] * nx + line_anchor_xy[1] * ny;

    // Project witness points onto `dir_xy`, sort, and deduplicate stations < 1 cm apart.
    let mut stations: Vec<(f64, [f64; 2])> = pts
        .iter()
        .map(|p| (p[0] * dir_xy[0] + p[1] * dir_xy[1], [p[0], p[1]]))
        .collect();
    stations.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut uniq: Vec<(f64, [f64; 2])> = Vec::with_capacity(stations.len());
    for st in stations {
        if uniq.last().is_none_or(|prev| (st.0 - prev.0) >= 0.01) {
            uniq.push(st);
        }
    }
    if uniq.len() < 2 {
        return None;
    }
    let total_span = uniq[uniq.len() - 1].0 - uniq[0].0;
    if total_span < 0.08 || total_span > 120.0 {
        return None;
    }

    let mut segments = Vec::with_capacity(uniq.len() - 1);
    for w in uniq.windows(2) {
        let s0 = w[0].0;
        let s1 = w[1].0;
        let val = ((s1 - s0) * 10000.0).round() / 10000.0;
        let p0 = [
            dir_xy[0] * s0 + nx * anchor_n,
            dir_xy[1] * s0 + ny * anchor_n,
        ];
        let p1 = [
            dir_xy[0] * s1 + nx * anchor_n,
            dir_xy[1] * s1 + ny * anchor_n,
        ];
        segments.push(CanonicalDimensionSegment {
            value_m: val,
            start_xy: p0,
            end_xy: p1,
            mid_xy: [(p0[0] + p1[0]) * 0.5, (p0[1] + p1[1]) * 0.5],
            text_override: None,
            witness_start_xy: Some(w[0].1),
            witness_end_xy: Some(w[1].1),
        });
    }

    let storey_id =
        resolve_annotation_storey(view_name, Some(z_plane), storey_elevs, storey_names_by_id);
    Some(CanonicalDimension {
        id: format!("dim-{partition_id}-{eid}"),
        storey_id,
        elevation_m: (z_plane * 1000.0).round() / 1000.0,
        dir_xy,
        line_anchor_xy,
        witnesses_xy: uniq.into_iter().map(|(_, p)| p).collect(),
        segments,
        view_name: view_name.map(|s| s.to_string()),
    })
}

/// Extract short 1-to-12-character UTF-16LE grid bubble labels (`"A".."F"`, `"1".."10"`, Hebrew).
/// Prefers labels repeated in the leading Section 2 header fields over single occurrences.
fn extract_grid_bubble_label(s2: &[u8]) -> Option<String> {
    let lim = s2.len().min(320);
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut o = 0usize;
    while o + 6 <= lim {
        let slen = u32::from_le_bytes([s2[o], s2[o + 1], s2[o + 2], s2[o + 3]]) as usize;
        if (1..=12).contains(&slen) && o + 4 + slen * 2 <= s2.len() {
            let slice = &s2[o + 4..o + 4 + slen * 2];
            let mut ok = true;
            let mut has_alnum = false;
            let mut units = Vec::with_capacity(slen);
            for c in slice.chunks_exact(2) {
                let u = u16::from_le_bytes([c[0], c[1]]);
                let is_ok = matches!(
                    u,
                    0x0020 | 0x0022 | 0x0027 | 0x002D..=0x0039 | 0x0041..=0x005A | 0x0061..=0x007A
                ) || (0x05D0..=0x05EA).contains(&u);
                if !is_ok {
                    ok = false;
                    break;
                }
                if matches!(u, 0x0030..=0x0039 | 0x0041..=0x005A | 0x0061..=0x007A)
                    || (0x05D0..=0x05EA).contains(&u)
                {
                    has_alnum = true;
                }
                units.push(u);
            }
            if ok && has_alnum {
                if let Ok(s) = String::from_utf16(&units) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !is_datum_head_label(trimmed) {
                        if let Some((_, cnt)) = counts.iter_mut().find(|(prev, _)| prev == trimmed)
                        {
                            *cnt += 1;
                        } else {
                            counts.push((trimmed.to_string(), 1));
                        }
                        o += 4 + slen * 2;
                        continue;
                    }
                }
            }
        }
        o += 1;
    }
    counts
        .iter()
        .find(|(_, c)| *c >= 2)
        .or_else(|| counts.first())
        .map(|(s, _)| s.clone())
}

/// Extract a parametric 2D line `(origin_ft: [f64; 3], dir: [f64; 3])` and optional `[u0, u1]`
/// extent stored in `CAT_GRIDS` Section 2 records (`[u0, z0, u1, z1]` + tag `0x01|0x02` + origin + dir).
fn extract_grid_parametric_line_m(
    s2: &[u8],
    ox: f64,
    oy: f64,
    median_xy: Option<(f64, f64)>,
) -> Option<([f64; 2], [f64; 2])> {
    let start = 64usize.min(s2.len());
    let lim = s2.len().min(2048).saturating_sub(48);
    let ok_coord = |v: f64| -> bool {
        v.is_finite()
            && v.abs() < 50_000.0
            && (v.abs() < 1e-8 || (975..=1042).contains(&((v.to_bits() >> 52) & 0x7FF)))
    };
    let mut o = start;
    while o <= lim {
        let ox_f = read_f64_le(s2, o);
        let oy_f = read_f64_le(s2, o + 8);
        let oz_f = read_f64_le(s2, o + 16);
        let dx = read_f64_le(s2, o + 24);
        let dy = read_f64_le(s2, o + 32);
        let dz = read_f64_le(s2, o + 40);
        if ok_coord(ox_f)
            && ok_coord(oy_f)
            && oz_f.is_finite()
            && oz_f.abs() < 5_000.0
            && dx.is_finite()
            && dy.is_finite()
            && dz.is_finite()
            && ((dx * dx + dy * dy) - 1.0).abs() < 1e-4
            && dz.abs() < 1e-4
        {
            let mut u_span: Option<(f64, f64)> = None;
            if o >= 33 && matches!(s2[o - 1], 1 | 2) {
                let u0_ft = read_f64_le(s2, o - 33);
                let u1_ft = read_f64_le(s2, o - 17);
                if u0_ft.is_finite()
                    && u1_ft.is_finite()
                    && u0_ft.abs() < 50_000.0
                    && u1_ft.abs() < 50_000.0
                    && (u1_ft - u0_ft) >= 3.28
                {
                    u_span = Some((u0_ft, u1_ft));
                }
            }
            let (p0_raw, p1_raw) = if let Some((u0_ft, u1_ft)) = u_span {
                (
                    [ft_to_m(ox_f + u0_ft * dx), ft_to_m(oy_f + u0_ft * dy)],
                    [ft_to_m(ox_f + u1_ft * dx), ft_to_m(oy_f + u1_ft * dy)],
                )
            } else {
                let omx = ft_to_m(ox_f);
                let omy = ft_to_m(oy_f);
                let span = 50.0;
                (
                    [omx - span * dx, omy - span * dy],
                    [omx + span * dx, omy + span * dy],
                )
            };
            let near = median_xy.is_none_or(|(mx, my)| {
                let sx = p1_raw[0] - p0_raw[0];
                let sy = p1_raw[1] - p0_raw[1];
                let slen_sq = sx * sx + sy * sy;
                let t = if slen_sq > 1e-9 {
                    (((mx - p0_raw[0]) * sx + (my - p0_raw[1]) * sy) / slen_sq).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let px = p0_raw[0] + t * sx;
                let py = p0_raw[1] + t * sy;
                (mx - px).hypot(my - py) <= 500.0
            });
            if near {
                return Some((
                    [p0_raw[0] - ox, p0_raw[1] - oy],
                    [p1_raw[0] - ox, p1_raw[1] - oy],
                ));
            }
        }
        o += 1;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn extract_grid_line_m(
    eid: u64,
    partition_id: u32,
    bbox_m: Option<[f64; 6]>,
    s2: &[u8],
    ox: f64,
    oy: f64,
    median_xy: Option<(f64, f64)>,
    own_lbls: Option<&Vec<String>>,
) -> Option<CanonicalGrid> {
    let (start_xy, end_xy) =
        if let Some(pair) = extract_grid_parametric_line_m(s2, ox, oy, median_xy) {
            pair
        } else {
            let mut pts: Vec<[f64; 2]> = Vec::new();
            let lim = s2.len().min(4096).saturating_sub(24);
            let mut o = 0usize;
            while o <= lim && pts.len() < 16 {
                let xf = read_f64_le(s2, o);
                let yf = read_f64_le(s2, o + 8);
                let zf = read_f64_le(s2, o + 16);
                // Reject all-zero padding triples so zero bytes never synthesize a fake origin ray.
                let is_zero_pad = xf.abs() < 1e-8 && yf.abs() < 1e-8 && zf.abs() < 1e-8;
                if !is_zero_pad
                    && xf.is_finite()
                    && yf.is_finite()
                    && zf.is_finite()
                    && xf.abs() < 50_000.0
                    && yf.abs() < 50_000.0
                {
                    let ex = (xf.to_bits() >> 52) & 0x7FF;
                    let ey = (yf.to_bits() >> 52) & 0x7FF;
                    if (xf.abs() < 1e-8 || (975..=1042).contains(&ex))
                        && (yf.abs() < 1e-8 || (975..=1042).contains(&ey))
                    {
                        let xm_raw = ft_to_m(xf);
                        let ym_raw = ft_to_m(yf);
                        let near = median_xy
                            .is_none_or(|(mx, my)| (xm_raw - mx).hypot(ym_raw - my) <= 500.0);
                        if near {
                            let p = [xm_raw - ox, ym_raw - oy];
                            if pts
                                .iter()
                                .all(|prev| (prev[0] - p[0]).hypot(prev[1] - p[1]) > 0.25)
                            {
                                pts.push(p);
                            }
                            o += 24;
                            continue;
                        }
                    }
                }
                o += 4;
            }
            if pts.len() >= 2 {
                let mut best_pair = (pts[0], pts[1], 0.0f64);
                for i in 0..pts.len() {
                    for j in (i + 1)..pts.len() {
                        let d = (pts[j][0] - pts[i][0]).hypot(pts[j][1] - pts[i][1]);
                        if d > best_pair.2 {
                            best_pair = (pts[i], pts[j], d);
                        }
                    }
                }
                if best_pair.2 < 1.0 {
                    return None;
                }
                (best_pair.0, best_pair.1)
            } else {
                let bb = bbox_m?;
                let x0 = bb[0] - ox;
                let y0 = bb[1] - oy;
                let x1 = bb[3] - ox;
                let y1 = bb[4] - oy;
                if (x1 - x0).hypot(y1 - y0) < 1.0 {
                    return None;
                }
                if (x1 - x0) >= (y1 - y0) {
                    ([x0, (y0 + y1) * 0.5], [x1, (y0 + y1) * 0.5])
                } else {
                    ([(x0 + x1) * 0.5, y0], [(x0 + x1) * 0.5, y1])
                }
            }
        };
    let name = own_lbls
        .and_then(|v| v.first())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !is_datum_head_label(s) && s.chars().count() <= 12)
        .or_else(|| extract_grid_bubble_label(s2))
        .unwrap_or_else(|| format!("G{eid}"));
    Some(CanonicalGrid {
        id: format!("grid-{partition_id}-{eid}"),
        name,
        start_xy,
        end_xy,
    })
}

/// Strip invisible BiDi formatting marks and normalize Hebrew double-apostrophe acronyms
/// (`ממ''ד` -> `ממ"ד`, `קנ''מ` -> `קנ"מ`, `מ''ר` -> `מ"ר`).
pub fn normalize_hebrew_bim_text(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect();
    if !cleaned.contains("''") {
        return cleaned;
    }
    let chars: Vec<char> = cleaned.chars().collect();
    let mut out = String::with_capacity(cleaned.len());
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '\'' && chars[i + 1] == '\'' {
            let prev_heb = i > 0 && ('\u{05D0}'..='\u{05EA}').contains(&chars[i - 1]);
            let next_heb = i + 2 < chars.len() && ('\u{05D0}'..='\u{05EA}').contains(&chars[i + 2]);
            if prev_heb || next_heb {
                out.push('"');
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Detect Israeli protected-space room/wall labels across all Hebrew quote styles
/// (`ממ"ד`, `ממ״ד`, `ממ''ד`, `ממד`, `ממ"ק`, `ממ"מ`, `מקלט`, `מרחב מוגן`).
/// Excludes shelter foyers (`מבואת ממ"ד` / `מבואת ממ״ד`).
pub fn is_israeli_shelter_label(raw: &str) -> bool {
    let s = normalize_hebrew_bim_text(raw);
    if s.contains("מבואת ממ") || s.contains("מבואה ממ") {
        return false;
    }
    let low = s.to_ascii_lowercase();
    s.contains("ממ\"ד")
        || s.contains("ממ״ד")
        || s.contains("ממד")
        || s.contains("ממ\"ק")
        || s.contains("ממ״ק")
        || s.contains("ממק")
        || s.contains("ממ\"מ")
        || s.contains("ממ״מ")
        || s.contains("מממ")
        || s.contains("מרחב מוגן")
        || s.contains("מקלט")
        || low.contains("mamad")
        || low.contains("mamak")
        || low.contains("shelter")
}

/// Detect Israeli blast-resistant door/window opening labels.
pub fn is_israeli_blast_opening_label(raw: &str) -> bool {
    let s = normalize_hebrew_bim_text(raw);
    let low = s.to_ascii_lowercase();
    low.contains("mmd")
        || low.contains("dr_mmd")
        || low.contains("4422")
        || s.contains("הדף")
        || is_israeli_shelter_label(&s)
}

/// Detect Israeli wet-room labels (`חדר רטוב`, `רחצה`, `מקלחת`, `אמבטיה`, `שירותים`).
pub fn is_israeli_wet_room_label(raw: &str) -> bool {
    let s = normalize_hebrew_bim_text(raw);
    let low = s.to_ascii_lowercase();
    s.contains("חדר רטוב")
        || s.contains("רחצה")
        || s.contains("מקלחת")
        || s.contains("מקלחון")
        || s.contains("אמבטיה")
        || s.contains("שירותים")
        || low.contains("wet room")
        || low.contains("bathroom")
}

fn rtf_cp1255_byte(byte_val: u8) -> char {
    match byte_val {
        0x20..=0x7E => byte_val as char,
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0xA4 => '\u{20AA}', // ₪
        0xAA => '\u{00D7}', // ×
        0xBA => '\u{00F7}', // ÷
        0xA0..=0xBF => byte_val as char,
        0xC0..=0xD6 => char::from_u32(0x05B0 + (byte_val - 0xC0) as u32).unwrap_or(' '),
        0xD7 => '\u{05F3}', // ׳
        0xD8 => '\u{05F4}', // ״
        0xE0..=0xFA => char::from_u32(0x05D0u32 + (byte_val - 0xE0) as u32).unwrap_or(' '),
        _ => ' ',
    }
}

/// Decode RTF (including Windows-1255 Hebrew `\'hh` escapes and `\uN`) or plain UTF-16LE text.
pub fn extract_rtf_or_utf16_text(body: &[u8]) -> Option<String> {
    if let Some(pos) = body.windows(6).position(|w| w == b"{\\rtf1") {
        let rtf_bytes = if pos >= 4 {
            let decl =
                u32::from_le_bytes([body[pos - 4], body[pos - 3], body[pos - 2], body[pos - 1]])
                    as usize;
            if decl >= 6 && pos + decl <= body.len() {
                &body[pos..pos + decl]
            } else {
                &body[pos..]
            }
        } else {
            &body[pos..]
        };
        let end = rtf_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rtf_bytes.len());
        let src = &rtf_bytes[..end];
        let mut out = String::new();
        let mut i = 0usize;
        let mut depth = 0i32;
        let mut skip_depth: Option<i32> = None;
        let mut uc_skip: usize = 1;
        while i < src.len() {
            let b = src[i];
            if b == b'{' {
                depth += 1;
                // Skip header/font/color/generator destination groups.
                let tail = &src[i + 1..src.len().min(i + 18)];
                if skip_depth.is_none()
                    && (tail.starts_with(b"\\fonttbl")
                        || tail.starts_with(b"\\colortbl")
                        || tail.starts_with(b"\\stylesheet")
                        || tail.starts_with(b"\\*\\"))
                {
                    skip_depth = Some(depth);
                }
                i += 1;
                continue;
            }
            if b == b'}' {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth -= 1;
                i += 1;
                continue;
            }
            if skip_depth.is_some() {
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < src.len() {
                let nxt = src[i + 1];
                if nxt == b'\'' && i + 3 < src.len() {
                    if let Ok(hex) = std::str::from_utf8(&src[i + 2..i + 4]) {
                        if let Ok(byte_val) = u8::from_str_radix(hex, 16) {
                            out.push(rtf_cp1255_byte(byte_val));
                        }
                    }
                    i += 4;
                    continue;
                }
                // Parse RTF control word.
                let ws = i + 1;
                let mut we = ws;
                while we < src.len() && src[we].is_ascii_alphabetic() {
                    we += 1;
                }
                let word = std::str::from_utf8(&src[ws..we]).unwrap_or("");
                let mut ne = we;
                if ne < src.len() && src[ne] == b'-' {
                    ne += 1;
                }
                let ns = ne;
                while ne < src.len() && src[ne].is_ascii_digit() {
                    ne += 1;
                }
                if word == "uc" && ne > ns {
                    if let Ok(n) = std::str::from_utf8(&src[we..ne])
                        .unwrap_or("1")
                        .parse::<usize>()
                    {
                        uc_skip = n.min(8);
                    }
                } else if word == "u" && ne > ns {
                    if let Ok(raw_n) = std::str::from_utf8(&src[we..ne])
                        .unwrap_or("0")
                        .parse::<i32>()
                    {
                        let code = if raw_n < 0 {
                            (raw_n + 65536) as u32
                        } else {
                            raw_n as u32
                        };
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    let mut skipped = 0usize;
                    while skipped < uc_skip && ne < src.len() {
                        if src[ne] == b'\\' && ne + 3 < src.len() && src[ne + 1] == b'\'' {
                            ne += 4;
                        } else if src[ne] == b' ' {
                            ne += 1;
                            break;
                        } else {
                            ne += 1;
                        }
                        skipped += 1;
                    }
                } else if matches!(word, "par" | "line") && !out.is_empty() && !out.ends_with('\n')
                {
                    out.push(' ');
                }
                if ne < src.len() && src[ne] == b' ' {
                    ne += 1;
                }
                i = if ne > i { ne } else { i + 2 };
                continue;
            }
            if b == b'\r' || b == b'\n' {
                i += 1;
                continue;
            }
            if (0x20..=0x7E).contains(&b) {
                out.push(b as char);
            }
            i += 1;
        }
        let cleaned =
            normalize_hebrew_bim_text(&out.split_whitespace().collect::<Vec<_>>().join(" "));
        if cleaned
            .chars()
            .any(|c| c.is_alphanumeric() || ('\u{05D0}'..='\u{05EA}').contains(&c))
        {
            return Some(cleaned);
        }
    }
    extract_clean_labels(body)
        .into_iter()
        .find(|s| s.chars().count() >= 2)
}

#[allow(clippy::too_many_arguments)]
fn extract_text_note_m(
    eid: u64,
    partition_id: u32,
    bbox_m: Option<[f64; 6]>,
    s2: &[u8],
    ox: f64,
    oy: f64,
    median_xy: Option<(f64, f64)>,
    view_name: Option<&str>,
    storey_elevs: &[(String, f64)],
    storey_names_by_id: &BTreeMap<String, String>,
) -> Option<CanonicalTextNote> {
    let text = extract_rtf_or_utf16_text(s2)?;
    let (pos_xy, z_m) = if let Some(bb) = bbox_m {
        (
            [(bb[0] + bb[3]) * 0.5 - ox, (bb[1] + bb[4]) * 0.5 - oy],
            Some((bb[2] + bb[5]) * 0.5),
        )
    } else {
        let mut found: Option<([f64; 2], f64)> = None;
        let lim = s2.len().min(256).saturating_sub(24);
        let mut o = 64usize.min(lim);
        while o <= lim {
            let xf = read_f64_le(s2, o);
            let yf = read_f64_le(s2, o + 8);
            let zf = read_f64_le(s2, o + 16);
            if xf.is_finite()
                && yf.is_finite()
                && zf.is_finite()
                && xf.abs() < 50_000.0
                && yf.abs() < 50_000.0
                && zf.abs() < 50_000.0
            {
                let ex = (xf.to_bits() >> 52) & 0x7FF;
                let ey = (yf.to_bits() >> 52) & 0x7FF;
                let ez = (zf.to_bits() >> 52) & 0x7FF;
                let ok_exp = |v: f64, e: u64| v.abs() < 1e-8 || (975..=1042).contains(&e);
                let away_from_origin = median_xy.is_some_and(|(mx, my)| mx.hypot(my) > 8.0);
                let xy_nonzero = if away_from_origin {
                    xf.abs() > 1e-4 && yf.abs() > 1e-4
                } else {
                    xf.abs() > 1e-4 || yf.abs() > 1e-4
                };
                if ok_exp(xf, ex) && ok_exp(yf, ey) && ok_exp(zf, ez) && xy_nonzero {
                    let xm_raw = ft_to_m(xf);
                    let ym_raw = ft_to_m(yf);
                    let zm = ft_to_m(zf);
                    if (-20.0..=150.0).contains(&zm)
                        && median_xy
                            .is_none_or(|(mx, my)| (xm_raw - mx).hypot(ym_raw - my) <= 500.0)
                    {
                        found = Some(([xm_raw - ox, ym_raw - oy], zm));
                        break;
                    }
                }
            }
            o += 1;
        }
        let (p, z) = found?;
        (p, Some(z))
    };
    let storey_id = resolve_annotation_storey(view_name, z_m, storey_elevs, storey_names_by_id);
    Some(CanonicalTextNote {
        id: format!("note-{partition_id}-{eid}"),
        storey_id,
        position_xy: pos_xy,
        text,
        view_name: view_name.map(|s| s.to_string()),
    })
}

/// Extract plan spot elevation annotations from `CAT_SPOT_ELEVATIONS` (`-2_000_262`).
/// Verified layout stores consecutive `<3d>` points in feet near offset `111`.
#[allow(clippy::too_many_arguments)]
fn extract_spot_elevation_m(
    eid: u64,
    partition_id: u32,
    s2: &[u8],
    ox: f64,
    oy: f64,
    median_xy: Option<(f64, f64)>,
    view_name: Option<&str>,
    storey_elevs: &[(String, f64)],
    storey_names_by_id: &BTreeMap<String, String>,
) -> Option<CanonicalSpotElevation> {
    if s2.len() < 159 {
        return None;
    }
    let away_from_origin = median_xy.is_some_and(|(mx, my)| mx.hypot(my) > 8.0);
    let ok_val = |v: f64| -> bool {
        if !v.is_finite() || v.abs() > 50_000.0 {
            return false;
        }
        if v.abs() < 1e-8 {
            return true;
        }
        let exp = (v.to_bits() >> 52) & 0x7FF;
        (975..=1042).contains(&exp)
    };
    let try_off = |off: usize| -> Option<([f64; 2], f64)> {
        if off + 48 > s2.len() {
            return None;
        }
        let x0 = read_f64_le(s2, off);
        let y0 = read_f64_le(s2, off + 8);
        let z0 = read_f64_le(s2, off + 16);
        let x1 = read_f64_le(s2, off + 24);
        let y1 = read_f64_le(s2, off + 32);
        let z1 = read_f64_le(s2, off + 40);
        if !(ok_val(x0) && ok_val(y0) && ok_val(z0) && ok_val(x1) && ok_val(y1) && ok_val(z1)) {
            return None;
        }
        if away_from_origin && (x0.abs() <= 1e-4 || y0.abs() <= 1e-4) {
            return None;
        }
        let xm0 = ft_to_m(x0);
        let ym0 = ft_to_m(y0);
        let zm0 = ft_to_m(z0);
        let xm1 = ft_to_m(x1);
        let ym1 = ft_to_m(y1);
        let zm1 = ft_to_m(z1);
        if !(-20.0..=150.0).contains(&zm0)
            || (zm0 - zm1).abs() > 0.03
            || (xm0 - xm1).hypot(ym0 - ym1) > 15.0
        {
            return None;
        }
        if median_xy.is_some_and(|(mx, my)| (xm0 - mx).hypot(ym0 - my) > 500.0) {
            return None;
        }
        Some(([xm0 - ox, ym0 - oy], (zm0 * 100.0).round() / 100.0))
    };
    let (pos_xy, elev_m) = try_off(111).or_else(|| {
        let lim = 180usize.min(s2.len().saturating_sub(48));
        (64..=lim).filter(|&o| o != 111).find_map(try_off)
    })?;
    let storey_id =
        resolve_annotation_storey(view_name, Some(elev_m), storey_elevs, storey_names_by_id)?;
    let label = if elev_m.abs() < 0.005 {
        "±0.00".into()
    } else {
        format!("{elev_m:+.2}")
    };
    Some(CanonicalSpotElevation {
        id: format!("spot-{partition_id}-{eid}"),
        storey_id: Some(storey_id),
        position_xy: pos_xy,
        elevation_m: elev_m,
        label,
        view_name: view_name.map(|s| s.to_string()),
    })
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
    let z_ref = if matches!(kind, BimElementKind::Railing) && z1 > z0 + 0.5 {
        z1 - 0.90
    } else {
        z0
    };
    let mut ref_hits: Vec<(String, f64)> = Vec::new();
    for r in refs {
        if let Some((sid, lev)) = level_lookup_by_eid.get(r) {
            let valid = if matches!(kind, BimElementKind::Ceiling) {
                (z_ref - *lev) >= -0.5 && (z_ref - *lev) <= 4.5
            } else {
                (z_ref - *lev).abs() <= 1.65
            };
            if valid && !ref_hits.iter().any(|(s, _)| s == sid) {
                ref_hits.push((sid.clone(), *lev));
            }
        }
    }
    let (sid, lev) = if !ref_hits.is_empty() {
        ref_hits
            .into_iter()
            .min_by(|a, b| {
                (z_ref - a.1)
                    .abs()
                    .partial_cmp(&(z_ref - b.1).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap()
    } else {
        // Fallback: highest storey whose elevation is <= z_ref + 0.55 m (or lowest storey if below all).
        storey_elevs
            .iter()
            .filter(|(_, lz)| *lz <= z_ref + 0.55)
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(s, l)| (s.clone(), *l))
            .unwrap_or_else(|| nearest_storey(storey_elevs, z_ref))
    };
    if matches!(
        kind,
        BimElementKind::Wall
            | BimElementKind::CurtainWall
            | BimElementKind::Door
            | BimElementKind::Window
            | BimElementKind::Fixture
            | BimElementKind::Room
            | BimElementKind::Railing
            | BimElementKind::Stair
    ) {
        let is_foundation_name = |name: &str| {
            let n = name.to_ascii_lowercase();
            n.contains("foundation")
                || n.contains("footing")
                || n.contains("יסוד")
                || n.contains("כלונס")
        };
        let nm = storey_names_by_id
            .get(&sid)
            .map(|s| s.as_str())
            .unwrap_or("");
        if is_foundation_name(nm) {
            if let Some(upper) = storey_elevs.iter().find(|(usid, ulev)| {
                let unm = storey_names_by_id
                    .get(usid)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                !is_foundation_name(unm)
                    && *ulev > lev
                    && (*ulev - lev) <= 2.0
                    && z1 >= *ulev + 0.25
            }) {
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
    let mut o = 24usize;
    while o + 8 <= lim {
        if body.len() >= 400 && (160..270).contains(&o) {
            o = 270;
            continue;
        }
        let v = read_f64_le(body, o);
        let bits = v.to_bits();
        let exp = (bits >> 52) & 0x7FF;
        if (1021..=1032).contains(&exp) && v.is_finite() && (6.0..=300.0).contains(&v.abs()) {
            let metric_clean = (v * 0.3048 * 100.0 - (v * 0.3048 * 100.0).round()).abs() < 1e-3;
            let imperial_clean = (v * 12.0 - (v * 12.0).round()).abs() < 1e-3;
            let quarter_ft = (v * 4.0 - (v * 4.0).round()).abs() < 1e-6;
            if metric_clean || imperial_clean || quarter_ft {
                return (Some(base_off + o), v);
            }
        }
        o += 2;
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

fn extract_64bit_window_placement_sill_m(data: &[u8], spans: &[(usize, usize)]) -> Option<f64> {
    let mut ordered = spans.to_vec();
    ordered.sort_by_key(|&(bs, be)| std::cmp::Reverse(be.saturating_sub(bs)));
    ordered.into_iter().find_map(|(bs, be)| {
        let b = data.get(bs..be)?;
        if b.len() >= 129 && (b[115] != 0 || b[116] != 0) && b[117..121] == [0; 4] {
            let v = read_f64_le(b, 121);
            let exp = (v.to_bits() >> 52) & 0x7FF;
            let ok = v.is_finite() && (v.abs() < 1e-9 || (970..=1042).contains(&exp));
            let m = ft_to_m(v);
            (ok && (0.0..=4.0).contains(&m)).then_some((m * 10000.0).round() / 10000.0)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod hebrew_tests {
    use super::*;

    #[test]
    fn hebrew_shelter_wet_room_and_rtf_decoding() {
        assert_eq!(normalize_hebrew_bim_text("\u{200F}ממ''ד\u{200E}"), "ממ\"ד");
        assert!(is_israeli_shelter_label("ממ״ד"));
        assert!(is_israeli_shelter_label("ממ''ד"));
        assert!(is_israeli_shelter_label("ממ\"ק"));
        assert!(is_israeli_shelter_label("ממ\"מ"));
        assert!(is_israeli_shelter_label("מקלט"));
        assert!(is_israeli_shelter_label("מרחב מוגן"));
        assert!(!is_israeli_shelter_label("מבואת ממ״ד"));
        assert!(is_israeli_blast_opening_label("דלת הדף ממ״ד"));
        assert!(is_israeli_wet_room_label("חדר רטוב"));
        assert!(is_israeli_wet_room_label("מקלחת הורים"));

        // RTF with Windows-1255 escapes for "ממ״ד" (0xEE 0xEE 0xD8 0xE3) and \uc1\u1502?
        let rtf = br#"{\rtf1\ansi\ansicpg1255 \'ee\'ee\'d8\'e3 \uc1\u1502?}"#;
        let decoded = extract_rtf_or_utf16_text(rtf).expect("RTF Hebrew decoded");
        assert!(decoded.contains("ממ״ד"), "got: {decoded}");
        assert!(decoded.contains('מ'), "got: {decoded}");
    }

    #[test]
    fn transform_12_double_past_300_and_mirrored_flag() {
        let mut s2 = vec![0u8; 512];
        // Place a 90-degree rotated, mirrored orthonormal frame at byte 360:
        // basis_x = (0, 1, 0), basis_y = (1, 0, 0), basis_z = (0, 0, 1) -> det = -1
        let origin_ft = [m_to_ft(10.0), m_to_ft(20.0), m_to_ft(1.0)];
        let frame: [f64; 12] = [
            0.0,
            1.0,
            0.0, // basis_x -> hand_xy
            1.0,
            0.0,
            0.0, // basis_y -> facing_xy
            0.0,
            0.0,
            1.0, // basis_z
            origin_ft[0],
            origin_ft[1],
            origin_ft[2],
        ];
        for (i, v) in frame.iter().enumerate() {
            s2[360 + i * 8..368 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        let s1_bb_m = [9.0, 19.0, 0.0, 11.0, 21.0, 2.5];
        let pl = extract_s2_instance_placement(&s2, s1_bb_m, 0.0, 0.0);
        assert_eq!(pl.hand_xy, Some([0.0, 1.0]));
        assert_eq!(pl.facing_xy, Some([1.0, 0.0]));
        assert!(pl.is_mirrored);
        let ins = pl.insert_xy.expect("origin decoded");
        assert!((ins[0] - 10.0).abs() < 1e-4 && (ins[1] - 20.0).abs() < 1e-4);
    }

    #[test]
    fn foundation_guard_overrides_ref_hit_and_relaxed_threshold() {
        let storey_elevs = vec![("lvl-fnd".to_string(), -0.8), ("lvl-1".to_string(), 0.0)];
        let mut names = BTreeMap::new();
        names.insert("lvl-fnd".to_string(), "Foundation".to_string());
        names.insert("lvl-1".to_string(), "Level 1".to_string());
        let mut lookup = BTreeMap::new();
        lookup.insert(101u64, ("lvl-fnd".to_string(), -0.8));

        let (sid, elev) = resolve_element_storey(
            &[101],
            -0.8,
            0.30, // >= 0.0 + 0.25
            &BimElementKind::Fixture,
            &storey_elevs,
            &names,
            &lookup,
        );
        assert_eq!(sid, "lvl-1");
        assert!((elev - 0.0).abs() < 1e-6);

        // Element fully below the upper floor stays on Foundation.
        let (sid2, _) = resolve_element_storey(
            &[101],
            -0.8,
            0.10,
            &BimElementKind::Fixture,
            &storey_elevs,
            &names,
            &lookup,
        );
        assert_eq!(sid2, "lvl-fnd");
    }

    #[test]
    fn plumbing_tank_not_classified_as_toilet() {
        let fk = classify_fixture_with_category(
            &["5000L 3500x900x1860".into()],
            "Rainwater Tank",
            "5000L 3500x900x1860",
            "OST_PlumbingFixtures",
            CAT_PLUMBING,
            3.5,
            0.9,
            1.86,
            &BimElementKind::Fixture,
        );
        assert_eq!(fk, "tank");
    }

    #[test]
    fn scan_section1_resyncs_past_leading_padding_and_variant_byte() {
        let mut buf = vec![0xAAu8; 32]; // leading non-header bytes
                                        // Append two 32-bit records with tag `c2 04`, variant bytes 0 and 2.
        for (eid, variant) in [(100i32, 0u8), (101i32, 2u8)] {
            let rlen = 24u32;
            let mut body = vec![0u8; rlen as usize];
            body[0] = 0xc2;
            body[1] = 0x04;
            body[2] = variant;
            body[3] = 0x00;
            body[6..10].copy_from_slice(&CAT_WALLS.to_le_bytes());
            buf.extend_from_slice(&eid.to_le_bytes());
            buf.extend_from_slice(&rlen.to_le_bytes());
            buf.extend_from_slice(&body);
            buf.extend_from_slice(&rlen.to_le_bytes());
        }
        let (headers, _s2) = scan_section1_headers(&buf, false, None);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].eid, 100);
        assert_eq!(headers[1].eid, 101);
        assert_eq!(headers[0].cat, CAT_WALLS);
    }

    #[test]
    fn wardrobe_rotation_aligns_local_minus_y_with_door_side() {
        // Unflipped: facing (+1, 0), insert_xy shifted toward +X -> local -Y must point (+1, 0) (rot=+pi/2).
        let r1 = resolve_wardrobe_rotation_rad(
            -std::f64::consts::FRAC_PI_2,
            [11.932, 20.790],
            Some([1.0, 0.0]),
            Some([12.217, 20.771]),
        );
        assert!((r1.sin() - 1.0).abs() < 1e-6 && r1.cos().abs() < 1e-6);

        // Flipped in place: facing (0, +1) but insert_xy shifted toward -Y -> local -Y must point (0, -1) (rot=0).
        let r2 = resolve_wardrobe_rotation_rad(
            0.0,
            [13.363, 15.849],
            Some([0.0, 1.0]),
            Some([13.344, 15.415]),
        );
        assert!(r2.sin().abs() < 1e-6 && (r2.cos() - 1.0).abs() < 1e-6);

        // Fallback without facing_xy flips 0° to pi so local -Y points (+Y).
        let r3 = resolve_wardrobe_rotation_rad(0.0, [0.0, 0.0], None, None);
        assert!((r3 - std::f64::consts::PI).abs() < 1e-6);
    }

    #[test]
    fn bed_swaps_dims_and_aligns_foot_with_local_plus_x() {
        // Bed single: raw w=0.90 (headboard width), d=1.95 (length), facing=(+1,0), insert shifted -X (headboard).
        let (bw1, bd1, rot1, sw1) = resolve_bed_dims_and_rotation_rad(
            0.90,
            1.95,
            -std::f64::consts::FRAC_PI_2,
            [12.550, 13.844],
            Some([1.0, 0.0]),
            Some([12.316, 13.505]),
        );
        assert!(sw1);
        assert!((bw1 - 1.95).abs() < 1e-6);
        assert!((bd1 - 0.90).abs() < 1e-6);
        assert!((rot1.cos() - 1.0).abs() < 1e-6 && rot1.sin().abs() < 1e-6);

        // Bed single flipped: facing=(0,+1), insert shifted +Y (headboard) -> foot must point (0,-1) (rot=-pi/2).
        let (bw2, bd2, rot2, sw2) = resolve_bed_dims_and_rotation_rad(
            0.90,
            1.95,
            0.0,
            [22.372, 20.999],
            Some([0.0, 1.0]),
            Some([22.032, 21.234]),
        );
        assert!(sw2);
        assert!((bw2 - 1.95).abs() < 1e-6);
        assert!((bd2 - 0.90).abs() < 1e-6);
        assert!(rot2.cos().abs() < 1e-6 && (rot2.sin() + 1.0).abs() < 1e-6);

        // Bed double: raw w=2.50 (width incl. nightstands), d=1.90 (length) -> length still becomes width_m.
        let (bw3, bd3, rot3, _) = resolve_bed_dims_and_rotation_rad(
            2.50,
            1.90,
            std::f64::consts::PI,
            [21.520, 14.364],
            Some([0.0, -1.0]),
            Some([21.859, 14.130]),
        );
        assert!((bw3 - 1.90).abs() < 1e-6);
        assert!((bd3 - 2.50).abs() < 1e-6);
        assert!(rot3.cos().abs() < 1e-6 && (rot3.sin() - 1.0).abs() < 1e-6);
    }

    #[test]
    fn plumbing_clearance_boxes_clamp_and_anchor_to_wall_origin() {
        // Basin with 1.25 m clearance depth and 1.541 m width anchored at south wall y=18.585.
        let (bcx, bcy, bw, bd, _brot, badj) = normalize_plumbing_fixture_pose(
            PlumbingClampKind::Basin,
            true,
            [12.346, 19.210],
            [11.575, 18.585, 13.116, 19.835],
            1.541,
            1.250,
            std::f64::consts::PI,
            Some([-1.0, 0.0]),
            Some([0.0, -1.0]),
            Some([12.716, 18.585]),
        )
        .unwrap();
        assert!(badj);
        assert!((bw - 0.65).abs() < 1e-6);
        assert!((bd - 0.50).abs() < 1e-6);
        assert!((bcy - 18.835).abs() < 1e-3);
        assert!((bcx - 12.716).abs() < 1e-3);

        // Bath with 1.45 m clearance depth anchored at south wall y=16.344.
        let (_tcx, tcy, tw, td, _trot, tadj) = normalize_plumbing_fixture_pose(
            PlumbingClampKind::Bath,
            true,
            [13.066, 17.069],
            [12.216, 16.344, 13.916, 17.794],
            1.700,
            1.450,
            0.0,
            Some([1.0, 0.0]),
            Some([0.0, 1.0]),
            Some([13.016, 16.344]),
        )
        .unwrap();
        assert!(tadj);
        assert!((tw - 1.70).abs() < 1e-6);
        assert!((td - 0.75).abs() < 1e-6);
        assert!((tcy - 16.719).abs() < 1e-3);

        // WC with 1.50 x 1.00 m clearance box anchored at west wall x=11.575, bowl facing +X (local +Y).
        let (wcx, _wcy, ww, wd, wrot, wadj) = normalize_plumbing_fixture_pose(
            PlumbingClampKind::Wc,
            true,
            [12.325, 19.575],
            [11.575, 19.075, 13.075, 20.075],
            1.000,
            1.500,
            -std::f64::consts::FRAC_PI_2,
            Some([0.0, -1.0]),
            Some([1.0, 0.0]),
            Some([11.575, 19.675]),
        )
        .unwrap();
        assert!(wadj);
        assert!((ww - 0.40).abs() < 1e-6);
        assert!((wd - 0.66).abs() < 1e-6);
        assert!((wcx - 11.905).abs() < 1e-3);
        // local +Y rotated by wrot is (-sin, cos) == (+1, 0).
        assert!((-wrot.sin() - 1.0).abs() < 1e-6 && wrot.cos().abs() < 1e-6);
    }

    #[test]
    fn fire_hose_reel_not_classified_as_toilet() {
        let fk = classify_fixture_with_category(
            &["ע.כ.א".into(), "FA_FHR".into(), "PF_FHR 01".into()],
            "FA_FHR",
            "ע.כ.א",
            "OST_PlumbingFixtures",
            CAT_PLUMBING,
            0.80,
            0.30,
            1.00,
            &BimElementKind::Fixture,
        );
        assert_eq!(fk, "shelf");
        assert_ne!(fk, "toilet");

        for (fam, typ) in [
            ("FA_FHR", "ע.כ.א"),
            ("Fire Hose Reel", "Type 1"),
            ("Hose Reel", ""),
            ("Fire Cabinet", ""),
            ("Hydrant", ""),
            ("Extinguisher", ""),
            ("גלגלון כיבוי", ""),
        ] {
            assert_eq!(
                classify_fixture_kind(fam, typ, "OST_PlumbingFixtures").as_deref(),
                Some("shelf"),
                "failed for {fam} / {typ}"
            );
        }
    }

    #[test]
    fn dining_table_nested_chair_diameter_and_parallel_wrapper() {
        // Chair nested inside FU_Dining Table - Round must stay "chair".
        let chair = classify_fixture_with_category(
            &[
                "FU_Chair".into(),
                "E2020200".into(),
                "Chair".into(),
                "FU_Dining Table - Round".into(),
                "900mm Diameter".into(),
            ],
            "E2020200",
            "Chair",
            "OST_Furniture",
            CAT_FURNITURE,
            0.533,
            0.533,
            0.889,
            &BimElementKind::Fixture,
        );
        assert_eq!(chair, "chair");

        // Round dining table at dining height must be "dining_table", not "coffee_table_round".
        let dt = classify_fixture_with_category(
            &[
                "FU_Dining Table - Round".into(),
                "900mm Diameter".into(),
                "1500mm Diameter".into(),
            ],
            "900mm Diameter",
            "FU_Dining Table - Round",
            "OST_Furniture",
            CAT_FURNITURE,
            1.729,
            1.729,
            0.889,
            &BimElementKind::Fixture,
        );
        assert_eq!(dt, "dining_table");
        assert_eq!(
            parse_round_dining_diameter_m("FU_Dining Table - Round", "900mm Diameter"),
            Some(0.90)
        );
        assert_eq!(
            parse_round_dining_diameter_m("160di", "FU_Dining Table - Round"),
            Some(1.60)
        );

        // Low non-dining round table remains "coffee_table_round".
        let ct = classify_fixture_with_category(
            &["Table - Round".into()],
            "Table - Round",
            "Table - Round",
            "OST_Furniture",
            CAT_FURNITURE,
            1.018,
            1.017,
            0.320,
            &BimElementKind::Fixture,
        );
        assert_eq!(ct, "coffee_table_round");

        // Low square-ish 1-seater sofa must be "sofa", not "coffee_table_round".
        let sofa = classify_fixture_with_category(
            &["Sofa - 1 Seater".into()],
            "Sofa - 1 Seater",
            "Sofa - 1 Seater",
            "OST_Furniture",
            CAT_FURNITURE,
            0.983,
            0.918,
            0.450,
            &BimElementKind::Fixture,
        );
        assert_eq!(sofa, "sofa");

        // Parallel and multi-seat array wrappers are skipped.
        assert!(is_parallel_array_wrapper(
            "parallel 45° 5/5",
            "chair",
            0.55,
            0.55
        ));
        assert!(is_parallel_array_wrapper(
            "e2020200",
            "seating 10-12",
            1.30,
            1.23
        ));
        assert!(!is_parallel_array_wrapper("chair", "e2020200", 0.53, 0.53));
        assert!(!is_parallel_array_wrapper(
            "sofa",
            "seating 10-12",
            0.85,
            1.80
        ));

        // 30-degree rotated square chair AABB recovers true 0.5334 m side.
        let (cw, cd, cadj) =
            recover_unrotated_dims_from_world_aabb(0.7286, 0.7286, 30.0_f64.to_radians());
        assert!(cadj);
        assert!((cw - 0.5334).abs() < 0.002, "expected ~0.5334, got {cw}");
        assert!((cd - 0.5334).abs() < 0.002, "expected ~0.5334, got {cd}");
        let (aw, ad, aadj) = recover_unrotated_dims_from_world_aabb(0.80, 0.50, 0.0);
        assert!(!aadj);
        assert!((aw - 0.80).abs() < 1e-9 && (ad - 0.50).abs() < 1e-9);
    }

    #[test]
    fn elevated_desk_and_furniture_reclassify_as_shelf() {
        assert_eq!(reclassify_elevated_fixture("desk".into(), 1.05), "shelf");
        assert_eq!(
            reclassify_elevated_fixture("furniture".into(), 1.40),
            "shelf"
        );
        assert_eq!(reclassify_elevated_fixture("desk".into(), 0.0), "desk");
        assert_eq!(
            reclassify_elevated_fixture("cabinet".into(), 1.50),
            "cabinet"
        );
    }

    #[test]
    fn grid_bubble_label_and_parametric_line_extraction() {
        // Synthesize a Section 2 grid body with 1-char UTF-16LE label "A" and parametric line.
        let mut s2 = vec![0u8; 512];
        // Repeated label "A" at offset 35 and offset 79 (also test single-char "1" and "10").
        for off in [35usize, 79usize] {
            s2[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
            s2[off + 4..off + 6].copy_from_slice(&(b'A' as u16).to_le_bytes());
        }
        // [u0_ft, z0_ft, u1_ft, z1_ft] + tag 0x01 + origin_ft + unit dir.
        let base = 406usize;
        for (i, v) in [-100.0_f64, -5.0, 50.0, 40.0].iter().enumerate() {
            s2[base + i * 8..base + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
        s2[base + 32] = 1;
        let line_off = base + 33; // 439
        for (i, v) in [10.0_f64, 20.0, 4.0, 0.0, -1.0, 0.0].iter().enumerate() {
            s2[line_off + i * 8..line_off + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
        let g = extract_grid_line_m(101, 79, None, &s2, 0.0, 0.0, None, None).unwrap();
        assert_eq!(g.name, "A");
        assert!((g.start_xy[0] - ft_to_m(10.0)).abs() < 1e-6);
        assert!((g.end_xy[0] - ft_to_m(10.0)).abs() < 1e-6);
        assert!((g.start_xy[1] - ft_to_m(120.0)).abs() < 1e-6);
        assert!((g.end_xy[1] - ft_to_m(-30.0)).abs() < 1e-6);

        // Numeric 1-char "1" and 2-digit "10" labels also decode cleanly (never G<eid>).
        let mut s2_10 = vec![0u8; 512];
        s2_10[79..83].copy_from_slice(&2u32.to_le_bytes());
        s2_10[83..85].copy_from_slice(&(b'1' as u16).to_le_bytes());
        s2_10[85..87].copy_from_slice(&(b'0' as u16).to_le_bytes());
        assert_eq!(extract_grid_bubble_label(&s2_10).as_deref(), Some("10"));

        let mut s2_1 = vec![0u8; 200];
        s2_1[79..83].copy_from_slice(&1u32.to_le_bytes());
        s2_1[83..85].copy_from_slice(&(b'1' as u16).to_le_bytes());
        assert_eq!(extract_grid_bubble_label(&s2_1).as_deref(), Some("1"));

        // Zero-padded record without GLine or bbox must return None instead of origin ray.
        let zero_s2 = vec![0u8; 256];
        assert!(extract_grid_line_m(999, 79, None, &zero_s2, 0.0, 0.0, None, None).is_none());
    }

    #[test]
    fn auxiliary_ceiling_datum_and_new_fixture_classifications() {
        assert!(is_auxiliary_ceiling_datum_name("Ceiling"));
        assert!(is_auxiliary_ceiling_datum_name("Ceiling Level 1"));
        assert!(is_auxiliary_ceiling_datum_name("הנמכת תקרה"));
        assert!(is_auxiliary_ceiling_datum_name("תקרה"));
        assert!(!is_auxiliary_ceiling_datum_name("Level 2"));
        assert!(!is_auxiliary_ceiling_datum_name("קומה 2"));

        assert_eq!(
            classify_fixture_with_category(
                &["מתלה כביסה".into(), "120cm".into()],
                "120cm",
                "מתלה כביסה",
                "OST_SpecialityEquipment",
                CAT_SPECIALITY,
                1.2,
                0.5,
                0.08,
                &BimElementKind::Fixture,
            ),
            "shelf"
        );
        assert_eq!(
            classify_fixture_with_category(
                &["50cm dia".into(), "PF_Dud".into()],
                "PF_Dud",
                "50cm dia",
                "OST_PlumbingFixtures",
                CAT_PLUMBING,
                0.5,
                0.5,
                1.2,
                &BimElementKind::Fixture,
            ),
            "tank"
        );
        assert_eq!(
            classify_fixture_with_category(
                &[
                    "Steel-Stainless-NA".into(),
                    "http://www.us.kohler.com/index.jsp".into()
                ],
                "http://www.us.kohler.com/index.jsp",
                "Steel-Stainless-NA",
                "OST_PlumbingFixtures",
                CAT_PLUMBING,
                0.838,
                0.559,
                0.237,
                &BimElementKind::Fixture,
            ),
            "kitchen_sink"
        );
    }

    #[test]
    fn window_64bit_placement_sill_prefers_placement_body_over_trailing_aux_block() {
        let mut buf = vec![0u8; 577 + 300];
        let placement = &mut buf[..577];
        placement[115] = 2;
        placement[117..121].copy_from_slice(&[0; 4]);
        let sill_ft = 1.10_f64 / 0.3048_f64;
        placement[121..129].copy_from_slice(&sill_ft.to_le_bytes());

        // Trailing 300-byte auxiliary span of zeros listed after the placement span.
        let spans = [(0usize, 577usize), (577usize, 877usize)];
        assert_eq!(
            extract_64bit_window_placement_sill_m(&buf, &spans),
            Some(1.1)
        );
    }
}
