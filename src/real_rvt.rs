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
pub const CAT_FURNITURE: i32 = -2_000_080;
pub const CAT_COLUMNS: i32 = -2_000_100;
pub const CAT_STAIRS: i32 = -2_000_120;
pub const CAT_RAILINGS: i32 = -2_000_126;
pub const CAT_ROOMS: i32 = -2_000_160;
pub const CAT_CURTAIN_PANELS: i32 = -2_000_170;
pub const CAT_CURTAIN_MULLIONS: i32 = -2_000_171;
pub const CAT_LEVELS: i32 = -2_000_240;
pub const CAT_GRIDS: i32 = -2_000_530;
pub const CAT_CASEWORK: i32 = -2_001_000;
pub const CAT_PLUMBING: i32 = -2_001_160;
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
    let mut entries = Vec::with_capacity(count.min(250_000));
    let mut off = 6usize;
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
    if min_elem_z.is_finite() && max_elem_z.is_finite() && dedup_levels.len() > 6 {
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
            resolve_labels(h, &labels_by_eid, None, None)
        } else {
            resolve_labels(h, &labels_by_eid, global_graph, Some(&local_datum_eids))
        };
        if h.cat == CAT_CURTAIN_PANELS {
            let joined = lbls.join(" ").to_ascii_lowercase();
            let joined_he = lbls.join(" ");
            let is_glazed = joined.contains("glaz")
                || joined.contains("glass")
                || joined.contains("clear")
                || joined_he.contains("זכוכית")
                || joined_he.contains("ויטרינה");
            if !is_glazed {
                opaque_count += 1;
                continue;
            }
        }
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
        let s2_placement = blocks_by_eid
            .get(&h.eid)
            .filter(|_| is_64bit)
            .map(|&(_, bs, be, _)| {
                extract_s2_instance_placement(&data[bs..be], [x0, y0, z0, x1, y1, z1], ox, oy)
            });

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
                let is_diagonal = dx > 0.65 && dy > 0.65;
                let (a, b, thick) = if is_diagonal {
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
                };
                let height = dz.clamp(0.30, 25.0);
                el.line_xy = vec![a, b];
                el.thickness_m = Some(thick);
                el.height_m = Some(height);
                el.elevation_m = Some((z0 - level_elev).clamp(-15.0, 15.0));
                el.structural_role = Some(if is_mamad {
                    "shelter".into()
                } else if thick >= 0.22
                    || low.contains("exterior")
                    || low.contains("concrete")
                    || primary_name.contains("חוץ")
                    || primary_name.contains("בטון")
                {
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
                let lbls_low = lbls.join(" ").to_ascii_lowercase();
                let lbls_he = lbls.join(" ");
                if h.cat == CAT_WINDOWS
                    && ((raw_h < 0.38 && raw_max_xy < 0.62)
                        || lbls_low.contains("sleeve")
                        || lbls_he.contains("שרוול")
                        || lbls_he.contains("צנרת")
                        || lbls_he.contains("סינון"))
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
                let poly = vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
                let thick = dz.clamp(0.10, 0.80);
                el.polygon_xy = poly.clone();
                el.thickness_m = Some(thick);
                el.elevation_m = Some(z0 - level_elev);
                el.grep = Some(extrude_polygon_prism(&poly, z0, z0 + thick, "concrete"));
            }
            BimElementKind::Room => {
                let poly = vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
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
                el.width_m = Some(dx.min(dy).clamp(0.8, 3.0));
                el.height_m = Some(dz.clamp(1.0, 12.0));
                el.riser_count = Some(((dz / 0.175).round() as u32).clamp(6, 40));
                el.tread_depth_m = Some(0.28);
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
                let fdx = (fx1 - fx0).max(0.15).clamp(0.15, 12.0);
                let fdy = (fy1 - fy0).max(0.15).clamp(0.15, 12.0);
                let h_m = (fz1 - fz0).max(0.15).clamp(0.15, 8.0);
                let rot_rad = hand_xy.map(|hv| hv[1].atan2(hv[0])).unwrap_or(0.0);
                let (w, d) = if rot_rad.sin().abs() > 0.707 {
                    (fdy, fdx)
                } else {
                    (fdx, fdy)
                };
                let fkind = classify_fixture_with_category(
                    &lbls,
                    fam_name.as_deref().unwrap_or(""),
                    &primary_name,
                    &el.category,
                    h.cat,
                    w,
                    d,
                    h_m,
                    &kind,
                );
                let mat = if fkind == "column" || fkind == "beam" {
                    "concrete"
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

    // Second pass: assign host walls for doors/windows and align rotation/width along host wall.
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
    // Confirm this really is a Section 1 header magic (2-byte tag + 0x0000).
    if hdr_magic[2] != 0 || hdr_magic[3] != 0 || (hdr_magic[0] == 0 && hdr_magic[1] == 0) {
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
            if body.len() >= 10 && body[0..4] == hdr_magic {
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
            if v > 10 && v < 100_000_000 && set.contains(&v) && !refs.contains(&v) {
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
    if let Some(fk) = classify_fixture_kind(fam_name, primary_name, category) {
        return fk;
    }
    let joined = lbls.join(" ").to_ascii_lowercase();
    let joined_he = lbls.join(" ");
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
        CAT_FURNITURE => {
            if joined.contains("bed")
                || joined.contains("side table")
                || joined_he.contains("מיטה")
                || (h_m <= 1.35 && ((w >= 1.35 && d >= 1.80) || (d >= 1.35 && w >= 1.80)))
            {
                "bed".into()
            } else if joined.contains("sofa")
                || joined.contains("couch")
                || joined_he.contains("ספה")
            {
                "sofa".into()
            } else if joined.contains("table")
                || joined.contains("dining")
                || joined_he.contains("שולחן")
            {
                "table".into()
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
            | CAT_FURNITURE
            | CAT_COLUMNS
            | CAT_STAIRS
            | CAT_RAILINGS
            | CAT_ROOMS
            | CAT_CURTAIN_PANELS
            | CAT_CURTAIN_MULLIONS
            | CAT_LEVELS
            | CAT_GRIDS
            | CAT_CASEWORK
            | CAT_PLUMBING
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
        CAT_FLOORS => Some(BimElementKind::Floor),
        CAT_CEILINGS => Some(BimElementKind::Ceiling),
        CAT_ROOFS => Some(BimElementKind::Roof),
        CAT_STAIRS => Some(BimElementKind::Stair),
        CAT_RAILINGS => Some(BimElementKind::Railing),
        CAT_DOORS => Some(BimElementKind::Door),
        CAT_WINDOWS | CAT_CURTAIN_PANELS => Some(BimElementKind::Window),
        CAT_COLUMNS | CAT_STRUCTURAL_COLUMNS => Some(BimElementKind::Column),
        CAT_FRAMING => Some(BimElementKind::Beam),
        CAT_ROOMS => Some(BimElementKind::Room),
        CAT_FURNITURE | CAT_PLUMBING | CAT_CASEWORK | CAT_SPECIALITY => {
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
        CAT_PLUMBING => "OST_PlumbingFixtures",
        CAT_CASEWORK => "OST_Casework",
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
            if z0 >= *lev - 1.60 && z1 >= *lev - 0.25 && !ref_hits.iter().any(|(s, _)| s == sid) {
                ref_hits.push((sid.clone(), *lev));
            }
        }
    }
    if !ref_hits.is_empty() {
        ref_hits.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        if let Some(best) = ref_hits.iter().find(|(_, lev)| z0 <= *lev + 2.60) {
            return best.clone();
        }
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
    let (sid, lev) = nearest_storey(storey_elevs, z0);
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
                && !low.contains("implementation")
                && !low.contains("parameter.group:")
                && !low.contains("group:analyticalproperties")
                && !low.contains("spec.aec:")
                && !low.contains("local.family:")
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
