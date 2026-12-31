//! Element table, partition table, history, and canonical BIM element database.
//!
//! Supports both 32-bit (`<= 2023`) and 64-bit (`2024+`) `ElementId` layouts and
//! `12` / `28` / `40`-byte `Global/ElemTable` records. Internal length values convert
//! deterministically between decimal feet (`0.3048 m`) and metres Z-up.

use crate::error::{BimError, BimResult};
use crate::grep::GRepGeometry;
use crate::paging::{decode_auto, encode_paged};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FEET_TO_METRES: f64 = 0.3048;
pub const SQFT_TO_SQM: f64 = FEET_TO_METRES * FEET_TO_METRES;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ElemTableEntry {
    pub element_id: u64,
    pub partition_id: u32,
    pub episode: u32,
    pub flags: u32,
    #[serde(default)]
    pub bbox_ft: [f64; 6], // [min_x, min_y, min_z, max_x, max_y, max_z]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartitionTableEntry {
    pub partition_id: u32,
    pub stream_name: String,
    pub element_count: u32,
    pub is_opaque: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryRecord {
    pub episode: u32,
    pub guid: String,
    pub save_count: u32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum BimElementKind {
    Level,
    Grid,
    Wall,
    Floor,
    Ceiling,
    Roof,
    Stair,
    Railing,
    Door,
    Window,
    Column,
    Beam,
    Room,
    Fixture,
    CurtainWall,
    Dimension,
    TextNote,
    ViewPlan,
    ViewSection,
    UnknownOpaque,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Val<T> {
    pub value: T,
    pub source: String,
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<bool>,
}

impl<T> Val<T> {
    pub fn bim_import(value: T, basis: impl Into<String>) -> Self {
        Self {
            value,
            source: "bim_level".to_string(),
            confidence: "high".to_string(),
            basis: Some(basis.into()),
            reasons: Vec::new(),
            confirmed: Some(true),
        }
    }
    pub fn param(value: T, basis: impl Into<String>) -> Self {
        Self {
            value,
            source: "import".to_string(),
            confidence: "high".to_string(),
            basis: Some(basis.into()),
            reasons: Vec::new(),
            confirmed: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompoundLayer {
    pub name: String,
    pub material: String,
    pub thickness_m: f64,
    pub is_core: bool,
    pub function: String, // "structure" | "substrate" | "insulation" | "finish"
}

/// Family/type catalog definition embedded in a project or standalone `.rfa` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FamilySymbolRecord {
    pub id: String,
    pub family_name: String,
    pub type_name: String,
    pub category: String,
    #[serde(default)]
    pub fixture_kind: Option<String>,
    #[serde(default)]
    pub width_m: Option<f64>,
    #[serde(default)]
    pub height_m: Option<f64>,
    #[serde(default)]
    pub depth_m: Option<f64>,
    #[serde(default)]
    pub formulas: BTreeMap<String, String>,
    #[serde(default)]
    pub solid_forms: Vec<FamilySolidForm>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FamilySolidForm {
    Extrusion {
        profile_xy: Vec<[f64; 2]>,
        start_z: f64,
        end_z: f64,
        is_void: bool,
    },
    Blend {
        bottom_xy: Vec<[f64; 2]>,
        top_xy: Vec<[f64; 2]>,
        start_z: f64,
        end_z: f64,
        is_void: bool,
    },
    Revolve {
        profile_rz: Vec<[f64; 2]>,
        angle_rad: f64,
        is_void: bool,
    },
    Sweep {
        path_xyz: Vec<[f64; 3]>,
        profile_wh: [f64; 2],
        is_void: bool,
    },
    SweptBlend {
        path_xyz: Vec<[f64; 3]>,
        start_wh: [f64; 2],
        end_wh: [f64; 2],
        is_void: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BimElement {
    pub id: String, // stable UUID / element key
    pub element_id: u64,
    pub unique_id: String,
    pub kind: BimElementKind,
    pub category: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storey_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_symbol_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_role: Option<String>, // "load_bearing" | "partition" | "shelter"
    #[serde(default)]
    pub is_external: bool,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub is_opaque: bool,
    /// Raw opaque payload preserved bit-for-bit when `is_opaque == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_blob_hex: Option<String>,
    // Geometric descriptors (metres, Z-up, local origin)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thickness_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sill_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_rad: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_kind: Option<String>,
    #[serde(default)]
    pub line_xy: Vec<[f64; 2]>, // centerline for walls/grids/dimensions
    #[serde(default)]
    pub polygon_xy: Vec<[f64; 2]>, // outer footprint for slabs/ceilings/roofs/rooms
    #[serde(default)]
    pub holes_xy: Vec<Vec<[f64; 2]>>,
    #[serde(default)]
    pub layers: Vec<CompoundLayer>,
    #[serde(default)]
    pub riser_count: Option<u32>,
    #[serde(default)]
    pub tread_depth_m: Option<f64>,
    #[serde(default)]
    pub parameters: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<GRepGeometry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PartitionPayload {
    pub partition_id: u32,
    pub format_year: u16,
    #[serde(default)]
    pub is_opaque: bool,
    #[serde(default)]
    pub survey_offset_m: [f64; 3],
    #[serde(default)]
    pub true_north_rad: f64,
    #[serde(default)]
    pub family_symbols: Vec<FamilySymbolRecord>,
    #[serde(default)]
    pub elements: Vec<BimElement>,
}

pub const ELEM_TABLE_MAGIC: &[u8; 4] = b"NELT";
pub const PART_TABLE_MAGIC: &[u8; 4] = b"NPRT";
pub const HIST_TABLE_MAGIC: &[u8; 4] = b"NHST";

/// Encode `ElemTable` using exact `12` / `28` / `40`-byte record layout matching format year.
pub fn encode_elem_table(entries: &[ElemTableEntry], format_year: u16) -> BimResult<Vec<u8>> {
    let is_64 = format_year >= 2024;
    let rec_width: u16 = if is_64 { 40 } else { 28 };
    let mut raw = Vec::with_capacity(16 + entries.len() * (rec_width as usize));
    raw.extend_from_slice(ELEM_TABLE_MAGIC);
    raw.extend_from_slice(&1u16.to_le_bytes());
    raw.extend_from_slice(&rec_width.to_le_bytes());
    raw.push(if is_64 { 64 } else { 32 });
    raw.extend_from_slice(&[0u8; 3]);
    raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for e in entries {
        if is_64 {
            // 40-byte layout: id(8) + part(4) + ep(4) + flags(4) + min/max f32(20? no: 5*4) -> store 3 f32 center + 2 f32 ext
            raw.extend_from_slice(&e.element_id.to_le_bytes());
            raw.extend_from_slice(&e.partition_id.to_le_bytes());
            raw.extend_from_slice(&e.episode.to_le_bytes());
            raw.extend_from_slice(&e.flags.to_le_bytes());
            let cx = ((e.bbox_ft[0] + e.bbox_ft[3]) * 0.5) as f32;
            let cy = ((e.bbox_ft[1] + e.bbox_ft[4]) * 0.5) as f32;
            let cz = ((e.bbox_ft[2] + e.bbox_ft[5]) * 0.5) as f32;
            let sx = (e.bbox_ft[3] - e.bbox_ft[0]).max(0.0) as f32;
            let sy = (e.bbox_ft[4] - e.bbox_ft[1]).max(0.0) as f32;
            raw.extend_from_slice(&cx.to_le_bytes());
            raw.extend_from_slice(&cy.to_le_bytes());
            raw.extend_from_slice(&cz.to_le_bytes());
            raw.extend_from_slice(&sx.to_le_bytes());
            raw.extend_from_slice(&sy.to_le_bytes());
        } else {
            // 28-byte layout: id(4) + part(4) + ep(4) + flags(4) + cx(4) + cy(4) + cz(4)
            raw.extend_from_slice(&(e.element_id as u32).to_le_bytes());
            raw.extend_from_slice(&e.partition_id.to_le_bytes());
            raw.extend_from_slice(&e.episode.to_le_bytes());
            raw.extend_from_slice(&e.flags.to_le_bytes());
            let cx = ((e.bbox_ft[0] + e.bbox_ft[3]) * 0.5) as f32;
            let cy = ((e.bbox_ft[1] + e.bbox_ft[4]) * 0.5) as f32;
            let cz = ((e.bbox_ft[2] + e.bbox_ft[5]) * 0.5) as f32;
            raw.extend_from_slice(&cx.to_le_bytes());
            raw.extend_from_slice(&cy.to_le_bytes());
            raw.extend_from_slice(&cz.to_le_bytes());
        }
    }
    encode_paged(&raw)
}

/// Detect `(record_width_bytes, is_64bit_ids)` from raw, `NELT`-framed, or real binary `Global/ElemTable`.
pub fn detect_elem_table_layout(raw: &[u8], format_year: u16) -> (usize, bool) {
    if let Ok((_, decoded)) = decode_auto(raw) {
        if decoded.len() >= 16 && &decoded[..4] == ELEM_TABLE_MAGIC {
            let rec_w = u16::from_le_bytes([decoded[6], decoded[7]]) as usize;
            let bits = decoded[8];
            if matches!(rec_w, 12 | 28 | 40) {
                return (rec_w, bits == 64);
            }
        }
    }
    if let Some((rec_w, is_64, _)) = crate::real_rvt::decode_real_elem_table(raw, format_year) {
        return (rec_w, is_64);
    }
    if format_year >= 2024 {
        (40, true)
    } else if format_year >= 2018 {
        (28, false)
    } else {
        (12, false)
    }
}

pub fn decode_elem_table(
    raw: &[u8],
    format_year: u16,
) -> BimResult<(usize, bool, Vec<ElemTableEntry>)> {
    let (_, decoded) = decode_auto(raw)?;
    if decoded.len() >= 16 && &decoded[..4] == ELEM_TABLE_MAGIC {
        let rec_w = u16::from_le_bytes([decoded[6], decoded[7]]) as usize;
        let is_64 = decoded[8] == 64;
        let count =
            u32::from_le_bytes([decoded[12], decoded[13], decoded[14], decoded[15]]) as usize;
        if !matches!(rec_w, 12 | 28 | 40) {
            return Err(BimError::corrupt_stream(format!(
                "Unexpected ElemTable record width {rec_w}"
            )));
        }
        let mut entries = Vec::with_capacity(count.min(200_000));
        let mut cur = 16usize;
        for _ in 0..count {
            if cur + rec_w > decoded.len() {
                break;
            }
            let b = &decoded[cur..cur + rec_w];
            let (id, part, ep, flags, bbox_ft) = if rec_w == 40 {
                let id = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let part = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let ep = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                let flags = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
                let cx = f32::from_le_bytes([b[20], b[21], b[22], b[23]]) as f64;
                let cy = f32::from_le_bytes([b[24], b[25], b[26], b[27]]) as f64;
                let cz = f32::from_le_bytes([b[28], b[29], b[30], b[31]]) as f64;
                let sx = f32::from_le_bytes([b[32], b[33], b[34], b[35]]) as f64;
                let sy = f32::from_le_bytes([b[36], b[37], b[38], b[39]]) as f64;
                (
                    id,
                    part,
                    ep,
                    flags,
                    [
                        cx - sx * 0.5,
                        cy - sy * 0.5,
                        cz,
                        cx + sx * 0.5,
                        cy + sy * 0.5,
                        cz,
                    ],
                )
            } else if rec_w == 28 {
                let id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
                let part = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let ep = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let flags = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                let cx = f32::from_le_bytes([b[16], b[17], b[18], b[19]]) as f64;
                let cy = f32::from_le_bytes([b[20], b[21], b[22], b[23]]) as f64;
                let cz = f32::from_le_bytes([b[24], b[25], b[26], b[27]]) as f64;
                (id, part, ep, flags, [cx, cy, cz, cx, cy, cz])
            } else {
                let id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
                let part = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let ep = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                (id, part, ep, 0, [0.0; 6])
            };
            entries.push(ElemTableEntry {
                element_id: id,
                partition_id: part,
                episode: ep,
                flags,
                bbox_ft,
            });
            cur += rec_w;
        }
        return Ok((rec_w, is_64, entries));
    }
    if let Some(real) = crate::real_rvt::decode_real_elem_table(raw, format_year) {
        return Ok(real);
    }
    let (w, is_64) = detect_elem_table_layout(raw, format_year);
    Ok((w, is_64, Vec::new()))
}

pub fn encode_partition_table(entries: &[PartitionTableEntry]) -> BimResult<Vec<u8>> {
    let mut raw = Vec::from(&PART_TABLE_MAGIC[..]);
    let json = serde_json::to_vec(entries).map_err(|e| BimError::corrupt_stream(e.to_string()))?;
    raw.extend_from_slice(&json);
    encode_paged(&raw)
}

pub fn decode_partition_table(raw: &[u8]) -> Vec<PartitionTableEntry> {
    if let Ok((_, decoded)) = decode_auto(raw) {
        if decoded.len() >= 4 && &decoded[..4] == PART_TABLE_MAGIC {
            if let Ok(entries) = serde_json::from_slice::<Vec<PartitionTableEntry>>(&decoded[4..]) {
                return entries;
            }
        }
    }
    crate::real_rvt::decode_real_partition_table(raw)
}

pub fn encode_history(entries: &[HistoryRecord]) -> BimResult<Vec<u8>> {
    let mut raw = Vec::from(&HIST_TABLE_MAGIC[..]);
    let json = serde_json::to_vec(entries).map_err(|e| BimError::corrupt_stream(e.to_string()))?;
    raw.extend_from_slice(&json);
    encode_paged(&raw)
}

pub fn decode_history(raw: &[u8]) -> Vec<HistoryRecord> {
    let Ok((_, decoded)) = decode_auto(raw) else {
        return Vec::new();
    };
    if decoded.len() >= 4 && &decoded[..4] == HIST_TABLE_MAGIC {
        if let Ok(entries) = serde_json::from_slice::<Vec<HistoryRecord>>(&decoded[4..]) {
            return entries;
        }
    }
    Vec::new()
}

pub fn encode_partition_payload(payload: &PartitionPayload) -> BimResult<Vec<u8>> {
    let json = serde_json::to_vec(payload).map_err(|e| BimError::corrupt_stream(e.to_string()))?;
    encode_paged(&json)
}

pub fn decode_partition_payload(raw: &[u8]) -> Option<PartitionPayload> {
    let (_, decoded) = decode_auto(raw).ok()?;
    serde_json::from_slice::<PartitionPayload>(&decoded).ok()
}

/// Normalize a family/type name into a canonical 3D fixture kind if recognized.
pub fn classify_fixture_kind(family_name: &str, type_name: &str, category: &str) -> Option<String> {
    let s = format!("{family_name} {type_name} {category}").to_ascii_lowercase();
    let he = format!("{family_name} {type_name} {category}");
    if s.contains("rug") || s.contains("carpet") || he.contains("שטיח") {
        Some("rug".into())
    } else if s.contains("fhr")
        || s.contains("fire hose")
        || s.contains("hose reel")
        || s.contains("fire cabinet")
        || s.contains("hydrant")
        || s.contains("extinguisher")
        || he.contains("כיבוי")
        || he.contains("גלגלון")
        || he.contains("ע.כ.א")
    {
        Some("shelf".into())
    } else if s.contains("washer")
        || s.contains("washing")
        || s.contains("wash-dry")
        || s.contains("dryer")
        || s.contains("laundry")
        || he.contains("מכונת כביסה")
        || he.contains("כביסה")
        || he.contains("מייבש")
    {
        Some("washer".into())
    } else if s.contains("toilet") || s.contains("wc") || s.contains("asla") || he.contains("אסל")
    {
        Some("wc".into())
    } else if s.contains("bathtub") || s.contains("bath") || he.contains("אמבט") {
        Some("bath".into())
    } else if s.contains("shower") || he.contains("מקלח") {
        Some("shower".into())
    } else if (s.contains("kitchen") && s.contains("sink")) || he.contains("כיור מטבח") {
        Some("kitchen_sink".into())
    } else if s.contains("kitchen") || he.contains("מטבח") {
        Some("kitchen_counter".into())
    } else if s.contains("vanity") {
        Some("vanity_sink".into())
    } else if s.contains("sink")
        || s.contains("basin")
        || s.contains("lavatory")
        || he.contains("כיור")
    {
        Some("basin".into())
    } else if s.contains("double") && s.contains("bed") || he.contains("מיטה זוגית") {
        Some("bed_double".into())
    } else if s.contains("bed") || he.contains("מיטה") {
        Some("bed_single".into())
    } else if s.contains("sofa") || s.contains("couch") || he.contains("ספה") {
        Some("sofa".into())
    } else if s.contains("armchair") || he.contains("כורסא") || he.contains("כורסה") {
        Some("armchair".into())
    } else if s.contains("chair")
        || s.contains("stool")
        || he.contains("כסא")
        || he.contains("כיסא")
        || he.contains("שרפרף")
    {
        Some("chair".into())
    } else if s.contains("dining") || s.contains("parallel 45") || he.contains("פינת אוכל")
    {
        Some("dining_table".into())
    } else if s.contains("desk") || he.contains("שולחן עבודה") {
        Some("desk".into())
    } else if s.contains("round") && s.contains("table") {
        Some("coffee_table_round".into())
    } else if s.contains("flat screen")
        || s.contains("television")
        || (s.contains("tv")
            && !s.contains("media")
            && !s.contains("console")
            && !s.contains("stand"))
    {
        Some("tv".into())
    } else if s.contains("rangehood")
        || s.contains("range hood")
        || s.contains("cooker hood")
        || s.contains("extractor hood")
        || he.contains("קולט אדים")
    {
        Some("light".into())
    } else if s.contains("vase")
        || s.contains("flower")
        || s.contains("wine bottle")
        || s.contains("plant")
        || he.contains("עציץ")
        || he.contains("אגרטל")
    {
        Some("plant".into())
    } else if s.contains("oven") || s.contains("microwave") || he.contains("תנור") {
        Some("shelf".into())
    } else if s.contains("tv") || s.contains("media") || he.contains("מזנון") {
        Some("media_console".into())
    } else if s.contains("stove")
        || s.contains("cooktop")
        || s.contains("hob")
        || s.contains("gas range")
        || s.contains("kitchen range")
        || he.contains("כיריים")
    {
        Some("stove".into())
    } else if s.contains("fridge") || s.contains("refrigerator") || he.contains("מקרר") {
        Some("refrigerator".into())
    } else if s.contains("cabinet") || s.contains("wardrobe") || he.contains("ארון") {
        Some("cabinet".into())
    } else if s.contains("ladder") || he.contains("סולם") {
        Some("ladder".into())
    } else {
        None
    }
}

pub fn ft_to_m(ft: f64) -> f64 {
    (ft * FEET_TO_METRES * 10_000.0).round() / 10_000.0
}

pub fn m_to_ft(m: f64) -> f64 {
    m / FEET_TO_METRES
}

pub fn element_bbox_m(el: &BimElement, base_z: f64) -> [f64; 6] {
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let h = el.height_m.unwrap_or(0.0);

    for p in el.line_xy.iter().chain(el.polygon_xy.iter()) {
        min_x = min_x.min(p[0]);
        min_y = min_y.min(p[1]);
        max_x = max_x.max(p[0]);
        max_y = max_y.max(p[1]);
    }
    if let Some(g) = &el.grep {
        for v in &g.vertices {
            min_x = min_x.min(v[0]);
            min_y = min_y.min(v[1]);
            max_x = max_x.max(v[0]);
            max_y = max_y.max(v[1]);
        }
    }
    if !min_x.is_finite() {
        return [0.0, 0.0, base_z, 0.0, 0.0, base_z + h];
    }
    let pad = el.thickness_m.unwrap_or(0.0) * 0.5;
    [
        min_x - pad,
        min_y - pad,
        base_z,
        max_x + pad,
        max_y + pad,
        base_z + h,
    ]
}
