//! Canonical JSON lowering and high-level container inspection / read APIs.

use crate::cfbf::CfbfDocument;
use crate::db::{
    decode_elem_table, decode_history, decode_partition_payload, decode_partition_table,
    element_bbox_m, BimElement, BimElementKind, FamilySymbolRecord, Val,
};
use crate::error::BimResult;
use crate::grep::{
    project_storey_plan_2d, regenerate_element_grep, GRepGeometry, PlanProjection2D,
};
use crate::metadata::{
    check_not_encrypted, extract_preview_info, is_verified_write_version, parse_basic_file_info,
    parse_part_atom, parse_transmission_data, BasicFileInfo, LinkedModelRef, PartAtomInfo,
    PreviewInfo,
};
use crate::schema::{parse_formats_latest, SchemaRegistry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReportEntry {
    pub code: String,
    pub severity: String, // "info" | "warning" | "error"
    pub message_he: String,
    pub message_en: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub format: String,
    pub format_year: u16,
    pub file_kind: String,
    pub is_workshared: bool,
    pub is_64bit_element_ids: bool,
    pub verified_write_supported: bool,
    pub detached_from_central: bool,
    pub elem_record_width: usize,
    pub total_elements: usize,
    pub opaque_elements: usize,
    pub stream_count: usize,
    pub linked_models: usize,
    pub entries: Vec<FileReportEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BimInspection {
    pub engine: String,
    pub engine_version: String,
    pub container_version: String,
    pub basic_file_info: BasicFileInfo,
    pub preview: Option<PreviewInfo>,
    pub linked_models: Vec<LinkedModelRef>,
    pub part_atom: Option<PartAtomInfo>,
    pub schema_class_count: usize,
    pub elem_record_width: usize,
    pub elem_table_count: usize,
    pub partition_count: usize,
    pub stream_paths: Vec<String>,
    pub file_report: FileReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalStorey {
    pub id: String,
    pub name: String,
    pub elevation_m: Val<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height_m: Option<Val<f64>>,
    pub order: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalWall {
    pub id: String,
    pub storey_id: Option<String>,
    pub name: String,
    pub line_xy: Vec<[f64; 2]>,
    pub thickness_m: f64,
    pub height_m: f64,
    #[serde(default)]
    pub base_offset_m: f64,
    pub structural_role: String,
    pub is_external: bool,
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<GRepGeometry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalOpening {
    pub id: String,
    pub kind: String, // "door" | "window"
    pub storey_id: Option<String>,
    pub host_id: Option<String>,
    pub name: String,
    pub position_xy: [f64; 2],
    pub width_m: f64,
    pub height_m: f64,
    pub sill_m: f64,
    pub rotation_rad: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSlab {
    pub id: String,
    pub kind: String, // "floor" | "ceiling" | "roof"
    pub storey_id: Option<String>,
    pub name: String,
    pub polygon_xy: Vec<[f64; 2]>,
    #[serde(default)]
    pub holes_xy: Vec<Vec<[f64; 2]>>,
    pub thickness_m: f64,
    pub elevation_offset_m: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<GRepGeometry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalStair {
    pub id: String,
    pub storey_id: Option<String>,
    pub name: String,
    pub polygon_xy: Vec<[f64; 2]>,
    pub width_m: f64,
    pub height_m: f64,
    pub riser_count: u32,
    pub tread_depth_m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalRailing {
    pub id: String,
    pub storey_id: Option<String>,
    pub name: String,
    pub line_xy: Vec<[f64; 2]>,
    pub height_m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSpace {
    pub id: String,
    pub storey_id: Option<String>,
    pub name: String,
    pub polygon_xy: Vec<[f64; 2]>,
    pub area_sqm: f64,
    pub height_m: Option<f64>,
    #[serde(default)]
    pub parameters: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalFixture {
    pub id: String,
    pub storey_id: Option<String>,
    pub name: String,
    pub family_name: String,
    pub type_name: String,
    pub fixture_kind: String,
    pub position_xy: [f64; 2],
    pub width_m: f64,
    pub depth_m: f64,
    pub height_m: f64,
    pub sill_m: f64,
    pub rotation_rad: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<GRepGeometry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueElementRecord {
    pub id: String,
    pub element_id: u64,
    pub category: String,
    pub name: String,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalDimensionSegment {
    pub value_m: f64,
    pub start_xy: [f64; 2],
    pub end_xy: [f64; 2],
    pub mid_xy: [f64; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_start_xy: Option<[f64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_end_xy: Option<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalDimension {
    pub id: String,
    pub storey_id: Option<String>,
    pub elevation_m: f64,
    pub dir_xy: [f64; 2],
    pub line_anchor_xy: [f64; 2],
    pub witnesses_xy: Vec<[f64; 2]>,
    pub segments: Vec<CanonicalDimensionSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalGrid {
    pub id: String,
    pub name: String,
    pub start_xy: [f64; 2],
    pub end_xy: [f64; 2],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalTextNote {
    pub id: String,
    pub storey_id: Option<String>,
    pub position_xy: [f64; 2],
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSpotElevation {
    pub id: String,
    pub storey_id: Option<String>,
    pub position_xy: [f64; 2],
    pub elevation_m: f64,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalDocument {
    pub schema_version: String,
    pub source_format: String,
    pub format_year: u16,
    pub file_kind: String,
    pub basic_file_info: BasicFileInfo,
    pub preview: Option<PreviewInfo>,
    pub linked_models: Vec<LinkedModelRef>,
    pub part_atom: Option<PartAtomInfo>,
    pub survey_offset_m: [f64; 3],
    pub true_north_rad: f64,
    pub schema_registry: SchemaRegistry,
    pub storeys: Vec<CanonicalStorey>,
    pub walls: Vec<CanonicalWall>,
    pub openings: Vec<CanonicalOpening>,
    pub slabs: Vec<CanonicalSlab>,
    pub roofs: Vec<CanonicalSlab>,
    pub stairs: Vec<CanonicalStair>,
    pub railings: Vec<CanonicalRailing>,
    pub spaces: Vec<CanonicalSpace>,
    pub fixtures: Vec<CanonicalFixture>,
    pub family_symbols: Vec<FamilySymbolRecord>,
    #[serde(default)]
    pub dimensions: Vec<CanonicalDimension>,
    #[serde(default)]
    pub grids: Vec<CanonicalGrid>,
    #[serde(default)]
    pub text_notes: Vec<CanonicalTextNote>,
    #[serde(default)]
    pub spot_elevations: Vec<CanonicalSpotElevation>,
    pub opaque_elements: Vec<OpaqueElementRecord>,
    pub plan_projections_2d: Vec<PlanProjection2D>,
    pub file_report: FileReport,
    /// Full typed element array retained for lossless export/re-lowering.
    #[serde(default)]
    pub elements: Vec<BimElement>,
}

/// Inspect container metadata without hydrating full 3D meshes.
pub fn inspect_bim_bytes(raw: &[u8], file_ext_hint: &str) -> BimResult<BimInspection> {
    let cfbf = CfbfDocument::parse(raw)?;
    check_not_encrypted(&cfbf)?;

    let basic_file_info = cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, file_ext_hint))
        .unwrap_or_else(|| parse_basic_file_info(&[], file_ext_hint));

    let preview = extract_preview_info(&cfbf);
    let linked_models = cfbf
        .get_stream_case_insensitive("TransmissionData")
        .map(|(_, b)| parse_transmission_data(b))
        .unwrap_or_default();
    let part_atom = cfbf
        .get_stream_case_insensitive("PartAtom")
        .map(|(_, b)| parse_part_atom(b));
    let schema = cfbf
        .get_stream_case_insensitive("Formats/Latest")
        .map(|(_, b)| parse_formats_latest(b, basic_file_info.format_year))
        .unwrap_or_default();

    let (elem_record_width, _is_64, elem_entries) = cfbf
        .get_stream_case_insensitive("Global/ElemTable")
        .map(|(_, b)| decode_elem_table(b, basic_file_info.format_year))
        .transpose()?
        .unwrap_or((
            if basic_file_info.format_year >= 2024 {
                40
            } else {
                28
            },
            basic_file_info.is_64bit_element_ids,
            Vec::new(),
        ));

    let part_entries = cfbf
        .get_stream_case_insensitive("Global/PartitionTable")
        .map(|(_, b)| decode_partition_table(b))
        .unwrap_or_default();

    let stream_paths: Vec<String> = cfbf
        .stream_paths()
        .into_iter()
        .map(|s| s.to_string())
        .collect();

    let mut report_entries = Vec::new();
    let verified_write = is_verified_write_version(basic_file_info.format_year);
    if !verified_write {
        report_entries.push(FileReportEntry {
            code: "write_disabled_unverified_year".into(),
            severity: "warning".into(),
            message_he: format!(
                "גרסת הפורמט {} זמינה לקריאה ולייצוא פתוח בלבד; כתיבה בינארית ישירה מושבתת עד לאימות מלא.",
                basic_file_info.format_year
            ),
            message_en: format!(
                "Format year {} is readable and exportable to open formats; direct binary write is disabled until verified.",
                basic_file_info.format_year
            ),
            element_id: None,
        });
    }
    if basic_file_info.is_workshared {
        report_entries.push(FileReportEntry {
            code: "workshared_model".into(),
            severity: "info".into(),
            message_he: "זוהה מודל שיתופי (Workshared); בכתיבה ייווצר עותק עצמאי מנותק מהקובץ המרכזי.".into(),
            message_en: "Workshared model detected; writing will produce a detached standalone copy.".into(),
            element_id: None,
        });
    }
    if !linked_models.is_empty() {
        report_entries.push(FileReportEntry {
            code: "external_links_present".into(),
            severity: "info".into(),
            message_he: format!("נמצאו {} קישורים חיצוניים במודל.", linked_models.len()),
            message_en: format!(
                "{} external linked references found in container.",
                linked_models.len()
            ),
            element_id: None,
        });
    }

    let file_report = FileReport {
        format: file_ext_hint.to_ascii_lowercase(),
        format_year: basic_file_info.format_year,
        file_kind: basic_file_info.file_kind.clone(),
        is_workshared: basic_file_info.is_workshared,
        is_64bit_element_ids: basic_file_info.is_64bit_element_ids,
        verified_write_supported: verified_write,
        detached_from_central: false,
        elem_record_width,
        total_elements: elem_entries.len(),
        opaque_elements: part_entries.iter().filter(|p| p.is_opaque).count(),
        stream_count: stream_paths.len(),
        linked_models: linked_models.len(),
        entries: report_entries,
    };

    Ok(BimInspection {
        engine: "nimer-bim-codec".into(),
        engine_version: env!("CARGO_PKG_VERSION").into(),
        container_version: match cfbf.version {
            crate::cfbf::CfbfVersion::V3 => "cfbf-v3".into(),
            crate::cfbf::CfbfVersion::V4 => "cfbf-v4".into(),
        },
        basic_file_info,
        preview,
        linked_models,
        part_atom,
        schema_class_count: schema.classes.len(),
        elem_record_width,
        elem_table_count: elem_entries.len(),
        partition_count: part_entries.len(),
        stream_paths,
        file_report,
    })
}

/// Fully read a `.rvt` / `.rfa` / `.rte` container into a `CanonicalDocument`.
pub fn read_bim_bytes(raw: &[u8], file_ext_hint: &str) -> BimResult<CanonicalDocument> {
    let cfbf = CfbfDocument::parse(raw)?;
    check_not_encrypted(&cfbf)?;

    let basic_file_info = cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, file_ext_hint))
        .unwrap_or_else(|| parse_basic_file_info(&[], file_ext_hint));
    let preview = extract_preview_info(&cfbf);
    let linked_models = cfbf
        .get_stream_case_insensitive("TransmissionData")
        .map(|(_, b)| parse_transmission_data(b))
        .unwrap_or_default();
    let part_atom = cfbf
        .get_stream_case_insensitive("PartAtom")
        .map(|(_, b)| parse_part_atom(b));
    let schema_registry = cfbf
        .get_stream_case_insensitive("Formats/Latest")
        .map(|(_, b)| parse_formats_latest(b, basic_file_info.format_year))
        .unwrap_or_default();

    let (elem_record_width, _is_64, _elem_entries) = cfbf
        .get_stream_case_insensitive("Global/ElemTable")
        .map(|(_, b)| decode_elem_table(b, basic_file_info.format_year))
        .transpose()?
        .unwrap_or((
            if basic_file_info.format_year >= 2024 {
                40
            } else {
                28
            },
            basic_file_info.is_64bit_element_ids,
            Vec::new(),
        ));

    let _history = cfbf
        .get_stream_case_insensitive("Global/History")
        .map(|(_, b)| decode_history(b))
        .unwrap_or_default();

    let mut elements = Vec::new();
    let mut family_symbols = Vec::new();
    let mut dimensions: Vec<CanonicalDimension> = Vec::new();
    let mut grids: Vec<CanonicalGrid> = Vec::new();
    let mut text_notes: Vec<CanonicalTextNote> = Vec::new();
    let mut spot_elevations: Vec<CanonicalSpotElevation> = Vec::new();
    let mut survey_offset_m = [0.0f64; 3];
    let mut true_north_rad = 0.0f64;
    let mut report_entries = Vec::new();

    let mut opaque_partition_count = 0usize;
    let mut seen_idx_by_eid: BTreeMap<u64, usize> = BTreeMap::new();
    let mut replaced_ids: BTreeMap<String, String> = BTreeMap::new();
    let valid_eids: std::collections::BTreeSet<u64> = _elem_entries
        .iter()
        .map(|e| e.element_id)
        .filter(|&id| id > 10)
        .collect();
    let mut global_graph = crate::real_rvt::GlobalLabelGraph::default();
    let mut part_paths: Vec<&str> = cfbf
        .stream_paths()
        .into_iter()
        .filter(|p| p.starts_with("Partitions/"))
        .collect();
    part_paths.sort_by_key(|p| {
        let n = p.rsplit('/').next().and_then(|s| s.parse::<u64>().ok());
        (n.is_none(), n.unwrap_or(0), *p)
    });
    for &path in &part_paths {
        if let Some(bytes) = cfbf.get_stream(path) {
            if decode_partition_payload(bytes).is_none() {
                crate::real_rvt::prescan_real_partition_labels(
                    bytes,
                    basic_file_info.is_64bit_element_ids,
                    if valid_eids.is_empty() {
                        None
                    } else {
                        Some(&valid_eids)
                    },
                    &mut global_graph,
                );
            }
        }
    }
    crate::real_rvt::finalize_global_label_graph(&mut global_graph);
    for path in part_paths {
        let Some(bytes) = cfbf.get_stream(path) else {
            continue;
        };
        if let Some(payload) = decode_partition_payload(bytes) {
            if payload.survey_offset_m != [0.0, 0.0, 0.0] {
                survey_offset_m = payload.survey_offset_m;
            }
            if payload.true_north_rad != 0.0 {
                true_north_rad = payload.true_north_rad;
            }
            family_symbols.extend(payload.family_symbols);
            elements.extend(payload.elements);
        } else if let Some(real_part) = crate::real_rvt::decode_real_partition_with_graph(
            bytes,
            path,
            basic_file_info.format_year,
            basic_file_info.is_64bit_element_ids,
            if valid_eids.is_empty() {
                None
            } else {
                Some(&valid_eids)
            },
            Some(&global_graph),
        ) {
            family_symbols.extend(real_part.family_symbols);
            dimensions.extend(real_part.dimensions);
            grids.extend(real_part.grids);
            text_notes.extend(real_part.text_notes);
            spot_elevations.extend(real_part.spot_elevations);
            for mut el in real_part.elements {
                if !el.is_opaque && el.element_id > 10 {
                    if let Some(&prev_idx) = seen_idx_by_eid.get(&el.element_id) {
                        let prev = &elements[prev_idx];
                        let old_id = prev.id.clone();
                        if old_id != el.id {
                            replaced_ids.insert(old_id, el.id.clone());
                        }
                        let new_generic =
                            is_generic_element_name(&el.name, el.element_id, &el.kind);
                        let prev_generic =
                            is_generic_element_name(&prev.name, prev.element_id, &prev.kind);
                        if new_generic && !prev_generic {
                            el.name = prev.name.clone();
                            el.type_name = prev.type_name.clone().or(el.type_name);
                            el.family_name = prev.family_name.clone().or(el.family_name);
                        }
                        if !el.parameters.contains_key("room_number") {
                            if let Some(rn) = prev.parameters.get("room_number") {
                                el.parameters.insert("room_number".into(), rn.clone());
                            }
                        }
                        if !el.parameters.contains_key("is_mamad") {
                            if let Some(im) = prev.parameters.get("is_mamad") {
                                el.parameters.insert("is_mamad".into(), im.clone());
                            }
                        }
                        let prev_tight = prev
                            .parameters
                            .get("has_tight_bb")
                            .and_then(|v| v.as_bool())
                            == Some(true);
                        let new_tight = el.parameters.get("has_tight_bb").and_then(|v| v.as_bool())
                            == Some(true);
                        let same_spot = matches!(
                            (prev.line_xy.first(), el.line_xy.first()),
                            (Some(a), Some(b)) if (a[0] - b[0]).hypot(a[1] - b[1]) <= 0.8
                        );
                        let prev_area = prev.width_m.unwrap_or(0.0) * prev.depth_m.unwrap_or(0.0);
                        let new_area = el.width_m.unwrap_or(0.0) * el.depth_m.unwrap_or(0.0);
                        if matches!(prev.kind, BimElementKind::Fixture)
                            && prev_tight
                            && !new_tight
                            && same_spot
                            && prev_area <= new_area + 1e-4
                        {
                            el.line_xy = prev.line_xy.clone();
                            el.width_m = prev.width_m;
                            el.depth_m = prev.depth_m;
                            el.height_m = prev.height_m;
                            el.sill_m = prev.sill_m;
                            el.rotation_rad = prev.rotation_rad;
                            el.grep = prev.grep.clone();
                            el.parameters
                                .insert("has_tight_bb".into(), serde_json::json!(true));
                        }
                        elements[prev_idx] = el;
                        continue;
                    }
                    seen_idx_by_eid.insert(el.element_id, elements.len());
                }
                elements.push(el);
            }
            if real_part.survey_offset_m != [0.0, 0.0, 0.0] && survey_offset_m == [0.0, 0.0, 0.0] {
                survey_offset_m = real_part.survey_offset_m;
            }
            if real_part.truncated {
                report_entries.push(FileReportEntry {
                    code: "partition_element_limit".into(),
                    severity: "warning".into(),
                    message_he: format!(
                        "המקטע '{path}' הגיע למגבלת 60,000 רכיבים וחלק מהרכיבים הנוספים לא נכללו."
                    ),
                    message_en: format!(
                        "Partition '{path}' reached the 60,000-element limit; additional elements were truncated."
                    ),
                    element_id: None,
                });
            }
            opaque_partition_count += real_part.opaque_record_count;
            if real_part.opaque_record_count > 0 {
                report_entries.push(FileReportEntry {
                    code: "opaque_records_preserved".into(),
                    severity: "info".into(),
                    message_he: format!(
                        "{} רשומות מערכת ב-'{path}' נשמרו ללא שינוי לצורך שמירה חוזרת בטוחה.",
                        real_part.opaque_record_count
                    ),
                    message_en: format!(
                        "{} internal/system records in '{path}' preserved verbatim for safe round-trip.",
                        real_part.opaque_record_count
                    ),
                    element_id: None,
                });
            }
        } else {
            // Preserve unreadable partition transparently as an opaque element entry.
            let eid = 900_000u64 + (elements.len() as u64);
            let mut hex_preview = String::new();
            for b in bytes.iter().take(64) {
                use std::fmt::Write;
                let _ = write!(&mut hex_preview, "{b:02x}");
            }
            elements.push(BimElement {
                id: format!("opaque-part-{}", path.replace('/', "_")),
                element_id: eid,
                unique_id: format!("opaque-{eid}"),
                kind: BimElementKind::UnknownOpaque,
                category: "OpaquePartition".into(),
                name: format!("Preserved stream {path}"),
                storey_id: None,
                family_symbol_id: None,
                family_name: None,
                type_name: None,
                host_id: None,
                structural_role: None,
                is_external: false,
                locked: true,
                is_opaque: true,
                original_blob_hex: Some(hex_preview),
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
            });
            report_entries.push(FileReportEntry {
                code: "opaque_partition_preserved".into(),
                severity: "warning".into(),
                message_he: format!("המקטע '{path}' נשמר כמות שהוא ללא שינוי."),
                message_en: format!("Partition '{path}' was preserved verbatim as opaque data."),
                element_id: None,
            });
        }
    }

    // Synthesize a clean preview fixture (or sample host wall + door/window) for standalone
    // `.rfa` family containers whose legacy binary partition exposes no placed project elements.
    let is_family_doc =
        basic_file_info.file_kind == "family" || file_ext_hint.eq_ignore_ascii_case("rfa");
    let has_placed_geom = elements.iter().any(|e| {
        matches!(
            e.kind,
            BimElementKind::Wall
                | BimElementKind::CurtainWall
                | BimElementKind::Floor
                | BimElementKind::Roof
                | BimElementKind::Door
                | BimElementKind::Window
                | BimElementKind::Fixture
                | BimElementKind::Column
                | BimElementKind::Beam
        )
    });
    if is_family_doc && !has_placed_geom {
        let fam_stem = part_atom
            .as_ref()
            .map(|p| p.family_name.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                let p = basic_file_info.last_save_path.replace('\\', "/");
                p.rsplit('/')
                    .next()
                    .and_then(|n| n.strip_suffix(".rfa").or_else(|| n.strip_suffix(".RFA")))
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "Family Preview".into());
        let fam_cat = part_atom
            .as_ref()
            .map(|p| p.category.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "OST_Furniture".into());
        let fam_kind = crate::db::classify_fixture_kind(&fam_stem, &fam_stem, &fam_cat)
            .unwrap_or_else(|| "furniture".into());
        let lvl_id = "lvl-0".to_string();
        if !elements
            .iter()
            .any(|e| matches!(e.kind, BimElementKind::Level))
        {
            elements.push(BimElement {
                id: lvl_id.clone(),
                element_id: 1,
                unique_id: format!("uid-{lvl_id}"),
                kind: BimElementKind::Level,
                category: "OST_Levels".into(),
                name: "Level 1".into(),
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
                elevation_m: Some(0.0),
                height_m: Some(3.0),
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
            });
        }
        let stem_low = fam_stem.to_ascii_lowercase();
        let sym_id = "sym-rfa-preview".to_string();
        let (w_m, d_m, h_m) = if stem_low.contains("door") || fam_stem.contains("דלת") {
            (0.90, 0.20, 2.10)
        } else if stem_low.contains("window") || fam_stem.contains("חלון") {
            (1.20, 0.20, 1.20)
        } else {
            (1.40, 0.75, 0.76)
        };
        family_symbols.push(crate::db::FamilySymbolRecord {
            id: sym_id.clone(),
            family_name: fam_stem.clone(),
            type_name: fam_stem.clone(),
            category: fam_cat.clone(),
            fixture_kind: Some(fam_kind.clone()),
            width_m: Some(w_m),
            height_m: Some(h_m),
            depth_m: Some(d_m),
            formulas: BTreeMap::new(),
            solid_forms: Vec::new(),
        });
        if stem_low.contains("door")
            || fam_stem.contains("דלת")
            || stem_low.contains("window")
            || fam_stem.contains("חלון")
        {
            let is_win = stem_low.contains("window") || fam_stem.contains("חלון");
            elements.push(BimElement {
                id: "rfa-host-wall".into(),
                element_id: 10,
                unique_id: "uid-rfa-host-wall".into(),
                kind: BimElementKind::Wall,
                category: "OST_Walls".into(),
                name: "Sample Host Wall".into(),
                storey_id: Some(lvl_id.clone()),
                family_symbol_id: None,
                family_name: Some("Basic Wall".into()),
                type_name: Some("Sample 200mm".into()),
                host_id: None,
                structural_role: Some("partition".into()),
                is_external: false,
                locked: false,
                is_opaque: false,
                original_blob_hex: None,
                elevation_m: Some(0.0),
                height_m: Some(2.80),
                thickness_m: Some(0.20),
                width_m: None,
                depth_m: None,
                sill_m: None,
                rotation_rad: None,
                fixture_kind: None,
                line_xy: vec![[-1.5, 0.0], [1.5, 0.0]],
                polygon_xy: Vec::new(),
                holes_xy: Vec::new(),
                layers: Vec::new(),
                riser_count: None,
                tread_depth_m: None,
                parameters: BTreeMap::new(),
                grep: None,
            });
            elements.push(BimElement {
                id: "rfa-preview-opening".into(),
                element_id: 11,
                unique_id: "uid-rfa-preview-opening".into(),
                kind: if is_win {
                    BimElementKind::Window
                } else {
                    BimElementKind::Door
                },
                category: if is_win {
                    "OST_Windows".into()
                } else {
                    "OST_Doors".into()
                },
                name: fam_stem.clone(),
                storey_id: Some(lvl_id),
                family_symbol_id: Some(sym_id),
                family_name: Some(fam_stem.clone()),
                type_name: Some(fam_stem),
                host_id: Some("rfa-host-wall".into()),
                structural_role: None,
                is_external: false,
                locked: false,
                is_opaque: false,
                original_blob_hex: None,
                elevation_m: None,
                height_m: Some(h_m),
                thickness_m: None,
                width_m: Some(w_m),
                depth_m: None,
                sill_m: Some(if is_win { 0.90 } else { 0.0 }),
                rotation_rad: Some(0.0),
                fixture_kind: None,
                line_xy: vec![[0.0, 0.0]],
                polygon_xy: Vec::new(),
                holes_xy: Vec::new(),
                layers: Vec::new(),
                riser_count: None,
                tread_depth_m: None,
                parameters: BTreeMap::new(),
                grep: None,
            });
        } else {
            elements.push(BimElement {
                id: "rfa-preview-fixture".into(),
                element_id: 10,
                unique_id: "uid-rfa-preview-fixture".into(),
                kind: BimElementKind::Fixture,
                category: fam_cat,
                name: fam_stem.clone(),
                storey_id: Some(lvl_id),
                family_symbol_id: Some(sym_id),
                family_name: Some(fam_stem.clone()),
                type_name: Some(fam_stem),
                host_id: None,
                structural_role: None,
                is_external: false,
                locked: false,
                is_opaque: false,
                original_blob_hex: None,
                elevation_m: Some(0.0),
                height_m: Some(h_m),
                thickness_m: None,
                width_m: Some(w_m),
                depth_m: Some(d_m),
                sill_m: Some(0.0),
                rotation_rad: Some(0.0),
                fixture_kind: Some(fam_kind),
                line_xy: vec![[0.0, 0.0]],
                polygon_xy: Vec::new(),
                holes_xy: Vec::new(),
                layers: Vec::new(),
                riser_count: None,
                tread_depth_m: None,
                parameters: BTreeMap::new(),
                grep: None,
            });
        }
        report_entries.push(FileReportEntry {
            code: "rfa_preview_synthesized".into(),
            severity: "info".into(),
            message_he: "נוצרה תצוגה מקדימה של משפחת RFA לתצוגה דו־ממדית ותלת־ממדית.".into(),
            message_en: "Synthesized an RFA family preview for 2D and 3D inspection.".into(),
            element_id: None,
        });
    }

    if !replaced_ids.is_empty() {
        for el in &mut elements {
            if let Some(sid) = &el.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = replaced_ids.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                el.storey_id = Some(cur);
            }
            if let Some(hid) = &el.host_id {
                let mut cur = hid.clone();
                for _ in 0..8 {
                    if let Some(next) = replaced_ids.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                el.host_id = Some(cur);
            }
        }
        for dim in &mut dimensions {
            if let Some(sid) = &dim.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = replaced_ids.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                dim.storey_id = Some(cur);
            }
        }
        for tn in &mut text_notes {
            if let Some(sid) = &tn.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = replaced_ids.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                tn.storey_id = Some(cur);
            }
        }
        for sp in &mut spot_elevations {
            if let Some(sid) = &sp.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = replaced_ids.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                sp.storey_id = Some(cur);
            }
        }
    }

    // Build level lookup (deduplicated within 0.18 m, or 0.45 m for same-named structural/FFL
    // datums preferring majority vote count) and ensure every non-opaque element has cached GRep geometry.
    let norm_lvl_name = |s: &str| {
        crate::real_rvt::normalize_hebrew_bim_text(s)
            .trim()
            .to_ascii_lowercase()
    };
    let is_gen_lvl = |s: &str| {
        let l = s.trim().to_ascii_lowercase();
        l.starts_with("level ") || l.is_empty()
    };
    let mut raw_levels: Vec<(String, String, f64)> = elements
        .iter()
        .filter(|e| matches!(e.kind, BimElementKind::Level))
        .map(|e| (e.id.clone(), e.name.clone(), e.elevation_m.unwrap_or(0.0)))
        .collect();
    let mut lvl_votes: BTreeMap<(String, i64), usize> = BTreeMap::new();
    for (_, name, z) in &raw_levels {
        *lvl_votes
            .entry((norm_lvl_name(name), (z * 20.0).round() as i64))
            .or_insert(0) += 1;
    }
    let vote_of = |name: &str, z: f64| -> usize {
        lvl_votes
            .get(&(norm_lvl_name(name), (z * 20.0).round() as i64))
            .copied()
            .unwrap_or(0)
    };
    raw_levels.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
    let mut level_remap: BTreeMap<String, String> = BTreeMap::new();
    let mut level_list: Vec<(String, String, f64)> = Vec::new();
    for lv in raw_levels {
        let lv_norm = norm_lvl_name(&lv.1);
        let lv_gen = is_gen_lvl(&lv.1);
        if let Some(ex) = level_list.iter_mut().find(|x| {
            let dz = (x.2 - lv.2).abs();
            dz <= 0.18 || (!lv_gen && norm_lvl_name(&x.1) == lv_norm && dz <= 0.45)
        }) {
            let ex_gen = is_gen_lvl(&ex.1);
            let lv_v = vote_of(&lv.1, lv.2);
            let ex_v = vote_of(&ex.1, ex.2);
            if lv_v > ex_v || (lv_v == ex_v && ex_gen && !lv_gen) {
                let old_id = ex.0.clone();
                let new_id = lv.0.clone();
                *ex = lv;
                level_remap.insert(old_id, new_id);
            } else {
                level_remap.insert(lv.0.clone(), ex.0.clone());
            }
        } else {
            level_list.push(lv);
        }
    }
    if !level_remap.is_empty() {
        for el in &mut elements {
            if let Some(sid) = &el.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = level_remap.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                el.storey_id = Some(cur);
            }
        }
        for dim in &mut dimensions {
            if let Some(sid) = &dim.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = level_remap.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                dim.storey_id = Some(cur);
            }
        }
        for tn in &mut text_notes {
            if let Some(sid) = &tn.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = level_remap.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                tn.storey_id = Some(cur);
            }
        }
        for sp in &mut spot_elevations {
            if let Some(sid) = &sp.storey_id {
                let mut cur = sid.clone();
                for _ in 0..8 {
                    if let Some(next) = level_remap.get(&cur) {
                        cur = next.clone();
                    } else {
                        break;
                    }
                }
                sp.storey_id = Some(cur);
            }
        }
    }

    let level_z: BTreeMap<String, f64> = level_list
        .iter()
        .map(|(id, _, z)| (id.clone(), *z))
        .collect();
    let level_id_by_eid: BTreeMap<u64, String> = level_list
        .iter()
        .filter_map(|(id, _, _)| {
            let eid = id.rsplit('-').next()?.parse::<u64>().ok()?;
            Some((eid, id.clone()))
        })
        .collect();
    for el in &mut elements {
        if matches!(el.kind, BimElementKind::Level) {
            continue;
        }
        let needs_fix = match el.storey_id.as_deref() {
            Some(sid) => !level_z.contains_key(sid),
            None => false,
        };
        if needs_fix {
            if let Some(sid) = el.storey_id.as_deref() {
                if let Some(eid) = sid.rsplit('-').next().and_then(|s| s.parse::<u64>().ok()) {
                    if let Some(canon_sid) = level_id_by_eid.get(&eid) {
                        el.storey_id = Some(canon_sid.clone());
                    }
                }
            }
        }
    }
    let remap_ann_sid = |sid_opt: &mut Option<String>| {
        if let Some(sid) = sid_opt.as_deref() {
            if !level_z.contains_key(sid) {
                if let Some(eid) = sid.rsplit('-').next().and_then(|s| s.parse::<u64>().ok()) {
                    if let Some(canon_sid) = level_id_by_eid.get(&eid) {
                        *sid_opt = Some(canon_sid.clone());
                    }
                }
            }
        }
    };
    for dim in &mut dimensions {
        remap_ann_sid(&mut dim.storey_id);
    }
    for tn in &mut text_notes {
        remap_ann_sid(&mut tn.storey_id);
    }
    for sp in &mut spot_elevations {
        remap_ann_sid(&mut sp.storey_id);
    }

    let mut storeys = Vec::with_capacity(level_list.len());
    for (idx, (id, name, z)) in level_list.iter().enumerate() {
        let height_m = level_list
            .get(idx + 1)
            .map(|(_, _, next_z)| Val::bim_import((next_z - z).max(0.0), "adjacent_level_delta"));
        storeys.push(CanonicalStorey {
            id: id.clone(),
            name: name.clone(),
            elevation_m: Val::bim_import(*z, "level_element"),
            height_m,
            order: idx,
        });
    }

    // Deduplicate coincident nested shared sub-components (e.g. shade boxes sitting at the exact
    // same XY center as their parent window on the same storey).
    let mut kept_openings: Vec<usize> = Vec::new();
    let mut drop_indices: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    let opening_rank = |el: &BimElement| -> (u8, u8, u8, u8, i64) {
        let low = el.name.to_ascii_lowercase();
        let non_sub = u8::from(
            !low.contains("shade box") && !el.name.contains("ארגז תריס") && low != "<none>",
        );
        let is_true_blast =
            u8::from(el.parameters.get("is_blast").and_then(|v| v.as_bool()) == Some(true));
        let has_heb = u8::from(
            el.name
                .chars()
                .any(|c| ('\u{05D0}'..='\u{05EA}').contains(&c)),
        );
        let non_gen = u8::from(!is_generic_element_name(&el.name, el.element_id, &el.kind));
        let area_mm = ((el.width_m.unwrap_or(0.0) * el.height_m.unwrap_or(0.0)) * 1000.0) as i64;
        (non_sub, is_true_blast, has_heb, non_gen, area_mm)
    };
    for idx in 0..elements.len() {
        if !matches!(
            elements[idx].kind,
            BimElementKind::Door | BimElementKind::Window
        ) {
            continue;
        }
        let Some(pos) = elements[idx].line_xy.first().copied() else {
            continue;
        };
        let mut matched: Option<usize> = None;
        for &prev_idx in &kept_openings {
            if elements[prev_idx].kind == elements[idx].kind
                && elements[prev_idx].storey_id == elements[idx].storey_id
            {
                if let Some(ppos) = elements[prev_idx].line_xy.first().copied() {
                    if (ppos[0] - pos[0]).hypot(ppos[1] - pos[1]) <= 0.18 {
                        matched = Some(prev_idx);
                        break;
                    }
                }
            }
        }
        if let Some(prev_idx) = matched {
            if opening_rank(&elements[idx]) > opening_rank(&elements[prev_idx]) {
                drop_indices.insert(prev_idx);
                if let Some(slot) = kept_openings.iter_mut().find(|x| **x == prev_idx) {
                    *slot = idx;
                }
            } else {
                drop_indices.insert(idx);
            }
        } else {
            kept_openings.push(idx);
        }
    }
    if !drop_indices.is_empty() {
        let mut i = 0usize;
        elements.retain(|_| {
            let keep = !drop_indices.contains(&i);
            i += 1;
            keep
        });
    }

    // Deduplicate and clip overlapping axis-aligned room bounding boxes per storey.
    clip_overlapping_room_boxes(&mut elements);

    // Anchor header-only plumbing fixtures whose accessibility clearance bbox was clamped without an insert point.
    anchor_clamped_header_only_plumbing_to_walls(&mut elements);

    // Elevate compact wall-hung hot-water cylinders (`tank` / `PF_Dud`) co-located above a floor washer.
    elevate_colocated_wall_hung_tanks(&mut elements);

    // Pre-compute wall opening void boxes so 3D wall GRreps include cutouts.
    let mut voids_by_host: BTreeMap<String, Vec<[f64; 6]>> = BTreeMap::new();
    for el in &elements {
        if matches!(el.kind, BimElementKind::Door | BimElementKind::Window) {
            if let (Some(hid), Some(pos)) = (&el.host_id, el.line_xy.first()) {
                let bz = el
                    .storey_id
                    .as_ref()
                    .and_then(|s| level_z.get(s))
                    .copied()
                    .unwrap_or(0.0);
                let hw = el.width_m.unwrap_or(0.90) * 0.5;
                let sill = el.sill_m.unwrap_or(0.0);
                let h = el.height_m.unwrap_or(2.10);
                voids_by_host.entry(hid.clone()).or_default().push([
                    pos[0] - hw,
                    pos[1] - 0.25,
                    bz + sill,
                    pos[0] + hw,
                    pos[1] + 0.25,
                    bz + sill + h,
                ]);
            }
        }
    }

    for el in &mut elements {
        if !el.is_opaque && el.grep.is_none() {
            let bz = el
                .storey_id
                .as_ref()
                .and_then(|s| level_z.get(s))
                .copied()
                .unwrap_or(0.0);
            let voids = voids_by_host.get(&el.id).cloned().unwrap_or_default();
            let g = regenerate_element_grep(el, bz, voids);
            if !g.vertices.is_empty() {
                el.grep = Some(g);
            }
        }
    }

    let mut walls = Vec::new();
    let mut openings = Vec::new();
    let mut slabs = Vec::new();
    let mut roofs = Vec::new();
    let mut stairs = Vec::new();
    let mut railings = Vec::new();
    let mut spaces = Vec::new();
    let mut fixtures = Vec::new();
    let mut opaque_elements = Vec::new();

    for el in &elements {
        if el.is_opaque || matches!(el.kind, BimElementKind::UnknownOpaque) {
            opaque_elements.push(OpaqueElementRecord {
                id: el.id.clone(),
                element_id: el.element_id,
                category: el.category.clone(),
                name: el.name.clone(),
                byte_len: el
                    .original_blob_hex
                    .as_ref()
                    .map(|h| h.len() / 2)
                    .unwrap_or(0),
            });
            continue;
        }
        match el.kind {
            BimElementKind::Wall | BimElementKind::CurtainWall => {
                walls.push(CanonicalWall {
                    id: el.id.clone(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    line_xy: el.line_xy.clone(),
                    thickness_m: el.thickness_m.unwrap_or(0.20),
                    height_m: el.height_m.unwrap_or(2.80),
                    base_offset_m: el.elevation_m.unwrap_or(0.0),
                    structural_role: el
                        .structural_role
                        .clone()
                        .unwrap_or_else(|| "partition".into()),
                    is_external: el.is_external,
                    locked: el.locked,
                    grep: el.grep.clone(),
                });
            }
            BimElementKind::Door | BimElementKind::Window => {
                let pos = el.line_xy.first().copied().unwrap_or([0.0, 0.0]);
                openings.push(CanonicalOpening {
                    id: el.id.clone(),
                    kind: if matches!(el.kind, BimElementKind::Window) {
                        "window".into()
                    } else {
                        "door".into()
                    },
                    storey_id: el.storey_id.clone(),
                    host_id: el.host_id.clone(),
                    name: el.name.clone(),
                    position_xy: pos,
                    width_m: el.width_m.unwrap_or(0.90),
                    height_m: el.height_m.unwrap_or(2.10),
                    sill_m: el.sill_m.unwrap_or(0.0),
                    rotation_rad: el.rotation_rad.unwrap_or(0.0),
                });
            }
            BimElementKind::Floor | BimElementKind::Ceiling => {
                slabs.push(CanonicalSlab {
                    id: el.id.clone(),
                    kind: if matches!(el.kind, BimElementKind::Ceiling) {
                        "ceiling".into()
                    } else {
                        "floor".into()
                    },
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    polygon_xy: el.polygon_xy.clone(),
                    holes_xy: el.holes_xy.clone(),
                    thickness_m: el.thickness_m.unwrap_or(0.20),
                    elevation_offset_m: el.elevation_m.unwrap_or(0.0),
                    grep: el.grep.clone(),
                });
            }
            BimElementKind::Roof => {
                roofs.push(CanonicalSlab {
                    id: el.id.clone(),
                    kind: "roof".into(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    polygon_xy: el.polygon_xy.clone(),
                    holes_xy: el.holes_xy.clone(),
                    thickness_m: el.thickness_m.unwrap_or(0.25),
                    elevation_offset_m: el.elevation_m.unwrap_or(0.0),
                    grep: el.grep.clone(),
                });
            }
            BimElementKind::Stair => {
                stairs.push(CanonicalStair {
                    id: el.id.clone(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    polygon_xy: el.polygon_xy.clone(),
                    width_m: el.width_m.unwrap_or(1.10),
                    height_m: el.height_m.unwrap_or(3.00),
                    riser_count: el.riser_count.unwrap_or(17),
                    tread_depth_m: el.tread_depth_m.unwrap_or(0.28),
                });
            }
            BimElementKind::Railing => {
                railings.push(CanonicalRailing {
                    id: el.id.clone(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    line_xy: el.line_xy.clone(),
                    height_m: el.height_m.unwrap_or(1.05),
                });
            }
            BimElementKind::Room => {
                let area = polygon_area_abs(&el.polygon_xy);
                spaces.push(CanonicalSpace {
                    id: el.id.clone(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    polygon_xy: el.polygon_xy.clone(),
                    area_sqm: (area * 1000.0).round() / 1000.0,
                    height_m: el.height_m,
                    parameters: el.parameters.clone(),
                });
            }
            BimElementKind::Fixture | BimElementKind::Column | BimElementKind::Beam => {
                let pos = el.line_xy.first().copied().unwrap_or([0.0, 0.0]);
                let fallback_fk = match el.kind {
                    BimElementKind::Column => "column",
                    BimElementKind::Beam => "beam",
                    _ => "furniture",
                };
                fixtures.push(CanonicalFixture {
                    id: el.id.clone(),
                    storey_id: el.storey_id.clone(),
                    name: el.name.clone(),
                    family_name: el.family_name.clone().unwrap_or_default(),
                    type_name: el.type_name.clone().unwrap_or_default(),
                    fixture_kind: el
                        .fixture_kind
                        .clone()
                        .unwrap_or_else(|| fallback_fk.into()),
                    position_xy: pos,
                    width_m: el.width_m.unwrap_or(0.60),
                    depth_m: el.depth_m.unwrap_or(0.60),
                    height_m: el.height_m.unwrap_or(0.85),
                    sill_m: el.sill_m.unwrap_or(0.0),
                    rotation_rad: el.rotation_rad.unwrap_or(0.0),
                    grep: el.grep.clone(),
                });
            }
            _ => {}
        }
    }

    let mut plan_projections_2d = Vec::with_capacity(storeys.len());
    for st in &storeys {
        plan_projections_2d.push(project_storey_plan_2d(
            &st.id,
            st.elevation_m.value + 1.20,
            &elements,
        ));
    }

    let verified_write = is_verified_write_version(basic_file_info.format_year);
    if !verified_write {
        report_entries.push(FileReportEntry {
            code: "write_disabled_unverified_year".into(),
            severity: "warning".into(),
            message_he: format!(
                "גרסת הפורמט {} זמינה לקריאה ולייצוא פתוח בלבד; כתיבה בינארית ישירה מושבתת עד לאימות מלא.",
                basic_file_info.format_year
            ),
            message_en: format!(
                "Format year {} is readable and exportable to open formats; direct binary write is disabled until verified.",
                basic_file_info.format_year
            ),
            element_id: None,
        });
    }
    if basic_file_info.is_workshared {
        report_entries.push(FileReportEntry {
            code: "workshared_model".into(),
            severity: "info".into(),
            message_he: "זוהה מודל שיתופי (Workshared); בכתיבה ייווצר עותק עצמאי מנותק מהקובץ המרכזי.".into(),
            message_en: "Workshared model detected; writing will produce a detached standalone copy.".into(),
            element_id: None,
        });
    }

    // Deduplicate identical dimension chains across duplicate plan views of the same storey.
    type DimDedupKey = (String, i64, i64, i64, i64, i64, usize, i64);
    let mut seen_dim_keys: std::collections::BTreeSet<DimDedupKey> =
        std::collections::BTreeSet::new();
    dimensions.retain(|dim| {
        if dim.segments.is_empty() {
            return false;
        }
        let sid = dim.storey_id.clone().unwrap_or_default();
        let first = dim.segments[0].start_xy;
        let last = dim.segments[dim.segments.len() - 1].end_xy;
        let q = |v: f64| (v * 20.0).round() as i64;
        let (ax, ay, bx, by) = if (q(first[0]), q(first[1])) <= (q(last[0]), q(last[1])) {
            (q(first[0]), q(first[1]), q(last[0]), q(last[1]))
        } else {
            (q(last[0]), q(last[1]), q(first[0]), q(first[1]))
        };
        let perp_q =
            q(dim.line_anchor_xy[0] * (-dim.dir_xy[1]) + dim.line_anchor_xy[1] * dim.dir_xy[0]);
        let total_q = q(dim.segments.iter().map(|s| s.value_m).sum());
        seen_dim_keys.insert((sid, ax, ay, bx, by, perp_q, dim.segments.len(), total_q))
    });

    // Deduplicate nearly identical grids (same name and rounded endpoints).
    let mut seen_grid_keys: std::collections::BTreeSet<(String, i64, i64, i64, i64)> =
        std::collections::BTreeSet::new();
    grids.retain(|g| {
        let q = |v: f64| (v * 10.0).round() as i64;
        seen_grid_keys.insert((
            g.name.clone(),
            q(g.start_xy[0]),
            q(g.start_xy[1]),
            q(g.end_xy[0]),
            q(g.end_xy[1]),
        ))
    });

    let mut seen_note_keys: std::collections::BTreeSet<(String, i64, i64, String)> =
        std::collections::BTreeSet::new();
    text_notes.retain(|tn| {
        let q = |v: f64| (v * 10.0).round() as i64;
        seen_note_keys.insert((
            tn.storey_id.clone().unwrap_or_default(),
            q(tn.position_xy[0]),
            q(tn.position_xy[1]),
            tn.text.clone(),
        ))
    });

    let mut seen_spot_keys: std::collections::BTreeSet<(String, i64, i64, i64)> =
        std::collections::BTreeSet::new();
    spot_elevations.retain(|sp| {
        seen_spot_keys.insert((
            sp.storey_id.clone().unwrap_or_default(),
            (sp.position_xy[0] * 2.0).round() as i64,
            (sp.position_xy[1] * 2.0).round() as i64,
            (sp.elevation_m * 100.0).round() as i64,
        ))
    });

    if walls.is_empty() && (!openings.is_empty() || !fixtures.is_empty()) {
        report_entries.push(FileReportEntry {
            code: "no_walls_decoded".into(),
            severity: "warning".into(),
            message_he: format!(
                "לא נמצאו קירות במודל למרות שזוהו {} פתחים ו-{} פריטי ציוד/שלד.",
                openings.len(),
                fixtures.len()
            ),
            message_en: format!(
                "No walls were decoded despite {} openings and {} fixtures/structural items.",
                openings.len(),
                fixtures.len()
            ),
            element_id: None,
        });
    }

    let file_report = FileReport {
        format: file_ext_hint.to_ascii_lowercase(),
        format_year: basic_file_info.format_year,
        file_kind: basic_file_info.file_kind.clone(),
        is_workshared: basic_file_info.is_workshared,
        is_64bit_element_ids: basic_file_info.is_64bit_element_ids,
        verified_write_supported: verified_write,
        detached_from_central: false,
        elem_record_width,
        total_elements: elements.len(),
        opaque_elements: opaque_elements.len() + opaque_partition_count,
        stream_count: cfbf.stream_paths().len(),
        linked_models: linked_models.len(),
        entries: report_entries,
    };

    // Ensure element bbox helper stays referenced for public consumers.
    let _ = elements.first().map(|e| element_bbox_m(e, 0.0));

    Ok(CanonicalDocument {
        schema_version: "1.0.0".into(),
        source_format: file_ext_hint.to_ascii_lowercase(),
        format_year: basic_file_info.format_year,
        file_kind: basic_file_info.file_kind.clone(),
        basic_file_info,
        preview,
        linked_models,
        part_atom,
        survey_offset_m,
        true_north_rad,
        schema_registry,
        storeys,
        walls,
        openings,
        slabs,
        roofs,
        stairs,
        railings,
        spaces,
        fixtures,
        family_symbols,
        dimensions,
        grids,
        text_notes,
        spot_elevations,
        opaque_elements,
        plan_projections_2d,
        file_report,
        elements,
    })
}

fn is_generic_element_name(name: &str, eid: u64, kind: &BimElementKind) -> bool {
    let t = name.trim();
    let eid_s = eid.to_string();
    for p in [
        "Room ", "Wall ", "Door ", "Window ", "Floor ", "Roof ", "Ceiling ", "Level ", "Stair ",
        "Railing ", "Fixture ", "Element ",
    ] {
        if let Some(rest) = t.strip_prefix(p) {
            if rest == eid_s || rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    if matches!(kind, BimElementKind::Room) {
        return t == "Room"
            || (t.chars().count() <= 8
                && t.chars().any(|c| c.is_ascii_digit())
                && !t.contains("ממ"));
    }
    false
}

pub fn polygon_area_abs(pts: &[[f64; 2]]) -> f64 {
    if pts.len() < 3 {
        return 0.0;
    }
    let mut sum = 0.0f64;
    for i in 0..pts.len() {
        let j = (i + 1) % pts.len();
        sum += pts[i][0] * pts[j][1] - pts[j][0] * pts[i][1];
    }
    (sum * 0.5).abs()
}

fn rect_bounds_if_aabb(pts: &[[f64; 2]]) -> Option<[f64; 4]> {
    if pts.len() != 4 {
        return None;
    }
    let mut xs = [pts[0][0], pts[1][0], pts[2][0], pts[3][0]];
    let mut ys = [pts[0][1], pts[1][1], pts[2][1], pts[3][1]];
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    ys.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let (x0, x1) = (xs[0], xs[3]);
    let (y0, y1) = (ys[0], ys[3]);
    if x1 <= x0 + 1e-4 || y1 <= y0 + 1e-4 {
        return None;
    }
    let rect_area = (x1 - x0) * (y1 - y0);
    let poly_area = polygon_area_abs(pts);
    if (poly_area - rect_area).abs() <= rect_area * 0.02 + 1e-3 {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

fn point_in_polygon_xy(p: [f64; 2], poly: &[[f64; 2]]) -> bool {
    let mut inside = false;
    let n = poly.len();
    if n < 3 {
        return false;
    }
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = (poly[i][0], poly[i][1]);
        let (xj, yj) = (poly[j][0], poly[j][1]);
        if (yi > p[1]) != (yj > p[1]) && p[0] < (xj - xi) * (p[1] - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Score how well a room's name agrees with the fixtures placed inside its polygon.
fn room_fixture_consistency(elements: &[BimElement], room_idx: usize) -> i32 {
    let room = &elements[room_idx];
    let name = crate::real_rvt::normalize_hebrew_bim_text(&room.name).to_ascii_lowercase();
    let is_kitchen = name.contains("מטבח") || name.contains("kitchen");
    let is_bed = name.contains("שינה") || name.contains("bed");
    let is_bath = name.contains("רחצה")
        || name.contains("מקלח")
        || name.contains("שירותים")
        || name.contains("bath");
    let mut score = 0i32;
    for fx in elements {
        if !matches!(fx.kind, BimElementKind::Fixture) || fx.storey_id != room.storey_id {
            continue;
        }
        let Some(&p) = fx.line_xy.first() else {
            continue;
        };
        if !point_in_polygon_xy(p, &room.polygon_xy) {
            continue;
        }
        match fx.fixture_kind.as_deref().unwrap_or("") {
            "kitchen_counter" | "kitchen_sink" | "stove" | "cooktop" => {
                score += if is_kitchen {
                    2
                } else if is_bed || is_bath {
                    -2
                } else {
                    0
                };
            }
            "bed" | "bed_single" | "bed_double" | "wardrobe" => {
                score += if is_bed {
                    2
                } else if is_kitchen || is_bath {
                    -2
                } else {
                    0
                };
            }
            "wc" | "toilet" | "bath" | "shower" => {
                score += if is_bath {
                    2
                } else if is_kitchen || is_bed {
                    -2
                } else {
                    0
                };
            }
            _ => {}
        }
    }
    score
}

/// Elevate compact wall-hung water-heater cylinders (`tank`, <= 0.75 m footprint, <= 1.50 m tall)
/// that share a laundry alcove with a floor-standing `washer` so they mount above the machine.
fn elevate_colocated_wall_hung_tanks(elements: &mut [BimElement]) {
    let washers: Vec<(String, [f64; 2])> = elements
        .iter()
        .filter(|e| {
            matches!(e.kind, BimElementKind::Fixture)
                && e.fixture_kind.as_deref() == Some("washer")
                && e.height_m.unwrap_or(0.0) <= 1.00
                && !e.line_xy.is_empty()
        })
        .map(|e| (e.storey_id.clone().unwrap_or_default(), e.line_xy[0]))
        .collect();
    if washers.is_empty() {
        return;
    }
    for el in elements.iter_mut() {
        if !matches!(el.kind, BimElementKind::Fixture)
            || el.fixture_kind.as_deref() != Some("tank")
            || el.line_xy.is_empty()
        {
            continue;
        }
        let w = el.width_m.unwrap_or(0.0);
        let d = el.depth_m.unwrap_or(0.0);
        let h = el.height_m.unwrap_or(0.0);
        let sill = el.sill_m.unwrap_or(0.0);
        if w <= 0.75 && d <= 0.75 && h <= 1.50 && sill < 0.85 {
            let sid = el.storey_id.as_deref().unwrap_or("");
            let pos = el.line_xy[0];
            let over_washer = washers
                .iter()
                .any(|(wsid, wp)| wsid == sid && (wp[0] - pos[0]).hypot(wp[1] - pos[1]) <= 0.45);
            if over_washer {
                el.sill_m = Some(0.95);
                el.grep = None;
            }
        }
    }
}

/// Deduplicate nearly identical room boxes (arbitrary polygons first, then 4-vertex AABBs) and
/// clip smaller overlapping rooms/shafts out of larger rectangular rooms on the same storey.
pub fn clip_overlapping_room_boxes(elements: &mut Vec<BimElement>) {
    // Pass 0: deduplicate coincident arbitrary polygons (including 6-vertex L-shapes) on the same storey.
    let mut poly_rooms_by_storey: BTreeMap<String, Vec<(usize, f64, [f64; 4])>> = BTreeMap::new();
    for (idx, el) in elements.iter().enumerate() {
        if matches!(el.kind, BimElementKind::Room) && el.polygon_xy.len() >= 3 {
            let area = polygon_area_abs(&el.polygon_xy);
            if area > 0.5 {
                let mut bx0 = f64::INFINITY;
                let mut by0 = f64::INFINITY;
                let mut bx1 = f64::NEG_INFINITY;
                let mut by1 = f64::NEG_INFINITY;
                for p in &el.polygon_xy {
                    bx0 = bx0.min(p[0]);
                    by0 = by0.min(p[1]);
                    bx1 = bx1.max(p[0]);
                    by1 = by1.max(p[1]);
                }
                poly_rooms_by_storey
                    .entry(el.storey_id.clone().unwrap_or_default())
                    .or_default()
                    .push((idx, area, [bx0, by0, bx1, by1]));
            }
        }
    }
    let mut drop_set_all: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for rooms in poly_rooms_by_storey.values() {
        for a_pos in 0..rooms.len() {
            let (i, area_i, bbi) = rooms[a_pos];
            if drop_set_all.contains(&i) {
                continue;
            }
            for &(j, area_j, bbj) in rooms.iter().skip(a_pos + 1) {
                if drop_set_all.contains(&j) {
                    continue;
                }
                let bbox_match = (bbi[0] - bbj[0]).abs() <= 0.15
                    && (bbi[1] - bbj[1]).abs() <= 0.15
                    && (bbi[2] - bbj[2]).abs() <= 0.15
                    && (bbi[3] - bbj[3]).abs() <= 0.15;
                let area_match = (area_i - area_j).abs() <= 0.10 * area_i.max(area_j);
                if bbox_match && area_match {
                    let i_heb = elements[i]
                        .name
                        .chars()
                        .any(|c| ('\u{05D0}'..='\u{05EA}').contains(&c));
                    let j_heb = elements[j]
                        .name
                        .chars()
                        .any(|c| ('\u{05D0}'..='\u{05EA}').contains(&c));
                    let i_gen = is_generic_element_name(
                        &elements[i].name,
                        elements[i].element_id,
                        &BimElementKind::Room,
                    );
                    let j_gen = is_generic_element_name(
                        &elements[j].name,
                        elements[j].element_id,
                        &BimElementKind::Room,
                    );
                    let keep_i = if (i_heb && !j_heb) || (i_heb == j_heb && !i_gen && j_gen) {
                        true
                    } else if i_heb == j_heb && i_gen == j_gen {
                        // Tie: prefer the name consistent with the fixtures placed inside it
                        // (kitchen casework -> kitchen, beds -> bedroom), then the later record.
                        let si = room_fixture_consistency(elements, i);
                        let sj = room_fixture_consistency(elements, j);
                        if si != sj {
                            si > sj
                        } else {
                            elements[i].element_id > elements[j].element_id
                        }
                    } else {
                        false
                    };
                    if keep_i {
                        drop_set_all.insert(j);
                    } else {
                        drop_set_all.insert(i);
                        break;
                    }
                }
            }
        }
    }
    if !drop_set_all.is_empty() {
        let mut idx = 0usize;
        elements.retain(|_| {
            let keep = !drop_set_all.contains(&idx);
            idx += 1;
            keep
        });
    }

    let mut by_storey: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, el) in elements.iter().enumerate() {
        if matches!(el.kind, BimElementKind::Room) && rect_bounds_if_aabb(&el.polygon_xy).is_some()
        {
            by_storey
                .entry(el.storey_id.clone().unwrap_or_default())
                .or_default()
                .push(idx);
        }
    }

    let mut drop_set: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for indices in by_storey.values() {
        let mut sorted: Vec<(usize, f64)> = indices
            .iter()
            .filter_map(|&idx| {
                let bb = rect_bounds_if_aabb(&elements[idx].polygon_xy)?;
                Some((idx, (bb[2] - bb[0]) * (bb[3] - bb[1])))
            })
            .collect();
        sorted.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

        // Pass 1: deduplicate nearly identical room boxes (IoU > 0.85) before clipping so
        // earlier cuts cannot lower IoU below the dedup threshold.
        for pos_s in 0..sorted.len() {
            let (s_idx, s_area) = sorted[pos_s];
            if drop_set.contains(&s_idx) {
                continue;
            }
            let Some(sbb) = rect_bounds_if_aabb(&elements[s_idx].polygon_xy) else {
                continue;
            };
            for &(l_idx, l_area) in sorted.iter().skip(pos_s + 1) {
                if drop_set.contains(&l_idx) || l_area <= 1e-4 {
                    continue;
                }
                let Some(lbb) = rect_bounds_if_aabb(&elements[l_idx].polygon_xy) else {
                    continue;
                };
                let ix0 = sbb[0].max(lbb[0]);
                let iy0 = sbb[1].max(lbb[1]);
                let ix1 = sbb[2].min(lbb[2]);
                let iy1 = sbb[3].min(lbb[3]);
                if ix1 <= ix0 || iy1 <= iy0 {
                    continue;
                }
                let inter = (ix1 - ix0) * (iy1 - iy0);
                let union = (s_area + l_area - inter).max(1e-6);
                if inter / union > 0.85 {
                    let s_gen = is_generic_element_name(
                        &elements[s_idx].name,
                        elements[s_idx].element_id,
                        &BimElementKind::Room,
                    );
                    let l_gen = is_generic_element_name(
                        &elements[l_idx].name,
                        elements[l_idx].element_id,
                        &BimElementKind::Room,
                    );
                    let s_heb = elements[s_idx]
                        .name
                        .chars()
                        .any(|c| ('\u{05D0}'..='\u{05EA}').contains(&c));
                    let l_heb = elements[l_idx]
                        .name
                        .chars()
                        .any(|c| ('\u{05D0}'..='\u{05EA}').contains(&c));
                    let keep_s = (s_heb && !l_heb) || (s_heb == l_heb && !s_gen && l_gen);
                    if keep_s {
                        drop_set.insert(l_idx);
                    } else {
                        drop_set.insert(s_idx);
                        break;
                    }
                }
            }
        }

        // Pass 1b: on storeys that have exact B-Rep room polygons, drop coarse fallback
        // AABB room boxes that either heavily overlap exact B-Rep rooms (>= 25% of their area)
        // or carry a small MEP shaft label with an implausibly large fallback area (> 4.0 m^2).
        let exact_aabbs: Vec<(usize, [f64; 4])> = elements
            .iter()
            .enumerate()
            .filter(|(idx, el)| {
                !drop_set.contains(idx)
                    && matches!(el.kind, BimElementKind::Room)
                    && el.storey_id.as_deref()
                        == indices
                            .first()
                            .and_then(|&fi| elements[fi].storey_id.as_deref())
                    && el
                        .parameters
                        .get("exact_brep_polygon")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && el.polygon_xy.len() >= 3
            })
            .map(|(idx, el)| {
                let mut bx0 = f64::INFINITY;
                let mut by0 = f64::INFINITY;
                let mut bx1 = f64::NEG_INFINITY;
                let mut by1 = f64::NEG_INFINITY;
                for p in &el.polygon_xy {
                    bx0 = bx0.min(p[0]);
                    by0 = by0.min(p[1]);
                    bx1 = bx1.max(p[0]);
                    by1 = by1.max(p[1]);
                }
                (idx, [bx0, by0, bx1, by1])
            })
            .collect();
        if !exact_aabbs.is_empty() {
            for &(idx, area) in &sorted {
                if drop_set.contains(&idx) || area <= 1e-4 {
                    continue;
                }
                if elements[idx]
                    .parameters
                    .get("exact_brep_polygon")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    continue;
                }
                let nm = &elements[idx].name;
                let is_large_shaft = area > 4.0
                    && ["תקשורת", "חשמל", "פיר", "גז", "הידרנט"]
                        .iter()
                        .any(|tok| nm.contains(tok));
                if is_large_shaft {
                    drop_set.insert(idx);
                    continue;
                }
                let Some(bb) = rect_bounds_if_aabb(&elements[idx].polygon_xy) else {
                    continue;
                };
                let mut overlap_sum = 0.0;
                for &(_eidx, ebb) in &exact_aabbs {
                    let ix0 = bb[0].max(ebb[0]);
                    let iy0 = bb[1].max(ebb[1]);
                    let ix1 = bb[2].min(ebb[2]);
                    let iy1 = bb[3].min(ebb[3]);
                    if ix1 > ix0 && iy1 > iy0 {
                        overlap_sum += (ix1 - ix0) * (iy1 - iy0);
                    }
                }
                if overlap_sum.min(area) >= 0.25 * area {
                    drop_set.insert(idx);
                }
            }
        }

        // Pass 2: clip smaller overlapping rooms/shafts out of larger fallback rectangular boxes
        // (never mutate exact B-Rep room polygons).
        for pos_s in 0..sorted.len() {
            let (s_idx, s_area) = sorted[pos_s];
            if drop_set.contains(&s_idx) {
                continue;
            }
            let Some(sbb) = rect_bounds_if_aabb(&elements[s_idx].polygon_xy) else {
                continue;
            };
            for &(l_idx, l_area) in sorted.iter().skip(pos_s + 1) {
                if drop_set.contains(&l_idx) || l_area <= 1e-4 {
                    continue;
                }
                if elements[l_idx]
                    .parameters
                    .get("exact_brep_polygon")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    continue;
                }
                let Some(lbb) = rect_bounds_if_aabb(&elements[l_idx].polygon_xy) else {
                    continue;
                };
                let ix0 = sbb[0].max(lbb[0]);
                let iy0 = sbb[1].max(lbb[1]);
                let ix1 = sbb[2].min(lbb[2]);
                let iy1 = sbb[3].min(lbb[3]);
                if ix1 <= ix0 || iy1 <= iy0 {
                    continue;
                }
                let inter = (ix1 - ix0) * (iy1 - iy0);
                if inter <= 0.15 {
                    continue;
                }
                if s_area >= 0.70 * l_area {
                    continue;
                }
                let lw = lbb[2] - lbb[0];
                let lh = lbb[3] - lbb[1];
                let iw = ix1 - ix0;
                let ih = iy1 - iy0;
                let touch_w = (ix0 - lbb[0]).abs() <= 0.25;
                let touch_e = (lbb[2] - ix1).abs() <= 0.25;
                let touch_s = (iy0 - lbb[1]).abs() <= 0.25;
                let touch_n = (lbb[3] - iy1).abs() <= 0.25;

                let mut clipped_poly: Option<Vec<[f64; 2]>> = None;
                if iw >= 0.85 * lw && (touch_s || touch_n) {
                    let (ny0, ny1) = if touch_s {
                        (iy1, lbb[3])
                    } else {
                        (lbb[1], iy0)
                    };
                    if ny1 > ny0 + 0.10 {
                        clipped_poly = Some(vec![
                            [lbb[0], ny0],
                            [lbb[2], ny0],
                            [lbb[2], ny1],
                            [lbb[0], ny1],
                        ]);
                    }
                } else if ih >= 0.85 * lh && (touch_w || touch_e) {
                    let (nx0, nx1) = if touch_w {
                        (ix1, lbb[2])
                    } else {
                        (lbb[0], ix0)
                    };
                    if nx1 > nx0 + 0.10 {
                        clipped_poly = Some(vec![
                            [nx0, lbb[1]],
                            [nx1, lbb[1]],
                            [nx1, lbb[3]],
                            [nx0, lbb[3]],
                        ]);
                    }
                } else if touch_w && touch_s && ix1 < lbb[2] - 0.10 && iy1 < lbb[3] - 0.10 {
                    clipped_poly = Some(vec![
                        [ix1, lbb[1]],
                        [lbb[2], lbb[1]],
                        [lbb[2], lbb[3]],
                        [lbb[0], lbb[3]],
                        [lbb[0], iy1],
                        [ix1, iy1],
                    ]);
                } else if touch_e && touch_s && ix0 > lbb[0] + 0.10 && iy1 < lbb[3] - 0.10 {
                    clipped_poly = Some(vec![
                        [lbb[0], lbb[1]],
                        [ix0, lbb[1]],
                        [ix0, iy1],
                        [lbb[2], iy1],
                        [lbb[2], lbb[3]],
                        [lbb[0], lbb[3]],
                    ]);
                } else if touch_e && touch_n && ix0 > lbb[0] + 0.10 && iy0 > lbb[1] + 0.10 {
                    clipped_poly = Some(vec![
                        [lbb[0], lbb[1]],
                        [lbb[2], lbb[1]],
                        [lbb[2], iy0],
                        [ix0, iy0],
                        [ix0, lbb[3]],
                        [lbb[0], lbb[3]],
                    ]);
                } else if touch_w && touch_n && ix1 < lbb[2] - 0.10 && iy0 > lbb[1] + 0.10 {
                    clipped_poly = Some(vec![
                        [lbb[0], lbb[1]],
                        [lbb[2], lbb[1]],
                        [lbb[2], lbb[3]],
                        [ix1, lbb[3]],
                        [ix1, iy0],
                        [lbb[0], iy0],
                    ]);
                }

                if let Some(poly) = clipped_poly {
                    if polygon_area_abs(&poly) > 0.20 {
                        elements[l_idx].polygon_xy = poly;
                    }
                }
            }
        }
    }

    if !drop_set.is_empty() {
        let mut i = 0usize;
        elements.retain(|_| {
            let keep = !drop_set.contains(&i);
            i += 1;
            keep
        });
    }
}

/// Anchors clamped header-only plumbing fixtures (e.g., `Bath` with an accessibility-clearance
/// bbox and no `insert_xy`) flush against the inner face of the closest parallel wall on the
/// same storey, then strips the transient `unanchored_s1_bb_xy` parameter.
pub fn anchor_clamped_header_only_plumbing_to_walls(elements: &mut [BimElement]) {
    type WallSeg = ([f64; 2], [f64; 2], f64);
    let mut walls_by_storey: BTreeMap<String, Vec<WallSeg>> = BTreeMap::new();
    for el in elements.iter() {
        if !matches!(el.kind, BimElementKind::Wall) || el.line_xy.len() < 2 {
            continue;
        }
        let Some(sid) = el.storey_id.as_ref() else {
            continue;
        };
        let th = el.thickness_m.unwrap_or(0.20).clamp(0.05, 1.0);
        walls_by_storey
            .entry(sid.clone())
            .or_default()
            .push((el.line_xy[0], el.line_xy[1], th));
    }

    for el in elements.iter_mut() {
        let Some(raw_bb) = el.parameters.remove("unanchored_s1_bb_xy") else {
            continue;
        };
        if !matches!(el.kind, BimElementKind::Fixture) {
            continue;
        }
        let Some(arr) = raw_bb.as_array() else {
            continue;
        };
        if arr.len() < 4 {
            continue;
        }
        let (Some(bx0), Some(by0), Some(bx1), Some(by1)) = (
            arr[0].as_f64(),
            arr[1].as_f64(),
            arr[2].as_f64(),
            arr[3].as_f64(),
        ) else {
            continue;
        };
        let (Some(sid), Some(pos)) = (el.storey_id.as_ref(), el.line_xy.first()) else {
            continue;
        };
        let Some(walls) = walls_by_storey.get(sid) else {
            continue;
        };
        let d = el.depth_m.unwrap_or(0.75);
        let rot = el.rotation_rad.unwrap_or(0.0);
        let depth_along_y = rot.cos().abs() >= 0.707;
        let cx = pos[0];
        let cy = pos[1];
        let half_w = el.width_m.unwrap_or(1.5) * 0.5;
        let tol = 0.22;

        if depth_along_y && (by1 - by0) > d + 0.20 {
            let mut best_lo: Option<(f64, f64)> = None; // (dist, inner_y)
            let mut best_hi: Option<(f64, f64)> = None;
            for &(p0, p1, th) in walls {
                if (p1[1] - p0[1]).abs() > 0.08 {
                    continue;
                }
                let wx0 = p0[0].min(p1[0]);
                let wx1 = p0[0].max(p1[0]);
                if wx1 < cx - half_w - 0.15 || wx0 > cx + half_w + 0.15 {
                    continue;
                }
                let wy = 0.5 * (p0[1] + p1[1]);
                let face_lo = wy + 0.5 * th;
                let dist_lo = (face_lo - by0).abs();
                if dist_lo <= tol && best_lo.is_none_or(|b| dist_lo < b.0) {
                    best_lo = Some((dist_lo, face_lo));
                }
                let face_hi = wy - 0.5 * th;
                let dist_hi = (face_hi - by1).abs();
                if dist_hi <= tol && best_hi.is_none_or(|b| dist_hi < b.0) {
                    best_hi = Some((dist_hi, face_hi));
                }
            }
            let new_cy = match (best_lo, best_hi) {
                (Some((dl, fy)), Some((dh, _))) if dl <= dh => Some(fy + 0.5 * d),
                (Some(_), Some((_, fy))) => Some(fy - 0.5 * d),
                (Some((_, fy)), None) => Some(fy + 0.5 * d),
                (None, Some((_, fy))) => Some(fy - 0.5 * d),
                (None, None) => None,
            };
            if let Some(ncy) = new_cy {
                el.line_xy[0][1] = ncy;
                el.grep = None;
            }
        } else if !depth_along_y && (bx1 - bx0) > d + 0.20 {
            let mut best_lo: Option<(f64, f64)> = None;
            let mut best_hi: Option<(f64, f64)> = None;
            for &(p0, p1, th) in walls {
                if (p1[0] - p0[0]).abs() > 0.08 {
                    continue;
                }
                let wy0 = p0[1].min(p1[1]);
                let wy1 = p0[1].max(p1[1]);
                if wy1 < cy - half_w - 0.15 || wy0 > cy + half_w + 0.15 {
                    continue;
                }
                let wx = 0.5 * (p0[0] + p1[0]);
                let face_lo = wx + 0.5 * th;
                let dist_lo = (face_lo - bx0).abs();
                if dist_lo <= tol && best_lo.is_none_or(|b| dist_lo < b.0) {
                    best_lo = Some((dist_lo, face_lo));
                }
                let face_hi = wx - 0.5 * th;
                let dist_hi = (face_hi - bx1).abs();
                if dist_hi <= tol && best_hi.is_none_or(|b| dist_hi < b.0) {
                    best_hi = Some((dist_hi, face_hi));
                }
            }
            let new_cx = match (best_lo, best_hi) {
                (Some((dl, fx)), Some((dh, _))) if dl <= dh => Some(fx + 0.5 * d),
                (Some(_), Some((_, fx))) => Some(fx - 0.5 * d),
                (Some((_, fx)), None) => Some(fx + 0.5 * d),
                (None, Some((_, fx))) => Some(fx - 0.5 * d),
                (None, None) => None,
            };
            if let Some(ncx) = new_cx {
                el.line_xy[0][0] = ncx;
                el.grep = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_only_bath_anchors_flush_to_parallel_wall() {
        let wall = BimElement {
            id: "w-south".into(),
            element_id: 1,
            unique_id: "w-1".into(),
            kind: BimElementKind::Wall,
            category: "OST_Walls".into(),
            name: "W8".into(),
            storey_id: Some("L1".into()),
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
            height_m: Some(2.8),
            thickness_m: Some(0.27),
            width_m: None,
            depth_m: None,
            sill_m: None,
            rotation_rad: None,
            fixture_kind: None,
            line_xy: vec![[11.349, 13.259], [13.366, 13.259]],
            polygon_xy: Vec::new(),
            holes_xy: Vec::new(),
            layers: Vec::new(),
            riser_count: None,
            tread_depth_m: None,
            parameters: BTreeMap::new(),
            grep: None,
        };
        let mut bath_params = BTreeMap::new();
        bath_params.insert(
            "unanchored_s1_bb_xy".into(),
            serde_json::json!([11.47, 13.394, 13.267, 14.824]),
        );
        let bath = BimElement {
            id: "bath-1".into(),
            element_id: 2,
            unique_id: "b-2".into(),
            kind: BimElementKind::Fixture,
            category: "OST_PlumbingFixtures".into(),
            name: "Bath".into(),
            storey_id: Some("L1".into()),
            family_symbol_id: None,
            family_name: Some("Bath".into()),
            type_name: Some("Bath".into()),
            host_id: None,
            structural_role: None,
            is_external: false,
            locked: false,
            is_opaque: false,
            original_blob_hex: None,
            elevation_m: None,
            height_m: Some(0.5),
            thickness_m: None,
            width_m: Some(1.797),
            depth_m: Some(0.75),
            sill_m: Some(0.0),
            rotation_rad: Some(0.0),
            fixture_kind: Some("bath".into()),
            line_xy: vec![[12.3671, 14.1092]],
            polygon_xy: Vec::new(),
            holes_xy: Vec::new(),
            layers: Vec::new(),
            riser_count: None,
            tread_depth_m: None,
            parameters: bath_params,
            grep: None,
        };
        let mut elements = vec![wall, bath];
        anchor_clamped_header_only_plumbing_to_walls(&mut elements);
        let anchored_bath = &elements[1];
        assert!(!anchored_bath.parameters.contains_key("unanchored_s1_bb_xy"));
        assert!(
            (anchored_bath.line_xy[0][1] - (13.259 + 0.135 + 0.375)).abs() < 1e-4,
            "expected bath cy ~ 13.769, got {}",
            anchored_bath.line_xy[0][1]
        );
    }

    #[test]
    fn dedup_coincident_l_polygon_rooms_and_elevate_boiler_over_washer() {
        let l_poly = vec![
            [0.0, 0.0],
            [4.0, 0.0],
            [4.0, 2.0],
            [2.0, 2.0],
            [2.0, 3.0],
            [0.0, 3.0],
        ];
        let mk_room = |id: &str, eid: u64, name: &str| BimElement {
            id: id.into(),
            element_id: eid,
            unique_id: id.into(),
            kind: BimElementKind::Room,
            category: "OST_Rooms".into(),
            name: name.into(),
            storey_id: Some("L4".into()),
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
            polygon_xy: l_poly.clone(),
            holes_xy: Vec::new(),
            layers: Vec::new(),
            riser_count: None,
            tread_depth_m: None,
            parameters: BTreeMap::new(),
            grep: None,
        };
        let mut counter = mk_room("cw-1", 3, "Kitchen");
        counter.kind = BimElementKind::Fixture;
        counter.polygon_xy = Vec::new();
        counter.fixture_kind = Some("kitchen_counter".into());
        counter.line_xy = vec![[1.0, 1.0]];
        // Bedroom record has the HIGHER element id, so only the fixture evidence can keep the kitchen.
        let mut elems = vec![
            mk_room("bim-578-2", 2, "מטבח"),
            mk_room("bim-573-9", 9, "ח. שינה"),
            counter,
        ];
        clip_overlapping_room_boxes(&mut elems);
        let rooms: Vec<_> = elems
            .iter()
            .filter(|e| matches!(e.kind, BimElementKind::Room))
            .collect();
        assert_eq!(rooms.len(), 1);
        assert_eq!(rooms[0].name, "מטבח");

        let mk_fx =
            |id: &str, eid: u64, fk: &str, w: f64, d: f64, h: f64, x: f64, y: f64| BimElement {
                id: id.into(),
                element_id: eid,
                unique_id: id.into(),
                kind: BimElementKind::Fixture,
                category: "OST_PlumbingFixtures".into(),
                name: fk.into(),
                storey_id: Some("L6".into()),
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
                height_m: Some(h),
                thickness_m: None,
                width_m: Some(w),
                depth_m: Some(d),
                sill_m: Some(0.0),
                rotation_rad: Some(0.0),
                fixture_kind: Some(fk.into()),
                line_xy: vec![[x, y]],
                polygon_xy: Vec::new(),
                holes_xy: Vec::new(),
                layers: Vec::new(),
                riser_count: None,
                tread_depth_m: None,
                parameters: BTreeMap::new(),
                grep: None,
            };
        let mut fxs = vec![
            mk_fx("washer-1", 10, "washer", 0.6, 0.6, 0.85, 12.93, 19.88),
            mk_fx("tank-1", 11, "tank", 0.5, 0.5, 1.2, 12.91, 19.67),
        ];
        elevate_colocated_wall_hung_tanks(&mut fxs);
        assert_eq!(fxs[1].sill_m, Some(0.95));
    }
}
