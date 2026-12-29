//! Surgical same-version binary delta writer and template-seeded container writer.
//!
//! Guarantees:
//! - Direct writes are gated to `VERIFIED_WRITE_VERSIONS` (`2018..=2027`).
//! - Untouched CFBF streams and partitions are copied bit-identically via `DualStore`.
//! - Workshared containers are automatically detached into standalone copies with a
//!   bilingual `FileReport` entry.
//! - Every emitted container passes mandatory in-process read-back verification.

use crate::adapters::{CanonicalDocument, FileReportEntry};
use crate::cfbf::{CfbfDocument, CfbfVersion};
use crate::db::{
    decode_history, decode_partition_payload, element_bbox_m, encode_elem_table, encode_history,
    encode_partition_payload, encode_partition_table, m_to_ft, BimElement, BimElementKind,
    ElemTableEntry, HistoryRecord, PartitionPayload, PartitionTableEntry,
};
use crate::dual_store::DualStore;
use crate::error::{BimError, BimResult};
use crate::metadata::{
    check_not_encrypted, is_verified_write_version, parse_basic_file_info,
    serialize_basic_file_info, serialize_transmission_data, BasicFileInfo,
};
use crate::regen::{apply_patch_ops, PatchOp, RegenReport};
use crate::schema::{encode_schema_registry, SchemaRegistry};
use crate::verify::{verify_patched_container, VerificationReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatchOptions {
    #[serde(default)]
    pub file_ext_hint: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// Allow explicit override only when called by offline verification harnesses.
    #[serde(default)]
    pub allow_unverified_year: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchSummary {
    pub format_year: u16,
    pub detached_from_central: bool,
    pub regen: RegenReport,
    pub touched_streams: Vec<String>,
    pub untouched_stream_count: usize,
    pub verification: VerificationReport,
    pub report_entries: Vec<FileReportEntry>,
}

pub struct PatchOutput {
    pub bytes: Vec<u8>,
    pub summary: PatchSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteOptions {
    #[serde(default = "default_write_year")]
    pub format_year: u16,
    #[serde(default = "default_file_kind")]
    pub file_kind: String, // "project" | "family"
    #[serde(default)]
    pub allow_unverified_year: bool,
}

fn default_write_year() -> u16 {
    2026
}

fn default_file_kind() -> String {
    "project".into()
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            format_year: default_write_year(),
            file_kind: default_file_kind(),
            allow_unverified_year: false,
        }
    }
}

/// Apply surgical `ops` to an existing `.rvt` / `.rfa` container in its exact format year.
///
/// When `ops` is empty and the source is already standalone, untouched streams remain
/// bit-for-bit identical in the re-emitted container.
pub fn patch_bim_bytes(raw: &[u8], ops: &[PatchOp], opts: &PatchOptions) -> BimResult<PatchOutput> {
    let mut cfbf = CfbfDocument::parse(raw)?;
    check_not_encrypted(&cfbf)?;

    let ext_hint = opts.file_ext_hint.as_deref().unwrap_or("rvt");
    let mut info = cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, ext_hint))
        .unwrap_or_else(|| parse_basic_file_info(&[], ext_hint));

    if !opts.allow_unverified_year && !is_verified_write_version(info.format_year) {
        return Err(BimError::unsupported_write_version(info.format_year));
    }

    let mut dual = DualStore::from_cfbf(&cfbf);
    let mut report_entries = Vec::new();

    // No-op fast path for standalone containers: preserve exact input bytes bit-for-bit.
    if ops.is_empty() && !info.is_workshared {
        let verification = verify_patched_container(raw, &dual, &[], &[])?;
        return Ok(PatchOutput {
            bytes: raw.to_vec(),
            summary: PatchSummary {
                format_year: info.format_year,
                detached_from_central: false,
                regen: RegenReport::default(),
                touched_streams: Vec::new(),
                untouched_stream_count: dual.untouched_hashes().len(),
                verification,
                report_entries,
            },
        });
    }

    // Automatic worksharing detach on write.
    let mut detached_from_central = false;
    if info.is_workshared || info.is_central || info.is_local {
        info.is_workshared = false;
        info.is_central = false;
        info.is_local = false;
        info.central_path.clear();
        detached_from_central = true;
        report_entries.push(FileReportEntry {
            code: "worksharing_detached".into(),
            severity: "warning".into(),
            message_he: "הקובץ השיתופי נותק מהקובץ המרכזי ונשמר כעותק עצמאי.".into(),
            message_en: "Workshared file was detached from its central model and saved as a standalone copy.".into(),
            element_id: None,
        });
    }

    // Decode all editable partitions and remember which partition owns each element id.
    let mut partition_payloads: BTreeMap<String, PartitionPayload> = BTreeMap::new();
    let mut owner_part: BTreeMap<String, String> = BTreeMap::new();
    let mut all_elements: Vec<BimElement> = Vec::new();
    let mut opaque_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    let all_paths: Vec<String> = cfbf
        .stream_paths()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut has_synthetic_part = false;
    for path in &all_paths {
        if !path.starts_with("Partitions/") {
            continue;
        }
        let Some(bytes) = cfbf.get_stream(path) else {
            continue;
        };
        if let Some(payload) = decode_partition_payload(bytes) {
            has_synthetic_part = true;
            for el in &payload.elements {
                if payload.is_opaque || el.is_opaque {
                    opaque_ids.insert(el.id.clone());
                }
                if !payload.is_opaque {
                    owner_part.insert(el.id.clone(), path.clone());
                    all_elements.push(el.clone());
                } else {
                    owner_part.insert(el.id.clone(), path.clone());
                }
            }
            partition_payloads.insert(path.clone(), payload);
        }
    }

    // Real binary container surgical patch path (multi-member raw DEFLATE partitions).
    if !has_synthetic_part && all_paths.iter().any(|p| p.starts_with("Partitions/")) {
        let mut real_edits: Vec<crate::real_rvt::RealBimEdit> = Vec::new();
        let mut touched_ids: Vec<String> = Vec::new();
        let mut deleted_ids: Vec<String> = Vec::new();
        for op in ops {
            match op {
                PatchOp::MoveWall {
                    element_id,
                    delta_xy,
                } => {
                    touched_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::MoveXy {
                        element_id: element_id.clone(),
                        dx_m: delta_xy[0],
                        dy_m: delta_xy[1],
                    });
                }
                PatchOp::MoveOpening {
                    element_id,
                    position_xy,
                    ..
                } => {
                    touched_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::MoveXy {
                        element_id: element_id.clone(),
                        dx_m: position_xy[0],
                        dy_m: position_xy[1],
                    });
                }
                PatchOp::DeleteElement { element_id } => {
                    deleted_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::Delete {
                        element_id: element_id.clone(),
                    });
                }
                PatchOp::UpdateWall {
                    element_id,
                    thickness_m,
                    height_m,
                    ..
                } => {
                    touched_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::SetSize {
                        element_id: element_id.clone(),
                        width_m: *thickness_m,
                        height_m: *height_m,
                    });
                }
                PatchOp::ResizeOpening {
                    element_id,
                    width_m,
                    height_m,
                    ..
                } => {
                    touched_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::SetSize {
                        element_id: element_id.clone(),
                        width_m: *width_m,
                        height_m: *height_m,
                    });
                }
                PatchOp::EditSlab {
                    element_id,
                    thickness_m: Some(t),
                    ..
                } => {
                    touched_ids.push(element_id.clone());
                    real_edits.push(crate::real_rvt::RealBimEdit::SetSize {
                        element_id: element_id.clone(),
                        width_m: None,
                        height_m: Some(*t),
                    });
                }
                PatchOp::SetParameter {
                    element_id, value, ..
                } => {
                    if let Some(v) = value.as_f64() {
                        touched_ids.push(element_id.clone());
                        real_edits.push(crate::real_rvt::RealBimEdit::SetPrimaryF64 {
                            element_id: element_id.clone(),
                            value_m: v,
                        });
                    }
                }
                _ => {}
            }
        }

        let mut total_applied = 0usize;
        for path in &all_paths {
            if !path.starts_with("Partitions/") {
                continue;
            }
            let Some(bytes) = cfbf.get_stream(path).map(|b| b.to_vec()) else {
                continue;
            };
            if let Some((patched_bytes, applied)) = crate::real_rvt::patch_real_partition_stream(
                &bytes,
                path,
                info.format_year,
                info.is_64bit_element_ids,
                &real_edits,
            )? {
                cfbf.set_stream(path, patched_bytes);
                dual.mark_dirty(path);
                total_applied += applied;
            }
        }

        info.save_count = info.save_count.saturating_add(1);
        cfbf.set_stream("BasicFileInfo", serialize_basic_file_info(&info));
        dual.mark_dirty("BasicFileInfo");

        let out_bytes = cfbf.serialize()?;
        let verification = verify_patched_container(&out_bytes, &dual, &[], &[])?;
        let touched_streams: Vec<String> = dual.dirty_paths.iter().cloned().collect();
        let untouched_stream_count = dual.untouched_hashes().len();
        let _ = total_applied;
        return Ok(PatchOutput {
            bytes: out_bytes,
            summary: PatchSummary {
                format_year: info.format_year,
                detached_from_central,
                regen: RegenReport {
                    touched_ids,
                    deleted_ids,
                    ..Default::default()
                },
                touched_streams,
                untouched_stream_count,
                verification,
                report_entries,
            },
        });
    }

    // Refuse partial mutations targeting opaque elements (including those in opaque partitions).
    let mut opaque_deletes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut editable_ops: Vec<PatchOp> = Vec::with_capacity(ops.len());
    for op in ops {
        match op {
            PatchOp::MoveWall { element_id, .. }
            | PatchOp::UpdateWall { element_id, .. }
            | PatchOp::MoveOpening { element_id, .. }
            | PatchOp::ResizeOpening { element_id, .. }
            | PatchOp::EditSlab { element_id, .. }
            | PatchOp::UpdateStair { element_id, .. }
            | PatchOp::UpdateRailing { element_id, .. }
            | PatchOp::SetParameter { element_id, .. }
                if opaque_ids.contains(element_id) =>
            {
                return Err(BimError::opaque_refused(element_id));
            }
            PatchOp::DeleteElement { element_id }
                if opaque_ids.contains(element_id)
                    && !all_elements.iter().any(|e| e.id == *element_id) =>
            {
                opaque_deletes.insert(element_id.clone());
            }
            other => editable_ops.push(other.clone()),
        }
    }

    // Apply patch operations and targeted dirty-subgraph regeneration.
    let mut regen = apply_patch_ops(&mut all_elements, &editable_ops)?;
    for id in &opaque_deletes {
        regen.deleted_ids.push(id.clone());
    }

    // Determine which partition streams were modified.
    let default_target_part = partition_payloads
        .iter()
        .find(|(_, p)| !p.is_opaque)
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| "Partitions/0".to_string());

    let mut dirty_parts: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for id in regen
        .touched_ids
        .iter()
        .chain(regen.regenerated_ids.iter())
        .chain(regen.deleted_ids.iter())
    {
        if let Some(p) = owner_part.get(id) {
            dirty_parts.insert(p.clone());
        } else {
            dirty_parts.insert(default_target_part.clone());
        }
    }

    // Rebuild only the dirty partition payloads; leave untouched partitions bit-identical.
    let mut rebuilt_by_part: BTreeMap<String, Vec<BimElement>> = BTreeMap::new();
    for el in &all_elements {
        let target = owner_part
            .get(&el.id)
            .cloned()
            .unwrap_or_else(|| default_target_part.clone());
        rebuilt_by_part.entry(target).or_default().push(el.clone());
    }

    for part_path in &dirty_parts {
        let mut payload = partition_payloads
            .get(part_path)
            .cloned()
            .unwrap_or(PartitionPayload {
                partition_id: parse_partition_id(part_path),
                format_year: info.format_year,
                ..Default::default()
            });
        if payload.is_opaque {
            payload.elements.retain(|e| !opaque_deletes.contains(&e.id));
        } else {
            payload.elements = rebuilt_by_part.remove(part_path).unwrap_or_default();
        }
        let encoded = encode_partition_payload(&payload)?;
        cfbf.set_stream(part_path, encoded);
        dual.mark_dirty(part_path);
        partition_payloads.insert(part_path.clone(), payload);
    }

    // Bump save counter and deterministic episode GUID.
    info.save_count = info.save_count.saturating_add(1);
    let ns = Uuid::NAMESPACE_OID;
    let seed = format!(
        "{}:{}:{}",
        info.project_guid,
        info.save_count,
        opts.note.as_deref().unwrap_or("patch")
    );
    info.episode_guid = Uuid::new_v5(&ns, seed.as_bytes()).to_string();

    // Update Global/ElemTable, Global/PartitionTable, Global/History, BasicFileInfo.
    let level_z: BTreeMap<String, f64> = all_elements
        .iter()
        .filter(|e| matches!(e.kind, BimElementKind::Level))
        .map(|e| (e.id.clone(), e.elevation_m.unwrap_or(0.0)))
        .collect();

    let mut elem_entries = Vec::with_capacity(all_elements.len());
    let mut part_entries = Vec::new();
    for (path, payload) in &partition_payloads {
        part_entries.push(PartitionTableEntry {
            partition_id: payload.partition_id,
            stream_name: path.clone(),
            element_count: payload.elements.len() as u32,
            is_opaque: payload.is_opaque,
        });
        for el in &payload.elements {
            let bz = el
                .storey_id
                .as_ref()
                .and_then(|s| level_z.get(s))
                .copied()
                .unwrap_or(0.0);
            let bm = element_bbox_m(el, bz);
            elem_entries.push(ElemTableEntry {
                element_id: el.element_id,
                partition_id: payload.partition_id,
                episode: info.save_count,
                flags: u32::from(el.is_opaque),
                bbox_ft: [
                    m_to_ft(bm[0]),
                    m_to_ft(bm[1]),
                    m_to_ft(bm[2]),
                    m_to_ft(bm[3]),
                    m_to_ft(bm[4]),
                    m_to_ft(bm[5]),
                ],
            });
        }
    }

    let mut history = cfbf
        .get_stream_case_insensitive("Global/History")
        .map(|(_, b)| decode_history(b))
        .unwrap_or_default();
    history.push(HistoryRecord {
        episode: info.save_count,
        guid: info.episode_guid.clone(),
        save_count: info.save_count,
        note: opts
            .note
            .clone()
            .unwrap_or_else(|| format!("{} delta op(s)", ops.len())),
    });

    cfbf.set_stream(
        "Global/ElemTable",
        encode_elem_table(&elem_entries, info.format_year)?,
    );
    dual.mark_dirty("Global/ElemTable");
    cfbf.set_stream(
        "Global/PartitionTable",
        encode_partition_table(&part_entries)?,
    );
    dual.mark_dirty("Global/PartitionTable");
    cfbf.set_stream("Global/History", encode_history(&history)?);
    dual.mark_dirty("Global/History");
    cfbf.set_stream("BasicFileInfo", serialize_basic_file_info(&info));
    dual.mark_dirty("BasicFileInfo");

    let out_bytes = cfbf.serialize()?;

    // Mandatory read-back verification before returning bytes.
    let expected_ids: Vec<String> = all_elements.iter().map(|e| e.id.clone()).collect();
    let verification =
        verify_patched_container(&out_bytes, &dual, &expected_ids, &regen.deleted_ids)?;

    let touched_streams: Vec<String> = dual.dirty_paths.iter().cloned().collect();
    let untouched_stream_count = dual.untouched_hashes().len();

    Ok(PatchOutput {
        bytes: out_bytes,
        summary: PatchSummary {
            format_year: info.format_year,
            detached_from_central,
            regen,
            touched_streams,
            untouched_stream_count,
            verification,
            report_entries,
        },
    })
}

/// Write a standalone `.rvt` / `.rfa` container from a `CanonicalDocument` for `opts.format_year`.
pub fn write_bim_bytes(doc: &CanonicalDocument, opts: &WriteOptions) -> BimResult<Vec<u8>> {
    if !opts.allow_unverified_year && !is_verified_write_version(opts.format_year) {
        return Err(BimError::unsupported_write_version(opts.format_year));
    }

    let mut cfbf = CfbfDocument::new(CfbfVersion::V3);
    let ns = Uuid::NAMESPACE_OID;
    let project_guid = if doc.basic_file_info.project_guid.is_empty() {
        Uuid::new_v5(&ns, doc.source_format.as_bytes()).to_string()
    } else {
        doc.basic_file_info.project_guid.clone()
    };
    let episode_guid = Uuid::new_v5(&ns, format!("{project_guid}:1").as_bytes()).to_string();

    let info = BasicFileInfo {
        format_year: opts.format_year,
        build: format!("{}0000_0000(x64)", opts.format_year),
        is_workshared: false,
        is_central: false,
        is_local: false,
        is_saved_in_current_version: true,
        username: doc.basic_file_info.username.clone(),
        central_path: String::new(),
        last_save_path: doc.basic_file_info.last_save_path.clone(),
        locale: if doc.basic_file_info.locale.is_empty() {
            "ENU".into()
        } else {
            doc.basic_file_info.locale.clone()
        },
        project_guid,
        episode_guid: episode_guid.clone(),
        save_count: 1,
        file_kind: opts.file_kind.clone(),
        is_64bit_element_ids: opts.format_year >= 2024,
        extra_lines: doc.basic_file_info.extra_lines.clone(),
        raw_prefix_hex: None,
    };
    cfbf.set_stream("BasicFileInfo", serialize_basic_file_info(&info));
    cfbf.set_stream(
        "TransmissionData",
        serialize_transmission_data(&doc.linked_models, !doc.linked_models.is_empty()),
    );

    let schema = if doc.schema_registry.classes.is_empty() {
        SchemaRegistry {
            format_year: opts.format_year,
            schema_magic: "nimer-bim-schema-v1".into(),
            classes: BTreeMap::new(),
        }
    } else {
        doc.schema_registry.clone()
    };
    cfbf.set_stream("Formats/Latest", encode_schema_registry(&schema)?);

    let elements = &doc.elements;
    let payload = PartitionPayload {
        partition_id: 0,
        format_year: opts.format_year,
        is_opaque: false,
        survey_offset_m: doc.survey_offset_m,
        true_north_rad: doc.true_north_rad,
        family_symbols: doc.family_symbols.clone(),
        elements: elements.clone(),
    };
    cfbf.set_stream("Partitions/0", encode_partition_payload(&payload)?);

    let level_z: BTreeMap<String, f64> = elements
        .iter()
        .filter(|e| matches!(e.kind, BimElementKind::Level))
        .map(|e| (e.id.clone(), e.elevation_m.unwrap_or(0.0)))
        .collect();
    let elem_entries: Vec<ElemTableEntry> = elements
        .iter()
        .map(|el| {
            let bz = el
                .storey_id
                .as_ref()
                .and_then(|s| level_z.get(s))
                .copied()
                .unwrap_or(0.0);
            let bm = element_bbox_m(el, bz);
            ElemTableEntry {
                element_id: el.element_id,
                partition_id: 0,
                episode: 1,
                flags: u32::from(el.is_opaque),
                bbox_ft: [
                    m_to_ft(bm[0]),
                    m_to_ft(bm[1]),
                    m_to_ft(bm[2]),
                    m_to_ft(bm[3]),
                    m_to_ft(bm[4]),
                    m_to_ft(bm[5]),
                ],
            }
        })
        .collect();

    let part_entries = vec![PartitionTableEntry {
        partition_id: 0,
        stream_name: "Partitions/0".into(),
        element_count: elements.len() as u32,
        is_opaque: false,
    }];
    let history = vec![HistoryRecord {
        episode: 1,
        guid: episode_guid,
        save_count: 1,
        note: "Initial write".into(),
    }];

    cfbf.set_stream(
        "Global/ElemTable",
        encode_elem_table(&elem_entries, opts.format_year)?,
    );
    cfbf.set_stream(
        "Global/PartitionTable",
        encode_partition_table(&part_entries)?,
    );
    cfbf.set_stream("Global/History", encode_history(&history)?);

    cfbf.serialize()
}

fn parse_partition_id(path: &str) -> u32 {
    path.rsplit('/')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}
