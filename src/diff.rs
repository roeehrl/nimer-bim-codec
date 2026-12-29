//! Anonymized `schema-diff` analyzer comparing two BIM containers.
//!
//! Emits strictly structural deltas (format year, `ElemTable` record width, and
//! `Formats/Latest` class/field changes) with zero user text, element names, or coordinates.

use crate::cfbf::CfbfDocument;
use crate::db::detect_elem_table_layout;
use crate::error::BimResult;
use crate::metadata::{check_not_encrypted, parse_basic_file_info};
use crate::schema::parse_formats_latest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModifiedClassDelta {
    pub class_name: String,
    pub old_version: u32,
    pub new_version: u32,
    pub added_fields: Vec<String>,
    pub removed_fields: Vec<String>,
    pub retyped_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaDiffReport {
    pub old_format_year: u16,
    pub new_format_year: u16,
    pub old_elem_record_width: usize,
    pub new_elem_record_width: usize,
    pub old_id_bits: u16,
    pub new_id_bits: u16,
    pub unchanged_class_count: usize,
    pub added_classes: Vec<String>,
    pub removed_classes: Vec<String>,
    pub modified_classes: Vec<ModifiedClassDelta>,
    pub structural_stream_added: Vec<String>,
    pub structural_stream_removed: Vec<String>,
    pub requires_table_adapter_update: bool,
    pub sanitized_structural_only: bool,
}

pub fn schema_diff(old_bytes: &[u8], new_bytes: &[u8]) -> BimResult<SchemaDiffReport> {
    let old_cfbf = CfbfDocument::parse(old_bytes)?;
    let new_cfbf = CfbfDocument::parse(new_bytes)?;
    check_not_encrypted(&old_cfbf)?;
    check_not_encrypted(&new_cfbf)?;

    let old_info = old_cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, "rvt"))
        .unwrap_or_default();
    let new_info = new_cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, "rvt"))
        .unwrap_or_default();

    let old_schema = old_cfbf
        .get_stream_case_insensitive("Formats/Latest")
        .map(|(_, b)| parse_formats_latest(b, old_info.format_year))
        .unwrap_or_default();
    let new_schema = new_cfbf
        .get_stream_case_insensitive("Formats/Latest")
        .map(|(_, b)| parse_formats_latest(b, new_info.format_year))
        .unwrap_or_default();

    let old_layout = old_cfbf
        .get_stream_case_insensitive("Global/ElemTable")
        .map(|(_, b)| detect_elem_table_layout(b, old_info.format_year))
        .unwrap_or((
            if old_info.format_year >= 2024 { 40 } else { 28 },
            old_info.is_64bit_element_ids,
        ));
    let new_layout = new_cfbf
        .get_stream_case_insensitive("Global/ElemTable")
        .map(|(_, b)| detect_elem_table_layout(b, new_info.format_year))
        .unwrap_or((
            if new_info.format_year >= 2024 { 40 } else { 28 },
            new_info.is_64bit_element_ids,
        ));

    let mut unchanged_class_count = 0usize;
    let mut added_classes = Vec::new();
    let mut removed_classes = Vec::new();
    let mut modified_classes = Vec::new();

    for (name, new_cls) in &new_schema.classes {
        let Some(old_cls) = old_schema.classes.get(name) else {
            added_classes.push(name.clone());
            continue;
        };
        let old_fields: BTreeMap<&str, &str> = old_cls
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.wire_type.as_str()))
            .collect();
        let new_fields: BTreeMap<&str, &str> = new_cls
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.wire_type.as_str()))
            .collect();

        let mut added_fields = Vec::new();
        let mut removed_fields = Vec::new();
        let mut retyped_fields = Vec::new();

        for (fnm, fty) in &new_fields {
            match old_fields.get(fnm) {
                None => added_fields.push(format!("{fnm}:{fty}")),
                Some(old_ty) if old_ty != fty => {
                    retyped_fields.push(format!("{fnm}:{old_ty}->{fty}"))
                }
                _ => {}
            }
        }
        for (fnm, fty) in &old_fields {
            if !new_fields.contains_key(fnm) {
                removed_fields.push(format!("{fnm}:{fty}"));
            }
        }

        if old_cls.version == new_cls.version
            && added_fields.is_empty()
            && removed_fields.is_empty()
            && retyped_fields.is_empty()
        {
            unchanged_class_count += 1;
        } else {
            modified_classes.push(ModifiedClassDelta {
                class_name: name.clone(),
                old_version: old_cls.version,
                new_version: new_cls.version,
                added_fields,
                removed_fields,
                retyped_fields,
            });
        }
    }
    for name in old_schema.classes.keys() {
        if !new_schema.classes.contains_key(name) {
            removed_classes.push(name.clone());
        }
    }

    // Only report structural stream category names (masking numeric Partitions/* indices).
    let old_streams = canonical_stream_names(&old_cfbf);
    let new_streams = canonical_stream_names(&new_cfbf);
    let structural_stream_added: Vec<String> = new_streams
        .iter()
        .filter(|s| !old_streams.contains(*s))
        .cloned()
        .collect();
    let structural_stream_removed: Vec<String> = old_streams
        .iter()
        .filter(|s| !new_streams.contains(*s))
        .cloned()
        .collect();

    let requires_table_adapter_update =
        old_layout.0 != new_layout.0 || old_layout.1 != new_layout.1;

    Ok(SchemaDiffReport {
        old_format_year: old_info.format_year,
        new_format_year: new_info.format_year,
        old_elem_record_width: old_layout.0,
        new_elem_record_width: new_layout.0,
        old_id_bits: if old_layout.1 { 64 } else { 32 },
        new_id_bits: if new_layout.1 { 64 } else { 32 },
        unchanged_class_count,
        added_classes,
        removed_classes,
        modified_classes,
        structural_stream_added,
        structural_stream_removed,
        requires_table_adapter_update,
        sanitized_structural_only: true,
    })
}

fn canonical_stream_names(cfbf: &CfbfDocument) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for p in cfbf.stream_paths() {
        if p.starts_with("Partitions/") {
            set.insert("Partitions/<n>".to_string());
        } else if p.starts_with("Global/ContentDocuments") {
            set.insert("Global/ContentDocuments".to_string());
        } else {
            set.insert(p.to_string());
        }
    }
    set.into_iter().collect()
}
