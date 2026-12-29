//! Dynamic `Formats/Latest` runtime schema compiler.
//!
//! Reads the embedded schema registry from a container's `Formats/Latest` stream so
//! new format years that append fields or add classes remain readable on Day 0.

use crate::error::BimResult;
use crate::paging::{decode_auto, inflate_embedded_chunks};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldSchema {
    pub name: String,
    pub wire_type: String,
    #[serde(default)]
    pub ordinal: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClassSchema {
    pub name: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_class: Option<String>,
    #[serde(default)]
    pub fields: Vec<FieldSchema>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaRegistry {
    pub format_year: u16,
    pub schema_magic: String,
    pub classes: BTreeMap<String, ClassSchema>,
}

/// Serialize a `SchemaRegistry` into deterministic JSON for `Formats/Latest`.
pub fn encode_schema_registry(reg: &SchemaRegistry) -> BimResult<Vec<u8>> {
    serde_json::to_vec(reg).map_err(|e| crate::error::BimError::corrupt_stream(e.to_string()))
}

/// Parse a `Formats/Latest` stream into a `SchemaRegistry`.
///
/// Supports:
/// 1. Structured JSON schema tables (paged, gzip, zlib, or raw), and
/// 2. Arbitrary binary streams (extracting printable identifier-like class tokens from
///    inflated chunks so `schema-diff` works on any external container).
pub fn parse_formats_latest(raw: &[u8], format_year: u16) -> SchemaRegistry {
    if let Ok((_, decoded)) = decode_auto(raw) {
        if let Ok(mut reg) = serde_json::from_slice::<SchemaRegistry>(&decoded) {
            if reg.format_year == 0 {
                reg.format_year = format_year;
            }
            return reg;
        }
        // Fallback: scan decoded payload for ASCII class tokens.
        let extracted = extract_class_tokens(&decoded);
        if !extracted.is_empty() {
            return registry_from_tokens(format_year, "binary_tokens", extracted);
        }
    }

    let mut tokens = BTreeSet::new();
    for chunk in inflate_embedded_chunks(raw, 64) {
        for tok in extract_class_tokens(&chunk) {
            tokens.insert(tok);
            if tokens.len() >= 4096 {
                break;
            }
        }
    }
    if tokens.is_empty() {
        for tok in extract_class_tokens(raw) {
            tokens.insert(tok);
            if tokens.len() >= 4096 {
                break;
            }
        }
    }
    registry_from_tokens(format_year, "binary_embedded", tokens)
}

fn registry_from_tokens(format_year: u16, magic: &str, tokens: BTreeSet<String>) -> SchemaRegistry {
    let mut classes = BTreeMap::new();
    for name in tokens {
        classes.insert(
            name.clone(),
            ClassSchema {
                name,
                version: 1,
                base_class: None,
                fields: Vec::new(),
            },
        );
    }
    SchemaRegistry {
        format_year,
        schema_magic: magic.to_string(),
        classes,
    }
}

/// Extract conservative CamelCase / architectural class-name tokens without capturing
/// arbitrary user prose or file paths.
fn extract_class_tokens(bytes: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut cur = Vec::<u8>::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b == b'_' {
            cur.push(b);
            if cur.len() > 64 {
                cur.clear();
            }
        } else {
            if cur.len() >= 5
                && cur.len() <= 48
                && cur[0].is_ascii_uppercase()
                && cur.iter().any(|c| c.is_ascii_lowercase())
                && is_likely_schema_token(&cur)
            {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    out.insert(s.to_string());
                }
            }
            cur.clear();
        }
    }
    out
}

fn is_likely_schema_token(tok: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(tok) else {
        return false;
    };
    const PREFIXES: &[&str] = &[
        "Wall",
        "Floor",
        "Slab",
        "Roof",
        "Ceiling",
        "Level",
        "Grid",
        "Room",
        "Space",
        "Stair",
        "Railing",
        "Door",
        "Window",
        "Family",
        "View",
        "Dim",
        "Curtain",
        "Mullion",
        "Column",
        "Beam",
        "Foundation",
        "Element",
        "GRep",
        "GNode",
        "GCurve",
        "GSolid",
        "GMesh",
        "Param",
        "Schema",
        "Compound",
        "Material",
        "Phase",
        "Category",
        "Opening",
        "Shaft",
    ];
    PREFIXES.iter().any(|p| s.starts_with(p))
}
