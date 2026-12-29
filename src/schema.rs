//! Dynamic `Formats/Latest` runtime schema compiler.
//!
//! Parses:
//! 1. Structured JSON schema registries (used by synthetic fixtures and tests),
//! 2. Real binary `Formats/Latest` class tables (`[u16 name_len][ASCII class_name]`, optional
//!    inheritance marker `0x80` + base class name, `u32` version, `u32` field count, and
//!    `[u32 field_name_len][ASCII field_name]` + wire-type markers), and
//! 3. Conservative token extraction fallback when encountering truncated streams.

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
pub fn parse_formats_latest(raw: &[u8], format_year: u16) -> SchemaRegistry {
    if let Ok((_, decoded)) = decode_auto(raw) {
        if let Ok(mut reg) = serde_json::from_slice::<SchemaRegistry>(&decoded) {
            if reg.format_year == 0 {
                reg.format_year = format_year;
            }
            return reg;
        }
        if let Some(reg) = parse_binary_formats_latest(&decoded, format_year) {
            if !reg.classes.is_empty() {
                return reg;
            }
        }
        let extracted = extract_class_tokens(&decoded);
        if !extracted.is_empty() {
            return registry_from_tokens(format_year, "binary_tokens", extracted);
        }
    }

    let mut tokens = BTreeSet::new();
    for chunk in inflate_embedded_chunks(raw, 64) {
        if let Some(reg) = parse_binary_formats_latest(&chunk, format_year) {
            if !reg.classes.is_empty() {
                return reg;
            }
        }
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

/// Parse an inflated binary `Formats/Latest` class descriptor table.
///
/// Layout observed across 2009–2024 containers:
/// - `[u16 name_len][ASCII class_name]` (starting with an uppercase ASCII letter or `std::`)
/// - Optional base-class flag (`0x80` bit in following `u16` tag + 2 reserved bytes +
///   `[u16 base_len][ASCII base_name]`)
/// - `[u32 version]` and `[u32 field_count]`
/// - Per field: `[u32 field_name_len][ASCII field_name]` (typically `m_*`, `first`, `second`) +
///   wire-type marker byte (`0x0E` + type code / optional inline subtype).
pub fn parse_binary_formats_latest(buf: &[u8], format_year: u16) -> Option<SchemaRegistry> {
    if buf.len() < 16 {
        return None;
    }
    let mut classes: BTreeMap<String, ClassSchema> = BTreeMap::new();
    let mut i = 0usize;
    let n = buf.len();

    while i + 10 < n && classes.len() < 16_384 {
        let name_len = u16::from_le_bytes([buf[i], buf[i + 1]]) as usize;
        if !(3..=96).contains(&name_len) || i + 2 + name_len + 8 > n {
            i += 1;
            continue;
        }
        let name_bytes = &buf[i + 2..i + 2 + name_len];
        if !is_valid_class_name(name_bytes) {
            i += 1;
            continue;
        }
        let name = std::str::from_utf8(name_bytes).ok()?.to_string();
        let mut p = i + 2 + name_len;

        // Check that this actually precedes a class descriptor (flag+optional base+version+field_count)
        let mut base_class: Option<String> = None;
        let mut matched = false;
        let mut version = 0u32;
        let mut field_count = 0u32;

        if p + 4 <= n && (buf[p + 1] & 0x80) != 0 {
            let b_off = p + 4;
            if b_off + 2 <= n {
                let blen = u16::from_le_bytes([buf[b_off], buf[b_off + 1]]) as usize;
                if (2..=96).contains(&blen) && b_off + 2 + blen + 8 <= n {
                    let bbytes = &buf[b_off + 2..b_off + 2 + blen];
                    if is_valid_class_name(bbytes) {
                        base_class = std::str::from_utf8(bbytes).ok().map(|s| s.to_string());
                        let q = b_off + 2 + blen;
                        version = u32::from_le_bytes([buf[q], buf[q + 1], buf[q + 2], buf[q + 3]]);
                        field_count =
                            u32::from_le_bytes([buf[q + 4], buf[q + 5], buf[q + 6], buf[q + 7]]);
                        if version <= 500 && field_count <= 256 {
                            p = q + 8;
                            matched = true;
                        }
                    }
                }
            }
        }

        if !matched && p + 10 <= n {
            // Direct descriptor: [u16 flags = 0][u32 version][u32 field_count]
            let flags = u16::from_le_bytes([buf[p], buf[p + 1]]);
            if flags <= 0x0040 {
                let ver = u32::from_le_bytes([buf[p + 2], buf[p + 3], buf[p + 4], buf[p + 5]]);
                let fc = u32::from_le_bytes([buf[p + 6], buf[p + 7], buf[p + 8], buf[p + 9]]);
                if ver <= 500 && fc <= 256 {
                    // Require either 0 fields followed by another valid class or >=1 valid field name
                    let ok_empty = fc == 0 && looks_like_class_header(buf, p + 10);
                    let ok_field = fc > 0 && looks_like_field_header(buf, p + 10);
                    if ok_empty || ok_field {
                        version = ver;
                        field_count = fc;
                        p += 10;
                        matched = true;
                    }
                }
            }
        }

        if !matched {
            i += 1;
            continue;
        }

        // Collect declared field names right inside the class descriptor.
        let mut fields = Vec::new();
        let mut scan = p;
        let scan_end = (p + (field_count as usize) * 160 + 24).min(n);
        let mut ord = 0u32;
        while ord < field_count && scan + 6 <= scan_end {
            let flen = u32::from_le_bytes([buf[scan], buf[scan + 1], buf[scan + 2], buf[scan + 3]])
                as usize;
            if (2..=64).contains(&flen) && scan + 4 + flen <= n {
                let fbytes = &buf[scan + 4..scan + 4 + flen];
                if is_valid_field_name(fbytes) {
                    if let Ok(fname) = std::str::from_utf8(fbytes) {
                        let woff = scan + 4 + flen;
                        let wire_type = if woff + 2 <= n && buf[woff] == 0x0E {
                            format!("tag_0x{:02x}", buf[woff + 1])
                        } else {
                            "any".to_string()
                        };
                        fields.push(FieldSchema {
                            name: fname.to_string(),
                            wire_type,
                            ordinal: ord,
                        });
                        ord += 1;
                        scan = (woff + 2).min(n);
                        continue;
                    }
                }
            }
            scan += 1;
        }

        let entry = classes.entry(name.clone()).or_insert_with(|| ClassSchema {
            name,
            version,
            base_class: base_class.clone(),
            fields: fields.clone(),
        });
        if entry.fields.is_empty() && !fields.is_empty() {
            entry.fields = fields;
            entry.version = version;
            if entry.base_class.is_none() {
                entry.base_class = base_class;
            }
        }
        i = scan.max(i + 2 + name_len);
    }

    if classes.is_empty() {
        None
    } else {
        Some(SchemaRegistry {
            format_year,
            schema_magic: "binary_class_table".to_string(),
            classes,
        })
    }
}

fn is_valid_class_name(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || bytes.starts_with(b"std::")) {
        return false;
    }
    if !bytes.iter().any(|b| b.is_ascii_lowercase()) {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'<' | b'>' | b' ' | b',' | b'.')
    })
}

fn is_valid_field_name(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let ok_start = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    ok_start
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn looks_like_field_header(buf: &[u8], off: usize) -> bool {
    if off + 6 > buf.len() {
        return false;
    }
    let flen = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
    (2..=64).contains(&flen)
        && off + 4 + flen <= buf.len()
        && is_valid_field_name(&buf[off + 4..off + 4 + flen])
}

fn looks_like_class_header(buf: &[u8], off: usize) -> bool {
    if off + 6 > buf.len() {
        return false;
    }
    let len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
    (3..=96).contains(&len)
        && off + 2 + len <= buf.len()
        && is_valid_class_name(&buf[off + 2..off + 2 + len])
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
