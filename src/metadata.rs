//! Root metadata stream parsers and serializers:
//! - `BasicFileInfo` (version year, build, GUIDs, worksharing flags, central path, locale, save counter)
//! - Embedded PNG preview (`RevitPreview4.0` / `*Preview*` stream)
//! - `TransmissionData` (external linked model / CAD reference graph)
//! - `PartAtom` (family XML type/parameter catalog)
//! - `Global/ContentDocuments` nested family container inventory

use crate::cfbf::CfbfDocument;
use crate::error::{BimError, BimResult};
use serde::{Deserialize, Serialize};

pub const VERIFIED_WRITE_VERSIONS: std::ops::RangeInclusive<u16> = 2018..=2027;

/// Check whether `year` is certified for direct binary surgical delta patching.
pub fn is_verified_write_version(year: u16) -> bool {
    VERIFIED_WRITE_VERSIONS.contains(&year)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasicFileInfo {
    pub format_year: u16,
    pub build: String,
    pub is_workshared: bool,
    pub is_central: bool,
    pub is_local: bool,
    pub is_saved_in_current_version: bool,
    pub username: String,
    pub central_path: String,
    pub last_save_path: String,
    pub locale: String,
    pub project_guid: String,
    pub episode_guid: String,
    pub save_count: u32,
    pub file_kind: String, // "project" | "family" | "template"
    pub is_64bit_element_ids: bool,
    /// Raw unknown key-value lines preserved verbatim for lossless round-tripping.
    #[serde(default)]
    pub extra_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedModelRef {
    pub id: String,
    pub path: String,
    pub format: String,
    pub load_state: String,
    pub is_relative: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartAtomInfo {
    pub family_name: String,
    pub category: String,
    pub types: Vec<String>,
    pub parameter_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreviewInfo {
    pub stream_path: String,
    pub width: u32,
    pub height: u32,
    pub byte_len: usize,
}

/// Detect encrypted / DRM-protected containers and refuse without attempting decryption.
pub fn check_not_encrypted(cfbf: &CfbfDocument) -> BimResult<()> {
    for path in cfbf.stream_paths() {
        let lower = path.to_ascii_lowercase();
        if lower.contains("encryptedpackage")
            || lower.contains("encryptioninfo")
            || lower.contains("drmcontent")
            || lower.contains("rightsmanagement")
        {
            return Err(BimError::encrypted(format!(
                "Container carries protection stream '{path}'; refusing without bypassing access controls"
            )));
        }
    }
    Ok(())
}

/// Parse `BasicFileInfo` from UTF-16LE or UTF-8 key-value lines.
pub fn parse_basic_file_info(raw: &[u8], file_ext_hint: &str) -> BasicFileInfo {
    let text = decode_utf16le_or_utf8(raw);
    let mut info = BasicFileInfo {
        format_year: 0,
        is_saved_in_current_version: true,
        file_kind: match file_ext_hint.to_ascii_lowercase().as_str() {
            "rfa" | "rft" => "family".to_string(),
            "rte" => "template".to_string(),
            _ => "project".to_string(),
        },
        ..Default::default()
    };

    for line in text.lines() {
        let trimmed = line.trim().trim_matches('\0');
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match key.as_str() {
                "worksharing" => {
                    let vl = val.to_ascii_lowercase();
                    info.is_workshared = vl.contains("central")
                        || vl.contains("local")
                        || vl == "true"
                        || vl == "yes"
                        || (vl.contains("enabled") && !vl.contains("not enabled"));
                    info.is_central = vl.contains("central");
                    info.is_local = vl.contains("local");
                }
                "iscentral" => info.is_central = parse_bool(&val),
                "islocal" => info.is_local = parse_bool(&val),
                "username" => info.username = val,
                "central model path" | "centralmodelpath" => info.central_path = val,
                "format" | "release" | "product version" => {
                    if let Some(y) = extract_year(&val) {
                        info.format_year = y;
                    }
                }
                "build" => {
                    info.build = val.clone();
                    if info.format_year == 0 {
                        if let Some(y) = extract_year(&val) {
                            info.format_year = y;
                        }
                    }
                }
                "last save path" | "lastsavepath" => info.last_save_path = val,
                "locale when saved" | "locale" => info.locale = val,
                "project spark file" | "filekind" => {
                    if val.to_ascii_lowercase().contains("family") {
                        info.file_kind = "family".to_string();
                    }
                }
                "all local changes saved to central" => {}
                "central model's version number corresponding to the last reload latest"
                | "savecount"
                | "save count" => {
                    if let Ok(n) = val.parse::<u32>() {
                        info.save_count = n;
                    }
                }
                "unique document guid" | "projectguid" | "project guid" => info.project_guid = val,
                "unique document increments" | "episodeguid" | "episode guid" => {
                    info.episode_guid = val
                }
                _ => {
                    if key.contains("format") && info.format_year == 0 {
                        if let Some(y) = extract_year(&val) {
                            info.format_year = y;
                        }
                    }
                    info.extra_lines.push(trimmed.to_string());
                }
            }
        } else if info.format_year == 0 {
            if let Some(y) = extract_year(trimmed) {
                info.format_year = y;
            }
        }
    }

    if info.format_year == 0 {
        if let Some(y) = extract_year(&text) {
            info.format_year = y;
        }
    }
    info.is_64bit_element_ids = info.format_year >= 2024;
    if info.is_central || info.is_local {
        info.is_workshared = true;
    }
    info
}

/// Serialize `BasicFileInfo` into clean UTF-16LE `BasicFileInfo` stream bytes.
pub fn serialize_basic_file_info(info: &BasicFileInfo) -> Vec<u8> {
    let ws = if info.is_central {
        "Central"
    } else if info.is_local {
        "Local"
    } else if info.is_workshared {
        "Enabled"
    } else {
        "Not enabled"
    };
    let mut text = String::new();
    text.push_str(&format!("Worksharing: {ws}\r\n"));
    text.push_str(&format!("Username: {}\r\n", info.username));
    text.push_str(&format!("Central Model Path: {}\r\n", info.central_path));
    text.push_str(&format!("Format: {}\r\n", info.format_year));
    let build = if info.build.is_empty() {
        format!("{}0000_0000(x64)", info.format_year)
    } else {
        info.build.clone()
    };
    text.push_str(&format!("Build: {build}\r\n"));
    text.push_str(&format!("Last Save Path: {}\r\n", info.last_save_path));
    text.push_str(&format!(
        "Locale when saved: {}\r\n",
        if info.locale.is_empty() {
            "ENU"
        } else {
            &info.locale
        }
    ));
    text.push_str(&format!("Project GUID: {}\r\n", info.project_guid));
    text.push_str(&format!("Episode GUID: {}\r\n", info.episode_guid));
    text.push_str(&format!("Save Count: {}\r\n", info.save_count));
    text.push_str(&format!("FileKind: {}\r\n", info.file_kind));
    for extra in &info.extra_lines {
        text.push_str(extra);
        text.push_str("\r\n");
    }

    let mut out = Vec::with_capacity(text.len() * 2 + 4);
    // 4-byte LE header version prefix + UTF-16LE payload.
    out.extend_from_slice(&0x0000_0001u32.to_le_bytes());
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Extract embedded PNG metadata from a preview stream inside `cfbf`.
pub fn extract_preview_info(cfbf: &CfbfDocument) -> Option<PreviewInfo> {
    const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    for path in cfbf.stream_paths() {
        if !path.to_ascii_lowercase().contains("preview") {
            continue;
        }
        let Some(data) = cfbf.get_stream(path) else {
            continue;
        };
        if let Some(pos) = data.windows(8).position(|w| w == PNG_SIG) {
            let png = &data[pos..];
            let (w, h) = if png.len() >= 24 {
                (
                    u32::from_be_bytes([png[16], png[17], png[18], png[19]]),
                    u32::from_be_bytes([png[20], png[21], png[22], png[23]]),
                )
            } else {
                (0, 0)
            };
            return Some(PreviewInfo {
                stream_path: path.to_string(),
                width: w,
                height: h,
                byte_len: png.len(),
            });
        }
    }
    None
}

/// Parse `TransmissionData` XML external-reference entries.
pub fn parse_transmission_data(raw: &[u8]) -> Vec<LinkedModelRef> {
    let text = decode_utf16le_or_utf8(raw);
    let mut out = Vec::new();
    let mut idx = 0usize;
    let mut cursor = 0usize;
    while let Some(rel_start) = text[cursor..].find("<ExternalFileReference") {
        let start = cursor + rel_start;
        let end = text[start..]
            .find("</ExternalFileReference>")
            .map(|e| start + e)
            .unwrap_or(text.len());
        let block = &text[start..end];
        let path = extract_xml_tag(block, "LastSavedPath")
            .or_else(|| extract_xml_tag(block, "DesiredPath"))
            .unwrap_or_default();
        let ref_type = extract_xml_tag(block, "ExternalFileReferenceType").unwrap_or_default();
        let load_state = extract_xml_tag(block, "DesiredLoadState")
            .or_else(|| extract_xml_tag(block, "LoadState"))
            .unwrap_or_else(|| "Loaded".to_string());
        let path_type = extract_xml_tag(block, "PathType").unwrap_or_default();
        if !path.is_empty() {
            idx += 1;
            let format = std::path::Path::new(&path)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| ref_type.to_ascii_lowercase());
            out.push(LinkedModelRef {
                id: format!("link-{idx}"),
                path,
                format,
                load_state,
                is_relative: path_type.eq_ignore_ascii_case("relative"),
            });
        }
        cursor = end.saturating_add(1).min(text.len());
    }
    out
}

pub fn serialize_transmission_data(links: &[LinkedModelRef], is_transmitted: bool) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<TransmissionData version=\"4\" isTransmitted=\"",
    );
    xml.push_str(if is_transmitted { "true" } else { "false" });
    xml.push_str("\">\n");
    for link in links {
        let ptype = if link.is_relative {
            "Relative"
        } else {
            "Absolute"
        };
        xml.push_str("  <ExternalFileReference>\n");
        xml.push_str(&format!(
            "    <ExternalFileReferenceType>{}</ExternalFileReferenceType>\n",
            xml_escape(&link.format)
        ));
        xml.push_str(&format!(
            "    <LastSavedPath>{}</LastSavedPath>\n",
            xml_escape(&link.path)
        ));
        xml.push_str(&format!(
            "    <DesiredPath>{}</DesiredPath>\n",
            xml_escape(&link.path)
        ));
        xml.push_str(&format!("    <PathType>{ptype}</PathType>\n"));
        xml.push_str(&format!(
            "    <DesiredLoadState>{}</DesiredLoadState>\n",
            xml_escape(&link.load_state)
        ));
        xml.push_str("  </ExternalFileReference>\n");
    }
    xml.push_str("</TransmissionData>\n");
    xml.into_bytes()
}

/// Parse `PartAtom` Atom/XML family type & parameter catalog.
pub fn parse_part_atom(raw: &[u8]) -> PartAtomInfo {
    let text = decode_utf16le_or_utf8(raw);
    let mut info = PartAtomInfo {
        family_name: extract_xml_tag(&text, "title").unwrap_or_default(),
        category: extract_xml_tag(&text, "term").unwrap_or_default(),
        types: Vec::new(),
        parameter_names: Vec::new(),
    };
    let mut cursor = 0usize;
    while let Some(pos) = text[cursor..].find("<type") {
        let s = cursor + pos;
        let end = text[s..].find('>').map(|e| s + e).unwrap_or(text.len());
        let tag = &text[s..end];
        if let Some(name) = extract_xml_attr(tag, "name") {
            if !info.types.contains(&name) {
                info.types.push(name);
            }
        }
        cursor = end.saturating_add(1).min(text.len());
    }
    let mut pcur = 0usize;
    while let Some(pos) = text[pcur..].find("<param") {
        let s = pcur + pos;
        let end = text[s..].find('>').map(|e| s + e).unwrap_or(text.len());
        let tag = &text[s..end];
        if let Some(name) = extract_xml_attr(tag, "name") {
            if !info.parameter_names.contains(&name) {
                info.parameter_names.push(name);
            }
        }
        pcur = end.saturating_add(1).min(text.len());
    }
    info
}

/// Decode UTF-16LE (BOM or heuristic null-byte ratio) with UTF-8 fallback.
pub fn decode_utf16le_or_utf8(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let sample = &raw[..raw.len().min(256)];
    let odd_nulls = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|&&b| b == 0)
        .count();
    let half = (sample.len() / 2).max(1);
    if odd_nulls * 4 >= half {
        // Skip optional 4-byte LE header prefix if present (common in BasicFileInfo).
        let start = if raw.len() >= 6 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
            4
        } else {
            0
        };
        let units: Vec<u16> = raw[start..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "1" | "enabled"
    )
}

fn extract_year(text: &str) -> Option<u16> {
    let bytes = text.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        if bytes[i] == b'2'
            && bytes[i + 1] == b'0'
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            if let Ok(s) = std::str::from_utf8(&bytes[i..i + 4]) {
                if let Ok(y) = s.parse::<u16>() {
                    if (2010..=2040).contains(&y) {
                        return Some(y);
                    }
                }
            }
        }
    }
    None
}

fn extract_xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = text.find(&open)? + open.len();
    let e = text[s..].find(&close)? + s;
    Some(xml_unescape(text[s..e].trim()))
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let s = tag.find(&needle)? + needle.len();
    let e = tag[s..].find('"')? + s;
    Some(xml_unescape(&tag[s..e]))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}
