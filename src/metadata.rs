//! Root metadata stream parsers and serializers:
//! - `BasicFileInfo` (binary prefix preserved cleanly, version year, build, GUIDs,
//!   worksharing flags, central path, locale, save counter)
//! - Embedded PNG preview (`*Preview4.0` / `*Preview*` stream)
//! - `TransmissionData` (4-byte length-prefixed UTF-16LE / UTF-8 XML external references)
//! - `PartAtom` (family XML type/parameter catalog)
//! - `ProjectInformation` (embedded ZIP/XML Atom metadata)

use crate::cfbf::CfbfDocument;
use crate::error::{BimError, BimResult};
use crate::paging::inflate_raw_deflate;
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
    /// Binary prefix preceding the UTF-16LE key-value text block (when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_prefix_hex: Option<String>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectInfoMeta {
    pub title: String,
    pub entries: Vec<(String, String)>,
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

/// Locate the byte offset where the UTF-16LE key-value text block starts inside `BasicFileInfo`.
fn find_kv_start_utf16(raw: &[u8]) -> Option<usize> {
    for marker in [
        "Worksharing:",
        "Format:",
        "Build:",
        "Username:",
        "Central Model Path:",
    ] {
        let needle: Vec<u8> = marker
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        if let Some(pos) = raw
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
        {
            return Some(pos);
        }
    }
    None
}

/// Parse `BasicFileInfo` from binary-prefixed UTF-16LE or plain UTF-16LE/UTF-8 key-value lines.
pub fn parse_basic_file_info(raw: &[u8], file_ext_hint: &str) -> BasicFileInfo {
    let (prefix_bytes, text) = if let Some(start) = find_kv_start_utf16(raw) {
        let pref = if start > 4 { Some(&raw[..start]) } else { None };
        let kv = decode_utf16le_exact(&raw[start..]);
        (pref, kv)
    } else {
        (None, decode_utf16le_or_utf8(raw))
    };

    let mut info = BasicFileInfo {
        format_year: 0,
        is_saved_in_current_version: true,
        file_kind: match file_ext_hint.to_ascii_lowercase().as_str() {
            "rfa" | "rft" => "family".to_string(),
            "rte" => "template".to_string(),
            _ => "project".to_string(),
        },
        raw_prefix_hex: prefix_bytes.map(hex_encode),
        ..Default::default()
    };

    for line in text.lines() {
        let trimmed = line
            .trim()
            .trim_matches(|c: char| c == '\0' || c == '\u{0a0d}');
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
                "central model path" | "centralmodelpath" | "central file path" => {
                    info.central_path = val
                }
                "format" | "release" | "product version" => {
                    if let Some(y) = extract_year(&val) {
                        info.format_year = y;
                    }
                }
                k if k == "build" || k.ends_with(" build") => {
                    info.build = val.clone();
                    if info.format_year == 0 {
                        if let Some(y) = extract_year_from_build(&val) {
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
                    // Skip stray non-printable fragments if any remain.
                    if trimmed.chars().all(|c| !c.is_control() || c == '\t') {
                        info.extra_lines.push(trimmed.to_string());
                    }
                }
            }
        } else if info.format_year == 0 {
            if let Some(y) = extract_year(trimmed) {
                info.format_year = y;
            }
        }
    }

    if info.format_year == 0 {
        if let Some(y) = extract_year_from_build(&info.build) {
            info.format_year = y;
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
/// Preserves the binary prefix header when originating from a binary-prefixed container.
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
        if !extra.trim().is_empty() {
            text.push_str(extra);
            text.push_str("\r\n");
        }
    }

    let prefix = info
        .raw_prefix_hex
        .as_deref()
        .and_then(hex_decode)
        .unwrap_or_else(|| 0x0000_0001u32.to_le_bytes().to_vec());

    let mut out = Vec::with_capacity(prefix.len() + text.len() * 2);
    out.extend_from_slice(&prefix);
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

/// Parse `TransmissionData` XML external-reference entries (handling optional 4-byte LE length prefix).
pub fn parse_transmission_data(raw: &[u8]) -> Vec<LinkedModelRef> {
    let payload = if raw.len() >= 6 {
        let maybe_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if maybe_len > 0 && maybe_len <= raw.len() - 4 && raw[4] == b'<' {
            &raw[4..4 + maybe_len]
        } else if raw[4] == b'<' && raw[5] == 0 {
            &raw[4..]
        } else {
            raw
        }
    } else {
        raw
    };
    let text = decode_utf16le_or_utf8(payload);
    let mut links = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("<ExternalFileReference") {
        let start = pos + rel;
        let end = text[start..]
            .find("</ExternalFileReference>")
            .map(|e| start + e + "</ExternalFileReference>".len())
            .or_else(|| text[start..].find("/>").map(|e| start + e + 2))
            .unwrap_or(text.len());
        let block = &text[start..end];
        let id = xml_tag_or_attr(block, "ElementId")
            .unwrap_or_else(|| format!("link-{}", links.len() + 1));
        let path = xml_tag_or_attr(block, "LastSavedPath")
            .or_else(|| xml_tag_or_attr(block, "DesiredPath"))
            .or_else(|| xml_tag_or_attr(block, "Path"))
            .unwrap_or_default();
        let path_type = xml_tag_or_attr(block, "PathType").unwrap_or_default();
        let load_state = xml_tag_or_attr(block, "LoadState")
            .or_else(|| xml_tag_or_attr(block, "DesiredLoadState"))
            .unwrap_or_else(|| "Unknown".into());
        let ref_type = xml_tag_or_attr(block, "ExternalFileReferenceType")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let ext = path
            .rsplit('.')
            .next()
            .filter(|_| path.contains('.'))
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_model_ext = matches!(
            ext.as_str(),
            "rvt" | "rfa" | "rte" | "dwg" | "dxf" | "ifc" | "dgn" | "skp" | "nwc" | "nwd"
        );
        let is_model_type = ext.is_empty()
            && (ref_type.contains("link") || ref_type.contains("cad") || ref_type.contains("ifc"))
            && !ref_type.contains("keynote")
            && !ref_type.contains("assembly")
            && !ref_type.contains("classification");
        if !path.is_empty() && (is_model_ext || is_model_type) {
            links.push(LinkedModelRef {
                id,
                path,
                format: if ext.is_empty() { "rvt".into() } else { ext },
                load_state,
                is_relative: path_type.to_ascii_lowercase().contains("relative"),
            });
        }
        pos = end;
    }
    links
}

/// Serialize `TransmissionData` back into clean UTF-16LE XML.
pub fn serialize_transmission_data(links: &[LinkedModelRef], is_transmitted: bool) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<TransmissionData isTransmitted=\"",
    );
    xml.push_str(if is_transmitted { "true" } else { "false" });
    xml.push_str("\">\n");
    for l in links {
        let ptype = if l.is_relative {
            "Relative"
        } else {
            "Absolute"
        };
        xml.push_str(&format!(
            "  <ExternalFileReference>\n    <ElementId>{}</ElementId>\n    <LastSavedPath>{}</LastSavedPath>\n    <PathType>{}</PathType>\n    <LoadState>{}</LoadState>\n  </ExternalFileReference>\n",
            xml_escape(&l.id),
            xml_escape(&l.path),
            ptype,
            xml_escape(&l.load_state)
        ));
    }
    xml.push_str("</TransmissionData>\n");
    xml.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// Parse `PartAtom` XML family catalog.
pub fn parse_part_atom(raw: &[u8]) -> PartAtomInfo {
    let text = decode_utf16le_or_utf8(raw);
    let mut info = PartAtomInfo {
        family_name: xml_tag_or_attr(&text, "title").unwrap_or_default(),
        category: xml_tag_or_attr(&text, "term").unwrap_or_default(),
        types: Vec::new(),
        parameter_names: Vec::new(),
    };
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("<g:name>") {
        let s = pos + rel + 8;
        if let Some(e) = text[s..].find("</g:name>") {
            let val = text[s..s + e].trim().to_string();
            if !val.is_empty() && !info.types.contains(&val) {
                info.types.push(val);
            }
            pos = s + e + 9;
        } else {
            break;
        }
    }
    if info.types.is_empty() {
        let mut p = 0usize;
        while let Some(rel) = text[p..].find("<type name=\"") {
            let s = p + rel + 12;
            if let Some(e) = text[s..].find('"') {
                let val = text[s..s + e].trim().to_string();
                if !val.is_empty() && !info.types.contains(&val) {
                    info.types.push(val);
                }
                p = s + e + 1;
            } else {
                break;
            }
        }
    }
    if info.types.is_empty() {
        let mut p = 0usize;
        while let Some(rel) = text[p..].find("type=\"") {
            let s = p + rel + 6;
            if let Some(e) = text[s..].find('"') {
                let val = text[s..s + e].trim().to_string();
                if !val.is_empty() && !info.types.contains(&val) {
                    info.types.push(val);
                }
                p = s + e + 1;
            } else {
                break;
            }
        }
    }
    let mut p = 0usize;
    while let Some(rel) = text[p..].find("<param name=\"") {
        let s = p + rel + 13;
        if let Some(e) = text[s..].find('"') {
            let val = text[s..s + e].trim().to_string();
            if !val.is_empty() && !info.parameter_names.contains(&val) {
                info.parameter_names.push(val);
            }
            p = s + e + 1;
        } else {
            break;
        }
    }
    info
}

/// Parse `ProjectInformation` embedded ZIP archive (`PK\x03\x04`) containing Atom XML metadata.
pub fn parse_project_information(raw: &[u8]) -> Option<ProjectInfoMeta> {
    if raw.len() < 30 || &raw[..4] != b"PK\x03\x04" {
        if raw.starts_with(b"<?xml") || raw.starts_with(b"<entry") {
            let text = decode_utf16le_or_utf8(raw);
            return Some(ProjectInfoMeta {
                title: xml_tag_or_attr(&text, "title").unwrap_or_default(),
                entries: Vec::new(),
            });
        }
        return None;
    }
    let mut pos = 0usize;
    while pos + 30 <= raw.len() && &raw[pos..pos + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes([raw[pos + 8], raw[pos + 9]]);
        let comp_sz =
            u32::from_le_bytes([raw[pos + 18], raw[pos + 19], raw[pos + 20], raw[pos + 21]])
                as usize;
        let fname_len = u16::from_le_bytes([raw[pos + 26], raw[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([raw[pos + 28], raw[pos + 29]]) as usize;
        let name_start = pos + 30;
        let data_start = name_start + fname_len + extra_len;
        if data_start + comp_sz > raw.len() {
            break;
        }
        let fname = String::from_utf8_lossy(&raw[name_start..name_start + fname_len]);
        let payload = &raw[data_start..data_start + comp_sz];
        if fname.to_ascii_lowercase().ends_with(".xml") {
            let xml_bytes = if method == 0 {
                payload.to_vec()
            } else if method == 8 {
                inflate_raw_deflate(payload).unwrap_or_default()
            } else {
                Vec::new()
            };
            if !xml_bytes.is_empty() {
                let text = decode_utf16le_or_utf8(&xml_bytes);
                let title = xml_tag_or_attr(&text, "title").unwrap_or_default();
                let mut entries = Vec::new();
                for tag in ["category", "author", "name", "updated", "content"] {
                    if let Some(v) = xml_tag_or_attr(&text, tag) {
                        if !v.is_empty() {
                            entries.push((tag.to_string(), v));
                        }
                    }
                }
                return Some(ProjectInfoMeta { title, entries });
            }
        }
        pos = data_start + comp_sz;
    }
    None
}

pub fn decode_utf16le_exact(raw: &[u8]) -> String {
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u16s)
}

pub fn decode_utf16le_or_utf8(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        return decode_utf16le_exact(&raw[2..]);
    }
    let slice =
        if raw.len() >= 4 && raw[0] == 0x01 && raw[1] == 0x00 && raw[2] == 0x00 && raw[3] == 0x00 {
            &raw[4..]
        } else {
            raw
        };
    let even = slice.len() - (slice.len() % 2);
    let zero_odd = slice.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
    let total_pairs = (even / 2).max(1);
    if zero_odd * 10 >= total_pairs * 4 {
        let u16s: Vec<u16> = slice[..even]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        decode_utf8_or_cp1255(raw)
    }
}

fn decode_utf8_or_cp1255(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    raw.iter()
        .map(|&b| match b {
            0x00..=0x7F => b as char,
            0xA4 => '\u{20AA}',
            0xAA => '\u{00D7}',
            0xBA => '\u{00F7}',
            0xA0..=0xBF => b as char,
            0xD7 => '\u{05F3}',
            0xD8 => '\u{05F4}',
            0xE0..=0xFA => char::from_u32(0x05D0 + (b - 0xE0) as u32).unwrap_or('?'),
            _ => b as char,
        })
        .collect()
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "enabled"
    )
}

fn extract_year(s: &str) -> Option<u16> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        if bytes[i] == b'2'
            && bytes[i + 1] == b'0'
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            if let Ok(y) = s[i..i + 4].parse::<u16>() {
                if (2008..=2040).contains(&y) {
                    return Some(y);
                }
            }
        }
    }
    None
}

fn extract_year_from_build(build: &str) -> Option<u16> {
    // Prefer explicit product year appearing before "(Build: ...)" metadata.
    if let Some(before_paren) = build.split('(').next() {
        if let Some(y) = extract_year(before_paren) {
            return Some(y);
        }
    }
    // Otherwise check YYYYMMDD build timestamp (which is typically year-1 or year).
    let trimmed = build.trim();
    if trimmed.len() >= 8 && trimmed.as_bytes()[..8].iter().all(|b| b.is_ascii_digit()) {
        if let Ok(y) = trimmed[..4].parse::<u16>() {
            if (2008..=2040).contains(&y) {
                return Some(y + 1);
            }
        }
    }
    extract_year(build)
}

fn xml_tag_or_attr(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    if let Some(i) = xml.find(&open) {
        let s = i + open.len();
        if let Some(e) = xml[s..].find(&close) {
            return Some(xml[s..s + e].trim().to_string());
        }
    }
    let attr = format!("{name}=\"");
    if let Some(i) = xml.find(&attr) {
        let s = i + attr.len();
        if let Some(e) = xml[s..].find('"') {
            return Some(xml[s..s + e].trim().to_string());
        }
    }
    None
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}
