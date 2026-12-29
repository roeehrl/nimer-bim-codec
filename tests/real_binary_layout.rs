//! Synthetic tests covering real-layout multi-member raw-DEFLATE streams, binary-prefixed
//! `BasicFileInfo`, binary `Formats/Latest` class tables, `28B`/`40B` `Global/ElemTable` rows,
//! Hebrew UTF-16LE `Partitions/*` records, and surgical member-level binary patching.

use flate2::write::DeflateEncoder;
use flate2::Compression;
use nimer_bim_codec::cfbf::{CfbfDocument, CfbfVersion};
use nimer_bim_codec::paging::{decode_multi_member_deflate, reencode_multi_member_deflate};
use nimer_bim_codec::schema::parse_binary_formats_latest;
use nimer_bim_codec::{
    inspect_bim_bytes, patch_bim_bytes, read_bim_bytes, schema_diff, PatchOp, PatchOptions,
};
use std::io::Write;

fn gzip_member_with_custom_trailer(payload: &[u8], trailer: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x0B];
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).unwrap();
    out.extend_from_slice(&enc.finish().unwrap());
    out.extend_from_slice(trailer);
    out
}

fn utf16le_prefixed(s: &str) -> Vec<u8> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = Vec::with_capacity(4 + units.len() * 2);
    out.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn framed_body(eid: u64, is_64: bool, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if is_64 {
        out.extend_from_slice(&eid.to_le_bytes());
    } else {
        out.extend_from_slice(&(eid as u32).to_le_bytes());
    }
    out.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // class hash
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out
}

fn binary_class_desc(name: &str, base: Option<&str>, version: u32, fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    if let Some(b) = base {
        out.push(0x00);
        out.push(0x80);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b.as_bytes());
    } else {
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f.as_bytes());
        out.push(0x0E);
        out.push(0x01);
    }
    out
}

fn build_real_layout_rvt(year: u16, extra_field: Option<&str>) -> Vec<u8> {
    let is_64 = year >= 2024;
    let mut cfbf = CfbfDocument::new(CfbfVersion::V3);

    // Binary-prefixed BasicFileInfo using "Product Build:" for <=2018 and "Format:" for >=2019
    let mut bfi = vec![0x0A, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let kv = if year <= 2018 {
        format!(
            "Worksharing: Not enabled\r\nUsername: \r\nCentral Model Path: \r\nProduct Build: Sample BIM {year} (Build: {}0623_1151(x64))\r\nLocale when saved: ENU\r\n",
            year - 1
        )
    } else {
        format!(
            "Worksharing: Not enabled\r\nUsername: \r\nCentral Model Path: \r\nFormat: {year}\r\nBuild: {year}0328_1600(x64)\r\nLocale when saved: ENU\r\n"
        )
    };
    for u in kv.encode_utf16() {
        bfi.extend_from_slice(&u.to_le_bytes());
    }
    cfbf.set_stream("BasicFileInfo", bfi);

    // Formats/Latest binary class table wrapped in raw DEFLATE with non-standard trailer
    let mut fmt_raw = Vec::new();
    fmt_raw.extend_from_slice(&[0x00, 0x00]);
    let mut wall_fields = vec!["m_height", "m_width"];
    if let Some(ef) = extra_field {
        wall_fields.push(ef);
    }
    fmt_raw.extend_from_slice(&binary_class_desc(
        "Wall",
        Some("HostObj"),
        if extra_field.is_some() { 14 } else { 12 },
        &wall_fields,
    ));
    fmt_raw.extend_from_slice(&binary_class_desc("Level", None, 4, &["m_elevation"]));
    cfbf.set_stream(
        "Formats/Latest",
        gzip_member_with_custom_trailer(&fmt_raw, &[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0]),
    );

    // Global/ElemTable with 8B prefix + <HI + 28B (<=2023) or 40B (2024+) rows
    let rec_w = if is_64 { 40usize } else { 28usize };
    let mut et = Vec::new();
    et.extend_from_slice(&0x0583u16.to_le_bytes());
    et.extend_from_slice(&3u32.to_le_bytes());
    for i in 1u64..=3 {
        let mut row = vec![0u8; rec_w];
        if is_64 {
            row[0..8].copy_from_slice(&i.to_le_bytes());
        } else {
            row[0..4].copy_from_slice(&(i as u32).to_le_bytes());
        }
        et.extend_from_slice(&row);
    }
    let mut et_stream = vec![0x01, 0, 0, 0, 0, 0, 0, 0];
    et_stream.extend_from_slice(&gzip_member_with_custom_trailer(
        &et,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ));
    cfbf.set_stream("Global/ElemTable", et_stream);

    // Partitions/0 with 44B prefix and 2 separate compressed members (level + Hebrew Mamad wall)
    let mut lvl_body = Vec::new();
    lvl_body.extend_from_slice(&(-2_000_240i32).to_le_bytes());
    lvl_body.extend_from_slice(&0.0f64.to_le_bytes());
    lvl_body.extend_from_slice(&utf16le_prefixed("קומת קרקע"));
    let m1 = framed_body(101, is_64, &lvl_body);

    let mut wall_body = Vec::new();
    wall_body.extend_from_slice(&(-2_000_011i32).to_le_bytes());
    wall_body.extend_from_slice(&10.0f64.to_le_bytes());
    wall_body.extend_from_slice(&0.0f64.to_le_bytes());
    wall_body.extend_from_slice(&26.0f64.to_le_bytes());
    wall_body.extend_from_slice(&0.0f64.to_le_bytes());
    wall_body.extend_from_slice(&utf16le_prefixed("קיר ממ\"ד 25"));
    let m2 = framed_body(102, is_64, &wall_body);

    let mut part = vec![0x09u8; 44];
    part.extend_from_slice(&gzip_member_with_custom_trailer(
        &m1,
        &[0xAA, 0xBB, 0xCC, 0xDD],
    ));
    part.extend_from_slice(&gzip_member_with_custom_trailer(
        &m2,
        &[0x11, 0x22, 0x33, 0x44],
    ));
    cfbf.set_stream("Partitions/0", part);

    cfbf.serialize().unwrap()
}

#[test]
fn multi_member_deflate_preserves_untouched_member_bits() {
    let m1 = gzip_member_with_custom_trailer(
        b"first-untouched-member-payload-0123456789",
        &[0xAA, 0xBB, 0xCC, 0xDD],
    );
    let m2 = gzip_member_with_custom_trailer(
        b"second-target-member-payload-abcdefghij",
        &[0x11, 0x22, 0x33, 0x44],
    );
    let mut raw = vec![0x07u8; 44];
    raw.extend_from_slice(&m1);
    raw.extend_from_slice(&m2);

    let dec = decode_multi_member_deflate(&raw, 1024 * 1024).expect("decode multi-member");
    assert_eq!(dec.prefix_len, 44);
    assert_eq!(dec.members.len(), 2);

    let m2_start = dec.members[1].inflated_start;
    let re =
        reencode_multi_member_deflate(&dec, &raw, &[(m2_start, m2_start + 6, b"SECOND".to_vec())])
            .unwrap();
    // Prefix and member 1 compressed bytes must remain bit-for-bit identical!
    assert_eq!(&re[..44 + m1.len()], &raw[..44 + m1.len()]);
    let dec2 = decode_multi_member_deflate(&re, 1024 * 1024).unwrap();
    assert!(dec2
        .inflated
        .starts_with(b"first-untouched-member-payload-0123456789"));
    assert!(String::from_utf8_lossy(&dec2.inflated).contains("SECOND-target-member"));
}

#[test]
fn real_layout_2018_and_2024_inspect_read_diff_and_patch() {
    let b2018 = build_real_layout_rvt(2018, None);
    let b2024 = build_real_layout_rvt(2024, Some("m_structuralRole"));

    let i18 = inspect_bim_bytes(&b2018, "rvt").expect("inspect 2018");
    assert_eq!(i18.basic_file_info.format_year, 2018);
    assert_eq!(i18.elem_record_width, 28);
    assert!(!i18.basic_file_info.is_64bit_element_ids);
    assert!(i18.basic_file_info.extra_lines.is_empty());

    let i24 = inspect_bim_bytes(&b2024, "rvt").expect("inspect 2024");
    assert_eq!(i24.basic_file_info.format_year, 2024);
    assert_eq!(i24.elem_record_width, 40);
    assert!(i24.basic_file_info.is_64bit_element_ids);
    assert_eq!(i24.schema_class_count, 2);

    let d18 = read_bim_bytes(&b2018, "rvt").expect("read 2018");
    assert!(d18.storeys.iter().any(|s| s.name == "קומת קרקע"));
    assert!(d18
        .walls
        .iter()
        .any(|w| w.name.contains("ממ\"ד") && w.structural_role == "shelter"));

    let diff = schema_diff(&b2018, &b2024).expect("diff");
    assert_eq!(diff.old_elem_record_width, 28);
    assert_eq!(diff.new_elem_record_width, 40);
    assert!(diff.requires_table_adapter_update);
    assert!(diff.modified_classes.iter().any(|c| c.class_name == "Wall"));

    let patched = patch_bim_bytes(
        &b2024,
        &[PatchOp::SetParameter {
            element_id: "bim-0-102".into(),
            name: "Length".into(),
            value: serde_json::json!(5.0),
        }],
        &PatchOptions::default(),
    )
    .expect("patch real 2024");
    assert!(patched.summary.verification.verification_passed);
    assert!(patched
        .summary
        .touched_streams
        .contains(&"Partitions/0".to_string()));
    assert!(!patched
        .summary
        .touched_streams
        .contains(&"Formats/Latest".to_string()));

    let fmt_check = parse_binary_formats_latest(
        &{
            let mut raw = vec![0u8, 0];
            raw.extend_from_slice(&binary_class_desc(
                "Floor",
                Some("CeilingAndFloor"),
                7,
                &["m_slab"],
            ));
            raw
        },
        2024,
    )
    .unwrap();
    assert_eq!(
        fmt_check.classes["Floor"].base_class.as_deref(),
        Some("CeilingAndFloor")
    );
}
