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

#[test]
fn transmission_data_filters_non_model_files() {
    let xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<TransmissionData isTransmitted=\"false\">\n",
        "  <ExternalFileReference><ElementId>1</ElementId><LastSavedPath>Keynotes_2024.txt</LastSavedPath><PathType>Relative</PathType><LoadState>Loaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>2</ElementId><LastSavedPath>Classifications.txt</LastSavedPath><PathType>Relative</PathType><LoadState>Loaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>3</ElementId><LastSavedPath>SiblingBlock.rvt</LastSavedPath><PathType>Relative</PathType><LoadState>NotLoaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>4</ElementId><LastSavedPath>Structure.dwg</LastSavedPath><PathType>Relative</PathType><LoadState>NotLoaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>5</ElementId><LastSavedPath>MEP.ifc</LastSavedPath><PathType>Relative</PathType><LoadState>NotLoaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>6</ElementId><ExternalFileReferenceType>ModelLink</ExternalFileReferenceType><LastSavedPath>HostNoExt</LastSavedPath><PathType>Relative</PathType><LoadState>NotLoaded</LoadState></ExternalFileReference>\n",
        "  <ExternalFileReference><ElementId>7</ElementId><ExternalFileReferenceType>KeynoteTable</ExternalFileReferenceType><LastSavedPath>KeynotesNoExt</LastSavedPath><PathType>Relative</PathType><LoadState>Loaded</LoadState></ExternalFileReference>\n",
        "</TransmissionData>\n"
    );
    let raw: Vec<u8> = xml.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let links = nimer_bim_codec::metadata::parse_transmission_data(&raw);
    let names: Vec<&str> = links.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(
        names,
        vec!["SiblingBlock.rvt", "Structure.dwg", "MEP.ifc", "HostNoExt"]
    );
}

#[test]
fn clip_overlapping_rooms_trims_corner_and_dedups() {
    use nimer_bim_codec::adapters::{clip_overlapping_room_boxes, polygon_area_abs};
    use nimer_bim_codec::db::{BimElement, BimElementKind};
    use std::collections::BTreeMap;

    let make_room =
        |id: &str, eid: u64, name: &str, x0: f64, y0: f64, x1: f64, y1: f64| BimElement {
            id: id.into(),
            element_id: eid,
            unique_id: id.into(),
            kind: BimElementKind::Room,
            category: "OST_Rooms".into(),
            name: name.into(),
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
            thickness_m: None,
            width_m: None,
            depth_m: None,
            sill_m: None,
            rotation_rad: None,
            fixture_kind: None,
            line_xy: Vec::new(),
            polygon_xy: vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]],
            holes_xy: Vec::new(),
            layers: Vec::new(),
            riser_count: None,
            tread_depth_m: None,
            parameters: BTreeMap::new(),
            grep: None,
        };

    let mut els = vec![
        make_room("r-big", 1, "מגורים", 0.0, 0.0, 5.0, 4.0),
        make_room("r-dup", 2, "Room 2", 0.0, 0.0, 5.0, 4.0),
        make_room("r-corner", 3, "פיר", 0.0, 0.0, 1.0, 1.0),
        make_room("r-strip", 4, "מטבח", 4.0, 0.0, 6.0, 4.0),
    ];
    clip_overlapping_room_boxes(&mut els);
    assert!(!els.iter().any(|e| e.id == "r-dup"));
    let big = els.iter().find(|e| e.id == "r-big").unwrap();
    // 5x4 = 20, minus corner 1x1 = 19, minus overlapping right strip 1x4 = 15 (or clipped sequentially).
    assert!(polygon_area_abs(&big.polygon_xy) < 20.0);
    assert!(big.polygon_xy.len() == 6 || big.polygon_xy.len() == 4);

    // Pure corner bite yields an exact 6-vertex L polygon with area 20 - 1 = 19 m^2.
    let mut corner_only = vec![
        make_room("r-big", 1, "מגורים", 0.0, 0.0, 5.0, 4.0),
        make_room("r-corner", 2, "פיר", 0.0, 0.0, 1.0, 1.0),
    ];
    clip_overlapping_room_boxes(&mut corner_only);
    let lpoly = &corner_only
        .iter()
        .find(|e| e.id == "r-big")
        .unwrap()
        .polygon_xy;
    assert_eq!(lpoly.len(), 6);
    assert!((polygon_area_abs(lpoly) - 19.0).abs() < 1e-6);
}

#[allow(clippy::too_many_arguments)]
fn build_s1_header_64(
    eid: u64,
    cat: i32,
    owner_view: i64,
    refs: &[u64],
    bbox_m: Option<[f64; 6]>,
) -> Vec<u8> {
    let mut body = vec![0u8; 160];
    body[0..4].copy_from_slice(&[0x55, 0x11, 0x00, 0x00]); // hdr magic
    body[6..10].copy_from_slice(&cat.to_le_bytes());
    body[14..22].copy_from_slice(&owner_view.to_le_bytes());
    for (i, &r) in refs.iter().enumerate() {
        let off = 28 + i * 8;
        body[off..off + 8].copy_from_slice(&r.to_le_bytes());
    }
    if let Some(bb) = bbox_m {
        let ft = |m: f64| m / 0.3048;
        for (i, v) in bb.iter().enumerate() {
            body[76 + i * 8..76 + i * 8 + 8].copy_from_slice(&ft(*v).to_le_bytes());
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&eid.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out
}

fn build_s2_block_64(eid: u64, body: &[u8]) -> Vec<u8> {
    framed_body(eid, true, body)
}

fn s2_instance_body(
    s1_bb_m: [f64; 6],
    local_z_override: Option<(f64, f64)>,
    label: &str,
) -> Vec<u8> {
    let ft = |m: f64| m / 0.3048;
    let mut body = vec![0u8; 320];
    let z0 = local_z_override.map(|p| p.0).unwrap_or(s1_bb_m[2]);
    let z1 = local_z_override.map(|p| p.1).unwrap_or(s1_bb_m[5]);
    let vals = [s1_bb_m[0], s1_bb_m[1], z0, s1_bb_m[3], s1_bb_m[4], z1];
    for (i, v) in vals.iter().enumerate() {
        body[80 + i * 8..80 + i * 8 + 8].copy_from_slice(&ft(*v).to_le_bytes());
    }
    let cx = (s1_bb_m[0] + s1_bb_m[3]) * 0.5;
    let cy = (s1_bb_m[1] + s1_bb_m[4]) * 0.5;
    body[260..268].copy_from_slice(&ft(cx).to_le_bytes());
    body[268..276].copy_from_slice(&ft(cy).to_le_bytes());
    body.extend_from_slice(&utf16le_prefixed(label));
    body
}

#[test]
fn s1_decoder_handles_labels_foundation_curtain_sleeve_blast_sill_and_railing() {
    use nimer_bim_codec::real_rvt::{
        decode_real_partition_with_graph, prescan_real_partition_labels, GlobalLabelGraph,
        CAT_CURTAIN_PANELS, CAT_DOORS, CAT_FURNITURE, CAT_LEVELS, CAT_RAILINGS, CAT_WALLS,
        CAT_WINDOWS,
    };
    use std::collections::BTreeSet;

    let mut raw_s1 = Vec::new();
    let mut raw_s2 = Vec::new();
    let mut valid_eids = BTreeSet::new();

    // Levels: Foundation (-0.80 m) and Level 1 (0.00 m), Level 2 (3.30 m)
    for (eid, name, elev_m) in [
        (100u64, "Foundation", -0.80f64),
        (101u64, "Level 1", 0.00f64),
        (102u64, "Level 2", 3.30f64),
    ] {
        valid_eids.insert(eid);
        raw_s1.extend_from_slice(&build_s1_header_64(eid, CAT_LEVELS, -1, &[], None));
        let mut lb = vec![0u8; 460];
        let z_off = lb.len() - 56;
        lb[z_off..z_off + 8].copy_from_slice(&(elev_m / 0.3048).to_le_bytes());
        let n_off = lb.len() - 24;
        lb[n_off..n_off + 8].copy_from_slice(&1.0f64.to_le_bytes());
        let lbl = utf16le_prefixed(name);
        lb[16..16 + lbl.len()].copy_from_slice(&lbl);
        raw_s2.extend_from_slice(&build_s2_block_64(eid, &lb));
    }

    // Type definition (no bbox) + wall referencing level 102 and type 200
    valid_eids.insert(200);
    raw_s1.extend_from_slice(&build_s1_header_64(200, CAT_WALLS, -1, &[], None));
    let mut wt = Vec::new();
    wt.extend_from_slice(&utf16le_prefixed("B2010")); // uniformat stripped
    wt.extend_from_slice(&utf16le_prefixed("Project")); // junk stripped
    wt.extend_from_slice(&utf16le_prefixed("קיר חוץ 25"));
    raw_s2.extend_from_slice(&build_s2_block_64(200, &wt));

    // North balcony wall on Level 2 (y=2.0, x=0..4, z=3.3..6.1)
    valid_eids.insert(201);
    raw_s1.extend_from_slice(&build_s1_header_64(
        201,
        CAT_WALLS,
        -1,
        &[102, 200],
        Some([0.0, 2.0, 3.3, 4.0, 2.25, 6.1]),
    ));

    // Opaque curtain panel (must be skipped)
    valid_eids.insert(300);
    raw_s1.extend_from_slice(&build_s1_header_64(
        300,
        CAT_CURTAIN_PANELS,
        -1,
        &[102],
        Some([0.5, 2.0, 3.3, 1.5, 2.1, 6.1]),
    ));
    raw_s2.extend_from_slice(&build_s2_block_64(
        300,
        &utf16le_prefixed("Anodized aluminum cladding"),
    ));

    // Glazed curtain panel (must be kept with is_curtain_panel=true)
    valid_eids.insert(301);
    raw_s1.extend_from_slice(&build_s1_header_64(
        301,
        CAT_CURTAIN_PANELS,
        -1,
        &[102],
        Some([2.0, 2.0, 3.3, 3.2, 2.1, 6.1]),
    ));
    raw_s2.extend_from_slice(&build_s2_block_64(
        301,
        &s2_instance_body([2.0, 2.0, 3.3, 3.2, 2.1, 6.1], None, "Clear glazing"),
    ));

    // MEP pipe sleeve authored as CAT_WINDOWS (raw_h=0.25, max_xy=0.25 -> skipped)
    valid_eids.insert(302);
    raw_s1.extend_from_slice(&build_s1_header_64(
        302,
        CAT_WINDOWS,
        -1,
        &[102],
        Some([0.2, 2.0, 4.5, 0.45, 2.2, 4.75]),
    ));

    // Upper-storey window whose S2 bbox carries local Z (0.0..1.0) while S1 bbox is world Z (4.4..5.4)
    valid_eids.insert(303);
    raw_s1.extend_from_slice(&build_s1_header_64(
        303,
        CAT_WINDOWS,
        -1,
        &[102],
        Some([1.0, 2.0, 4.4, 2.0, 2.25, 5.4]),
    ));
    raw_s2.extend_from_slice(&build_s2_block_64(
        303,
        &s2_instance_body(
            [1.0, 2.0, 4.4, 2.0, 2.25, 5.4],
            Some((0.0, 1.0)),
            "חלון 100/100",
        ),
    ));

    // Mamad blast door with 1.06 m outer frame -> 0.80 m clear passage
    valid_eids.insert(304);
    raw_s1.extend_from_slice(&build_s1_header_64(
        304,
        CAT_DOORS,
        -1,
        &[102],
        Some([3.0, 2.0, 3.3, 4.06, 2.25, 5.38]),
    ));
    raw_s2.extend_from_slice(&build_s2_block_64(
        304,
        &s2_instance_body([3.0, 2.0, 3.3, 4.06, 2.25, 5.38], None, "DR_MMD"),
    ));

    // Sunken living-room chair overlapping Foundation/Level 1 (-0.35..0.55) -> assigned Level 1
    valid_eids.insert(305);
    raw_s1.extend_from_slice(&build_s1_header_64(
        305,
        CAT_FURNITURE,
        -1,
        &[],
        Some([1.0, 1.0, -0.45, 1.8, 1.8, 0.55]),
    ));

    // U-shaped balcony railing touching wall 201 on its south edge (y=2.0, x=0..4, y=2..4)
    valid_eids.insert(306);
    raw_s1.extend_from_slice(&build_s1_header_64(
        306,
        CAT_RAILINGS,
        -1,
        &[102],
        Some([0.0, 2.0, 3.3, 4.0, 4.0, 4.35]),
    ));

    let mut payload = raw_s1;
    // Separator bytes so S2 range begins cleanly
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&raw_s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x11, 0x22, 0x33, 0x44]);

    let mut graph = GlobalLabelGraph::default();
    prescan_real_partition_labels(&stream, true, Some(&valid_eids), &mut graph);
    assert!(graph.datum_eids.contains(&101));
    assert!(graph.datum_eids.contains(&102));

    let dec = decode_real_partition_with_graph(
        &stream,
        "Partitions/0",
        2026,
        true,
        Some(&valid_eids),
        Some(&graph),
    )
    .expect("decode s1");

    let wall = dec.elements.iter().find(|e| e.element_id == 201).unwrap();
    assert_eq!(wall.name, "קיר חוץ 25");
    assert_eq!(wall.storey_id.as_deref(), Some("bim-0-102"));

    let facade_panel = dec.elements.iter().find(|e| e.element_id == 300).unwrap();
    assert_eq!(facade_panel.fixture_kind.as_deref(), Some("facade_panel"));
    let glazed = dec.elements.iter().find(|e| e.element_id == 301).unwrap();
    assert_eq!(
        glazed
            .parameters
            .get("is_curtain_panel")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(!dec.elements.iter().any(|e| e.element_id == 302));

    let win = dec.elements.iter().find(|e| e.element_id == 303).unwrap();
    assert!((win.sill_m.unwrap_or(0.0) - 1.1).abs() < 0.05);

    let door = dec.elements.iter().find(|e| e.element_id == 304).unwrap();
    assert!((door.width_m.unwrap_or(0.0) - 0.80).abs() < 0.02);
    assert_eq!(
        door.parameters.get("is_blast").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(door.parameters.contains_key("frame_outer_width_m"));

    let chair = dec.elements.iter().find(|e| e.element_id == 305).unwrap();
    assert_eq!(chair.storey_id.as_deref(), Some("bim-0-101"));

    let rail = dec.elements.iter().find(|e| e.element_id == 306).unwrap();
    assert_eq!(rail.line_xy.len(), 4);
}

#[test]
fn elem_table_resync_design_options_brep_rooms_stairs_and_fixtures() {
    use nimer_bim_codec::db::BimElementKind;
    use nimer_bim_codec::real_rvt::{
        decode_real_elem_table, decode_real_partition_with_graph, prescan_real_partition_labels,
        GlobalLabelGraph, CAT_CASEWORK, CAT_CURTAIN_PANELS, CAT_FURNITURE, CAT_LEVELS,
        CAT_PLUMBING, CAT_ROOMS, CAT_STAIRS_LANDINGS, CAT_STAIRS_RUNS, CAT_WALLS,
    };
    use std::collections::BTreeSet;

    // 1. 64-bit ElemTable with duplicated ID at +20 and a 7-byte mid-stream variable gap
    let mut et = Vec::new();
    et.extend_from_slice(&0x05C9u16.to_le_bytes());
    et.extend_from_slice(&80u32.to_le_bytes());
    let mut live_set = BTreeSet::new();
    let push_row = |buf: &mut Vec<u8>, id: u64| {
        let mut r = vec![0u8; 40];
        r[0..8].copy_from_slice(&id.to_le_bytes());
        r[20..28].copy_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&r);
    };
    for id in 500u64..540u64 {
        push_row(&mut et, id);
        live_set.insert(id);
    }
    et.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03]); // gap
    for id in 540u64..580u64 {
        push_row(&mut et, id);
        live_set.insert(id);
    }
    let et_stream = gzip_member_with_custom_trailer(&et, &[0; 8]);
    let (rec_w, is_64, parsed_et) = decode_real_elem_table(&et_stream, 2026).expect("elem table");
    assert_eq!(rec_w, 40);
    assert!(is_64);
    assert_eq!(parsed_et.len(), 80);
    assert!(parsed_et.iter().any(|e| e.element_id == 579));

    // 2. Build S1 + S2 partition testing live filter, design_option_id filter, B-Rep room loop,
    // tilted wall axis, stair run/landing, curtain door, and fixture taxonomy.
    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let hdr_opt = |eid: u64, cat: i32, opt: i64, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        // body starts at offset 12 inside h; design_option_id is at body[38..46]
        h[12 + 38..12 + 46].copy_from_slice(&opt.to_le_bytes());
        h
    };
    let ft = |m: f64| m / 0.3048;

    // Level 1 (eid 501, 0.0m) & Level 2 (eid 502, 3.3m)
    for (eid, name, elev_m) in [(501u64, "קומת קרקע", 0.0f64), (502u64, "קומה 1", 3.3f64)]
    {
        s1.extend_from_slice(&hdr_opt(eid, CAT_LEVELS, -1, &[], None));
        let mut lb = vec![0u8; 460];
        let z_off = lb.len() - 56;
        lb[z_off..z_off + 8].copy_from_slice(&ft(elev_m).to_le_bytes());
        let n_off = lb.len() - 24;
        lb[n_off..n_off + 8].copy_from_slice(&1.0f64.to_le_bytes());
        let u = utf16le_prefixed(name);
        lb[16..16 + u.len()].copy_from_slice(&u);
        s2.extend_from_slice(&build_s2_block_64(eid, &lb));
    }

    // Deleted wall (eid 999 NOT in live_set) -> must be dropped
    s1.extend_from_slice(&hdr_opt(
        999,
        CAT_WALLS,
        -1,
        &[501],
        Some([0.0, 0.0, 0.0, 4.0, 0.2, 3.0]),
    ));
    // Secondary design-option wall (eid 510, opt = 777 > 0) -> must be dropped
    s1.extend_from_slice(&hdr_opt(
        510,
        CAT_WALLS,
        777,
        &[501],
        Some([0.0, 1.0, 0.0, 4.0, 1.2, 3.0]),
    ));
    // Live main-model wall with both BASE (501) and TOP (502) refs -> must assign to 501 (not 502!)
    s1.extend_from_slice(&hdr_opt(
        511,
        CAT_WALLS,
        -1,
        &[502, 501],
        Some([10.0, 10.0, 0.0, 10.35, 16.0, 3.3]),
    ));
    // Attach two vertical planar faces tilted slightly along +Y, 0.25m apart
    let mut wb = vec![0u8; 400];
    let push_vface =
        |buf: &mut Vec<u8>, off: usize, px: f64, py: f64, pz: f64, vx: f64, vy: f64| {
            let vals = [ft(px), ft(py), ft(pz), 0.0, 0.0, 1.0, vx, vy, 0.0];
            for (i, v) in vals.iter().enumerate() {
                buf[off + i * 8..off + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
        };
    push_vface(&mut wb, 140, 10.05, 10.2, 0.0, 0.0, 1.0);
    push_vface(&mut wb, 220, 10.30, 15.8, 0.0, 0.0, 1.0);
    s2.extend_from_slice(&build_s2_block_64(511, &wb));

    // Live L-shaped room (eid 512) with 6-vertex -174-byte tail polygon
    s1.extend_from_slice(&hdr_opt(
        512,
        CAT_ROOMS,
        -1,
        &[501],
        Some([0.0, 0.0, 0.0, 4.0, 4.0, 2.44]),
    ));
    let verts: [[f64; 2]; 6] = [
        [0.0, 0.0],
        [4.0, 0.0],
        [4.0, 2.0],
        [2.0, 2.0],
        [2.0, 4.0],
        [0.0, 4.0],
    ];
    let mut rb = vec![0u8; 200 + verts.len() * 174 + 72];
    let rlen = rb.len();
    for (i, v) in verts.iter().rev().enumerate() {
        let o = rlen - 72 - i * 174;
        rb[o..o + 8].copy_from_slice(&ft(v[0]).to_le_bytes());
        rb[o + 8..o + 16].copy_from_slice(&ft(v[1]).to_le_bytes());
        rb[o + 16..o + 24].copy_from_slice(&ft(2.44).to_le_bytes());
    }
    let rlbl = utf16le_prefixed("מגורים");
    rb[16..16 + rlbl.len()].copy_from_slice(&rlbl);
    s2.extend_from_slice(&build_s2_block_64(512, &rb));

    // Component stair run (513) & landing (514)
    s1.extend_from_slice(&hdr_opt(
        513,
        CAT_STAIRS_RUNS,
        -1,
        &[501],
        Some([5.0, 5.0, 0.0, 6.0, 7.6, 1.65]),
    ));
    s1.extend_from_slice(&hdr_opt(
        514,
        CAT_STAIRS_LANDINGS,
        -1,
        &[501],
        Some([5.0, 7.6, 1.50, 7.2, 8.7, 1.65]),
    ));

    // Curtain panel door (515)
    s1.extend_from_slice(&hdr_opt(
        515,
        CAT_CURTAIN_PANELS,
        -1,
        &[501],
        Some([8.0, 10.0, 0.0, 9.0, 10.1, 2.2]),
    ));
    s2.extend_from_slice(&build_s2_block_64(
        515,
        &utf16le_prefixed("דלת כניסה ראשית בניין"),
    ));

    // Fixtures: rug (516), kitchen casework (517), washer (518), round coffee table (519),
    // chair (520), floor drain clutter (521 -> skipped)
    s1.extend_from_slice(&hdr_opt(
        516,
        CAT_FURNITURE,
        -1,
        &[501],
        Some([1.0, 1.0, 0.0, 3.0, 3.2, 0.15]),
    ));
    s2.extend_from_slice(&build_s2_block_64(516, &utf16le_prefixed("FU_Rug")));
    s1.extend_from_slice(&hdr_opt(
        517,
        CAT_CASEWORK,
        -1,
        &[501],
        Some([10.0, 1.0, 0.0, 13.4, 3.6, 1.74]),
    ));
    s2.extend_from_slice(&build_s2_block_64(517, &utf16le_prefixed("Kitchen Unit")));
    s1.extend_from_slice(&hdr_opt(
        518,
        CAT_PLUMBING,
        -1,
        &[501],
        Some([14.0, 1.0, 0.0, 14.6, 1.6, 0.85]),
    ));
    s2.extend_from_slice(&build_s2_block_64(
        518,
        &utf16le_prefixed("Wash-Dry Closet"),
    ));
    s1.extend_from_slice(&hdr_opt(
        519,
        CAT_FURNITURE,
        -1,
        &[501],
        Some([2.0, 2.0, 0.0, 3.0, 3.0, 0.32]),
    ));
    s2.extend_from_slice(&build_s2_block_64(519, &utf16le_prefixed("Table - Round")));
    s1.extend_from_slice(&hdr_opt(
        520,
        CAT_FURNITURE,
        -1,
        &[501],
        Some([3.5, 2.0, 0.0, 4.03, 2.53, 0.89]),
    ));
    s1.extend_from_slice(&hdr_opt(
        521,
        CAT_PLUMBING,
        -1,
        &[501],
        Some([6.0, 6.0, 0.0, 6.15, 6.15, 0.40]),
    ));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x11, 0x22, 0x33, 0x44]);

    let mut graph = GlobalLabelGraph::default();
    prescan_real_partition_labels(&stream, true, Some(&live_set), &mut graph);
    let dec = decode_real_partition_with_graph(
        &stream,
        "Partitions/0",
        2026,
        true,
        Some(&live_set),
        Some(&graph),
    )
    .expect("decode v0.2.7");

    assert!(!dec.elements.iter().any(|e| e.element_id == 999));
    assert!(!dec.elements.iter().any(|e| e.element_id == 510));

    let wall = dec.elements.iter().find(|e| e.element_id == 511).unwrap();
    assert_eq!(wall.storey_id.as_deref(), Some("bim-0-501"));
    assert!((wall.thickness_m.unwrap_or(0.0) - 0.25).abs() < 0.02);
    assert_eq!(wall.structural_role.as_deref(), Some("load_bearing"));

    let room = dec.elements.iter().find(|e| e.element_id == 512).unwrap();
    assert_eq!(room.polygon_xy.len(), 6);
    assert_eq!(
        room.parameters
            .get("exact_brep_polygon")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    let stair = dec.elements.iter().find(|e| e.element_id == 513).unwrap();
    assert_eq!(
        stair
            .parameters
            .get("is_stair_run")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let landing = dec.elements.iter().find(|e| e.element_id == 514).unwrap();
    assert_eq!(
        landing
            .parameters
            .get("is_stair_landing")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let cdoor = dec.elements.iter().find(|e| e.element_id == 515).unwrap();
    assert_eq!(cdoor.kind, BimElementKind::Door);

    assert_eq!(
        dec.elements
            .iter()
            .find(|e| e.element_id == 516)
            .unwrap()
            .fixture_kind
            .as_deref(),
        Some("rug")
    );
    assert_eq!(
        dec.elements
            .iter()
            .find(|e| e.element_id == 517)
            .unwrap()
            .fixture_kind
            .as_deref(),
        Some("kitchen_counter")
    );
    assert_eq!(
        dec.elements
            .iter()
            .find(|e| e.element_id == 518)
            .unwrap()
            .fixture_kind
            .as_deref(),
        Some("washer")
    );
    assert_eq!(
        dec.elements
            .iter()
            .find(|e| e.element_id == 519)
            .unwrap()
            .fixture_kind
            .as_deref(),
        Some("coffee_table_round")
    );
    assert_eq!(
        dec.elements
            .iter()
            .find(|e| e.element_id == 520)
            .unwrap()
            .fixture_kind
            .as_deref(),
        Some("chair")
    );
    assert!(!dec.elements.iter().any(|e| e.element_id == 521));
}

#[test]
fn pipe_sleeve_windows_and_coarse_non_brep_room_duplicates_are_dropped() {
    use nimer_bim_codec::adapters::clip_overlapping_room_boxes;
    use nimer_bim_codec::db::{BimElement, BimElementKind};
    use nimer_bim_codec::real_rvt::{
        decode_real_partition_with_graph, prescan_real_partition_labels, GlobalLabelGraph,
        CAT_LEVELS, CAT_WINDOWS,
    };
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Real S1 partition with 4-inch pipe sleeve (530) and high-sill vent (531) vs real window (532)
    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let mut live_set = BTreeSet::new();
    for id in [501u64, 530, 531, 532] {
        live_set.insert(id);
    }
    let build_hdr = |eid: u64, cat: i32, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        h[12 + 38..12 + 46].copy_from_slice(&(-1i64).to_le_bytes());
        h
    };
    s1.extend_from_slice(&build_hdr(501, CAT_LEVELS, &[], None));
    let mut lvl_body = vec![0u8; 460];
    let len_l = lvl_body.len();
    lvl_body[len_l - 56..len_l - 48].copy_from_slice(&0.0f64.to_le_bytes());
    lvl_body[len_l - 24..len_l - 16].copy_from_slice(&1.0f64.to_le_bytes());
    let u = utf16le_prefixed("Floor 1");
    lvl_body[16..16 + u.len()].copy_from_slice(&u);
    s2.extend_from_slice(&build_s2_block_64(501, &lvl_body));

    // Pipe sleeve window (label matches 4'' pipe / צינור כניסת אוויר)
    s1.extend_from_slice(&build_hdr(
        530,
        CAT_WINDOWS,
        &[501],
        Some([2.0, 2.0, 0.0, 2.7, 2.2, 2.55]),
    ));
    s2.extend_from_slice(&build_s2_block_64(
        530,
        &utf16le_prefixed("צינור כניסת אוויר"),
    ));
    // High-sill small vent (sill=2.22, h=0.35)
    s1.extend_from_slice(&build_hdr(
        531,
        CAT_WINDOWS,
        &[501],
        Some([4.0, 2.0, 2.22, 5.0, 2.2, 2.57]),
    ));
    s2.extend_from_slice(&build_s2_block_64(531, &utf16le_prefixed("Vent")));
    // Valid window (sill=1.10, h=1.00, w=1.00)
    s1.extend_from_slice(&build_hdr(
        532,
        CAT_WINDOWS,
        &[501],
        Some([6.0, 2.0, 1.10, 7.0, 2.2, 2.10]),
    ));
    s2.extend_from_slice(&build_s2_block_64(532, &utf16le_prefixed("100/100 Window")));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x01, 0x02, 0x03, 0x04]);
    let mut graph = GlobalLabelGraph::default();
    prescan_real_partition_labels(&stream, true, Some(&live_set), &mut graph);
    let dec = decode_real_partition_with_graph(
        &stream,
        "Partitions/0",
        2026,
        true,
        Some(&live_set),
        Some(&graph),
    )
    .expect("decode v0.2.8");
    assert!(!dec.elements.iter().any(|e| e.element_id == 530));
    assert!(!dec.elements.iter().any(|e| e.element_id == 531));
    assert!(dec.elements.iter().any(|e| e.element_id == 532));

    // 2. Non-BRep coarse room box overlapping exact B-Rep room & oversized MEP shaft dropped
    let mk_room = |id: &str, name: &str, poly: Vec<[f64; 2]>, exact: bool| -> BimElement {
        let mut parameters = BTreeMap::new();
        if exact {
            parameters.insert("exact_brep_polygon".into(), serde_json::json!(true));
        }
        BimElement {
            id: id.into(),
            element_id: 1,
            unique_id: id.into(),
            kind: BimElementKind::Room,
            category: "OST_Rooms".into(),
            name: name.into(),
            storey_id: Some("F4".into()),
            host_id: None,
            family_name: None,
            type_name: None,
            is_external: false,
            locked: false,
            is_opaque: false,
            thickness_m: None,
            height_m: Some(2.8),
            width_m: None,
            depth_m: None,
            sill_m: None,
            elevation_m: None,
            family_symbol_id: None,
            original_blob_hex: None,
            rotation_rad: None,
            fixture_kind: None,
            structural_role: None,
            line_xy: Vec::new(),
            polygon_xy: poly,
            holes_xy: Vec::new(),
            layers: Vec::new(),
            riser_count: None,
            tread_depth_m: None,
            parameters,
            grep: None,
        }
    };
    let mut rooms = vec![
        mk_room(
            "r-exact",
            "חדר שינה",
            vec![[0.0, 0.0], [4.0, 0.0], [4.0, 3.0], [0.0, 3.0]],
            true,
        ),
        mk_room(
            "r-dup",
            "חדר שינה",
            vec![[1.0, 0.0], [6.0, 0.0], [6.0, 3.0], [1.0, 3.0]],
            false,
        ),
        mk_room(
            "r-shaft",
            "תקשורת",
            vec![[10.0, 0.0], [16.0, 0.0], [16.0, 6.0], [10.0, 6.0]],
            false,
        ),
    ];
    clip_overlapping_room_boxes(&mut rooms);
    let ids: Vec<&str> = rooms.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["r-exact"]);
}

#[test]
fn chunked_partial_legacy_deflate_reads_prefix_and_refuses_patch() {
    let mut payload = Vec::with_capacity(96 * 1024);
    for i in 0..(96 * 1024 / 4) {
        payload.extend_from_slice(&(i as u32).to_le_bytes());
    }
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&payload).unwrap();
    let compressed = enc.finish().unwrap();
    // Truncate mid-stream after enough bytes to yield well over 64 B of valid prefix.
    let mut truncated = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x0B];
    truncated.extend_from_slice(&compressed[..compressed.len() / 2]);

    let decoded =
        decode_multi_member_deflate(&truncated, 4 * 1024 * 1024).expect("partial prefix recovered");
    assert!(decoded.inflated.len() >= 64);
    assert!(decoded.members.iter().any(|m| !m.complete_eof));
    assert!(reencode_multi_member_deflate(&decoded, &truncated, &[(0, 4, vec![0xAA; 4])]).is_err());
}

#[test]
fn binary_param_tuples_decode_32bit_and_64bit_widths_heights_and_sills() {
    use nimer_bim_codec::real_rvt::{
        extract_binary_params, BIP_FAMILY_HEIGHT, BIP_FAMILY_WIDTH, BIP_SILL_HEIGHT,
    };
    const FT_PER_M: f64 = 1.0 / 0.3048;

    let mut b64 = vec![0u8; 32];
    for (val_m, pid) in [
        (0.80f64, BIP_FAMILY_WIDTH),
        (2.00f64, BIP_FAMILY_HEIGHT),
        (0.90f64, BIP_SILL_HEIGHT),
    ] {
        b64.extend_from_slice(&(val_m * FT_PER_M).to_le_bytes());
        b64.extend_from_slice(&(-1i64).to_le_bytes());
        b64.extend_from_slice(&pid.to_le_bytes());
    }
    let m64 = extract_binary_params(&b64, 0, true, true);
    assert!((m64.first_m(BIP_FAMILY_WIDTH, 0.4, 4.0).unwrap() - 0.80).abs() < 1e-3);
    assert!((m64.first_m(BIP_FAMILY_HEIGHT, 0.4, 4.0).unwrap() - 2.00).abs() < 1e-3);
    assert!((m64.first_m(BIP_SILL_HEIGHT, 0.0, 4.0).unwrap() - 0.90).abs() < 1e-3);

    let mut b32 = vec![0u8; 32];
    for (val_m, pid) in [
        (1.20f64, BIP_FAMILY_WIDTH as i32),
        (1.50f64, BIP_FAMILY_HEIGHT as i32),
    ] {
        b32.extend_from_slice(&(val_m * FT_PER_M).to_le_bytes());
        b32.extend_from_slice(&(-1i32).to_le_bytes());
        b32.extend_from_slice(&pid.to_le_bytes());
    }
    let m32 = extract_binary_params(&b32, 0, false, true);
    assert!((m32.first_m(BIP_FAMILY_WIDTH, 0.4, 4.0).unwrap() - 1.20).abs() < 1e-3);
    assert!((m32.first_m(BIP_FAMILY_HEIGHT, 0.4, 4.0).unwrap() - 1.50).abs() < 1e-3);
}

#[test]
fn rtf_ansicpg1255_hebrew_text_note_decodes_cleanly() {
    use nimer_bim_codec::real_rvt::extract_rtf_or_utf16_text;
    let rtf = br"{\rtf1\ansi\ansicpg1255{\fonttbl{\f0 Arial;}}\'f7\'e5\'ee\'e4 2}";
    let mut body = Vec::new();
    body.extend_from_slice(&(rtf.len() as u32).to_le_bytes());
    body.extend_from_slice(rtf);
    let txt = extract_rtf_or_utf16_text(&body).expect("rtf decoded");
    assert_eq!(txt, "קומה 2");
}

#[test]
fn column_beam_and_grid_emit_expected_ifc4_entities() {
    use nimer_bim_codec::adapters::{CanonicalFixture, CanonicalGrid};
    use nimer_bim_codec::db::BimElementKind;
    use nimer_bim_codec::export::to_ifc4;
    use nimer_bim_codec::real_rvt::{CAT_FRAMING, CAT_LEVELS, CAT_STRUCTURAL_COLUMNS};
    use std::collections::BTreeSet;

    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let mut live_set = BTreeSet::new();
    for id in [501u64, 540, 541] {
        live_set.insert(id);
    }
    let build_hdr = |eid: u64, cat: i32, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        h[12 + 38..12 + 46].copy_from_slice(&(-1i64).to_le_bytes());
        h
    };
    s1.extend_from_slice(&build_hdr(501, CAT_LEVELS, &[], None));
    let mut lvl_body = vec![0u8; 460];
    let len_l = lvl_body.len();
    lvl_body[len_l - 56..len_l - 48].copy_from_slice(&0.0f64.to_le_bytes());
    lvl_body[len_l - 24..len_l - 16].copy_from_slice(&1.0f64.to_le_bytes());
    let u = utf16le_prefixed("Floor 1");
    lvl_body[16..16 + u.len()].copy_from_slice(&u);
    s2.extend_from_slice(&build_s2_block_64(501, &lvl_body));

    s1.extend_from_slice(&build_hdr(
        540,
        CAT_STRUCTURAL_COLUMNS,
        &[501],
        Some([10.0, 10.0, 0.0, 10.4, 10.4, 3.0]),
    ));
    s2.extend_from_slice(&build_s2_block_64(540, &utf16le_prefixed("C40x40")));
    s1.extend_from_slice(&build_hdr(
        541,
        CAT_FRAMING,
        &[501],
        Some([10.0, 10.0, 2.6, 15.0, 10.3, 3.0]),
    ));
    s2.extend_from_slice(&build_s2_block_64(541, &utf16le_prefixed("B30x40")));
    s1.extend_from_slice(&build_hdr(
        542,
        CAT_FRAMING,
        &[501],
        Some([10.0, 14.0, 2.6, 15.0, 14.3, 3.0]),
    ));
    s2.extend_from_slice(&build_s2_block_64(542, &utf16le_prefixed("B30x40")));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0xAA, 0xBB, 0xCC, 0xDD]);
    let mut cfbf = CfbfDocument::new(CfbfVersion::V3);
    let mut bfi = vec![0x0A, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let kv = "Worksharing: Not enabled\r\nFormat: 2026\r\nBuild: 20260101_1200(x64)\r\nLocale when saved: ENU\r\n";
    for ch in kv.encode_utf16() {
        bfi.extend_from_slice(&ch.to_le_bytes());
    }
    cfbf.set_stream("BasicFileInfo", bfi);
    let mut et = Vec::new();
    et.extend_from_slice(&0x0583u16.to_le_bytes());
    et.extend_from_slice(&4u32.to_le_bytes());
    for eid in [501u64, 540, 541, 542] {
        let mut row = vec![0u8; 40];
        row[0..8].copy_from_slice(&eid.to_le_bytes());
        et.extend_from_slice(&row);
    }
    let mut et_stream = vec![0x01, 0, 0, 0, 0, 0, 0, 0];
    et_stream.extend_from_slice(&gzip_member_with_custom_trailer(
        &et,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ));
    cfbf.set_stream("Global/ElemTable", et_stream);
    cfbf.set_stream("Partitions/0", stream);
    let bytes = cfbf.serialize().expect("cfbf bytes");

    let mut doc = read_bim_bytes(&bytes, "rvt").expect("read doc");
    assert!(doc
        .elements
        .iter()
        .any(|e| e.kind == BimElementKind::Column && e.element_id == 540));
    assert!(doc
        .elements
        .iter()
        .any(|e| e.kind == BimElementKind::Beam && e.element_id == 541));
    assert!(doc
        .fixtures
        .iter()
        .any(|f: &CanonicalFixture| f.fixture_kind == "column"));
    assert!(doc
        .fixtures
        .iter()
        .any(|f: &CanonicalFixture| f.fixture_kind == "beam"));
    doc.grids.push(CanonicalGrid {
        id: "grid-0-1".into(),
        name: "A".into(),
        start_xy: [0.0, 0.0],
        end_xy: [0.0, 10.0],
    });
    let ifc = to_ifc4(&doc, None);
    assert!(ifc.contains("IFCCOLUMN("));
    assert!(ifc.contains("IFCBEAM("));
    assert!(ifc.contains("IFCGRID("));
}

#[test]
fn move_xy_patches_both_section1_and_section2_bboxes_in_sync() {
    use nimer_bim_codec::real_rvt::{
        decode_real_partition, patch_real_partition_stream, RealBimEdit, CAT_DOORS, CAT_LEVELS,
        CAT_WALLS,
    };
    const FT_PER_M: f64 = 1.0 / 0.3048;

    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let build_hdr = |eid: u64, cat: i32, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        h[12 + 38..12 + 46].copy_from_slice(&(-1i64).to_le_bytes());
        h
    };
    s1.extend_from_slice(&build_hdr(501, CAT_LEVELS, &[], None));
    let mut lvl_body = vec![0u8; 460];
    let len_l = lvl_body.len();
    lvl_body[len_l - 56..len_l - 48].copy_from_slice(&0.0f64.to_le_bytes());
    lvl_body[len_l - 24..len_l - 16].copy_from_slice(&1.0f64.to_le_bytes());
    let u = utf16le_prefixed("Floor 1");
    lvl_body[16..16 + u.len()].copy_from_slice(&u);
    s2.extend_from_slice(&build_s2_block_64(501, &lvl_body));

    // Place wall + door far enough from origin to avoid sandbox filtering
    let wbb = [10.0f64, 20.0, 0.0, 14.0, 20.2, 3.0];
    let dbb = [11.5f64, 19.9, 0.0, 12.4, 20.3, 2.1];
    s1.extend_from_slice(&build_hdr(550, CAT_WALLS, &[501], Some(wbb)));
    s2.extend_from_slice(&build_s2_block_64(550, &utf16le_prefixed("Wall 200")));
    s1.extend_from_slice(&build_hdr(
        552,
        CAT_WALLS,
        &[501],
        Some([10.0, 24.0, 0.0, 14.0, 24.2, 3.0]),
    ));
    s2.extend_from_slice(&build_s2_block_64(552, &utf16le_prefixed("Wall 200")));
    s1.extend_from_slice(&build_hdr(551, CAT_DOORS, &[501, 550], Some(dbb)));

    // Put a matching tight bbox (<6d>) inside Section 2 for the door.
    let mut dbody = vec![0u8; 160];
    let dname = utf16le_prefixed("90/210 Door");
    dbody[8..8 + dname.len()].copy_from_slice(&dname);
    for (idx, val_m) in dbb.iter().enumerate() {
        let off = 64 + idx * 8;
        dbody[off..off + 8].copy_from_slice(&(val_m * FT_PER_M).to_le_bytes());
    }
    s2.extend_from_slice(&build_s2_block_64(551, &dbody));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x12, 0x34, 0x56, 0x78]);

    let (patched, count) = patch_real_partition_stream(
        &stream,
        "Partitions/0",
        2026,
        true,
        &[RealBimEdit::MoveXy {
            element_id: "bim-0-551".into(),
            dx_m: 1.5,
            dy_m: -0.5,
        }],
    )
    .expect("patch ok")
    .expect("patch applied");
    assert_eq!(count, 1);

    let after = decode_real_partition(&patched, "Partitions/0", 2026, true).expect("re-read ok");
    let door = after.elements.iter().find(|e| e.element_id == 551).unwrap();
    let pos = door.line_xy[0];
    assert!((pos[0] - 13.45).abs() < 0.05, "unexpected x={}", pos[0]);
    // Hosted doors are projected onto the host wall centerline (y=20.1), while
    // `unprojected_xy` retains the exact patched binary bbox center (y=19.6).
    assert!(
        (pos[1] - 20.10).abs() < 0.05,
        "unexpected projected y={}",
        pos[1]
    );
    let unproj = door
        .parameters
        .get("unprojected_xy")
        .and_then(|v| v.as_array())
        .expect("unprojected_xy preserved");
    let ux = unproj[0].as_f64().unwrap();
    let uy = unproj[1].as_f64().unwrap();
    assert!((ux - 13.45).abs() < 0.05, "unexpected unprojected x={ux}");
    assert!((uy - 19.60).abs() < 0.05, "unexpected unprojected y={uy}");
}

#[test]
fn strict_first_deflate_ignores_false_magic_in_inter_member_trailer() {
    let payload_a = vec![b'A'; 4096];
    let payload_b = vec![b'B'; 4096];
    // Trailer contains a fake 1F 8B 08 00 header followed by bytes that are not a complete member.
    let mut stream = gzip_member_with_custom_trailer(
        &payload_a,
        &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0xED, 0xC1, 0x01],
    );
    stream.extend_from_slice(&gzip_member_with_custom_trailer(
        &payload_b,
        &[0x11, 0x22, 0x33, 0x44],
    ));

    let dec = decode_multi_member_deflate(&stream, 4 * 1024 * 1024).expect("strict decode ok");
    assert_eq!(dec.inflated.len(), 8192);
    assert_eq!(dec.members.len(), 2);
    assert!(dec.members.iter().all(|m| m.complete_eof));
    let repacked = reencode_multi_member_deflate(&dec, &stream, &[(0, 4, b"XXXX".to_vec())])
        .expect("reencode ok");
    let redec = decode_multi_member_deflate(&repacked, 4 * 1024 * 1024).expect("re-read ok");
    assert_eq!(&redec.inflated[0..4], b"XXXX");
    assert_eq!(&redec.inflated[4096..4100], b"BBBB");
}

#[test]
fn reverse_drawn_angled_wall_brep_recovers_exact_thickness_and_angle() {
    use nimer_bim_codec::real_rvt::{decode_real_partition, CAT_LEVELS, CAT_WALLS};
    const FT_PER_M: f64 = 1.0 / 0.3048;
    let angle = 1.4f64.to_radians();
    let (tx, ty) = (angle.sin(), angle.cos());
    let (nx, ny) = (-ty, tx);

    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let build_hdr = |eid: u64, cat: i32, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        h[12 + 38..12 + 46].copy_from_slice(&(-1i64).to_le_bytes());
        h
    };
    s1.extend_from_slice(&build_hdr(501, CAT_LEVELS, &[], None));
    let mut lvl_body = vec![0u8; 460];
    let len_l = lvl_body.len();
    lvl_body[len_l - 56..len_l - 48].copy_from_slice(&0.0f64.to_le_bytes());
    lvl_body[len_l - 24..len_l - 16].copy_from_slice(&1.0f64.to_le_bytes());
    let u = utf16le_prefixed("Floor 1");
    lvl_body[16..16 + u.len()].copy_from_slice(&u);
    s2.extend_from_slice(&build_s2_block_64(501, &lvl_body));

    // Place wall + 2 dummies far from origin so S1 header count >= 4
    let cx = 12.0f64;
    let cy = 20.0f64;
    let len = 10.0f64;
    let thick = 0.25f64;
    let p_a = [cx - tx * len * 0.5, cy - ty * len * 0.5];
    let p_b = [cx + tx * len * 0.5, cy + ty * len * 0.5];
    let min_x = (p_a[0].min(p_b[0]) - 0.25).min(p_a[0] + nx * 0.13);
    let max_x = (p_a[0].max(p_b[0]) + 0.25).max(p_b[0] - nx * 0.13);
    let min_y = p_a[1].min(p_b[1]) - 0.05;
    let max_y = p_a[1].max(p_b[1]) + 0.05;
    s1.extend_from_slice(&build_hdr(
        560,
        CAT_WALLS,
        &[501],
        Some([min_x, min_y, 0.0, max_x, max_y, 3.0]),
    ));
    s1.extend_from_slice(&build_hdr(
        561,
        CAT_WALLS,
        &[501],
        Some([20.0, 20.0, 0.0, 24.0, 20.2, 3.0]),
    ));
    s1.extend_from_slice(&build_hdr(
        562,
        CAT_WALLS,
        &[501],
        Some([20.0, 24.0, 0.0, 24.0, 24.2, 3.0]),
    ));

    // Swapped basis: u = horizontal tangent, v = vertical (0, 0, 1).
    let mut wbody = vec![0u8; 400];
    let wname = utf16le_prefixed("W_Angled");
    wbody[8..8 + wname.len()].copy_from_slice(&wname);
    let write_face = |buf: &mut [u8], off: usize, px: f64, py: f64| {
        let vals = [
            px * FT_PER_M,
            py * FT_PER_M,
            0.0,
            tx,
            ty,
            0.0,
            0.0,
            0.0,
            1.0,
        ];
        for (i, v) in vals.iter().enumerate() {
            buf[off + i * 8..off + (i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
    };
    write_face(
        &mut wbody,
        140,
        p_a[0] + nx * thick * 0.5,
        p_a[1] + ny * thick * 0.5,
    );
    write_face(
        &mut wbody,
        212,
        p_b[0] - nx * thick * 0.5,
        p_b[1] - ny * thick * 0.5,
    );
    s2.extend_from_slice(&build_s2_block_64(560, &wbody));
    s2.extend_from_slice(&build_s2_block_64(561, &utf16le_prefixed("W2")));
    s2.extend_from_slice(&build_s2_block_64(562, &utf16le_prefixed("W2")));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x99, 0x88, 0x77, 0x66]);
    let dec = decode_real_partition(&stream, "Partitions/0", 2026, true).expect("decode ok");
    let wall = dec.elements.iter().find(|e| e.element_id == 560).unwrap();
    assert!(
        (wall.thickness_m.unwrap_or(0.0) - 0.25).abs() < 0.02,
        "t={:?}",
        wall.thickness_m
    );
    let dx = (wall.line_xy[1][0] - wall.line_xy[0][0]).abs();
    assert!(dx > 0.15, "expected angled wall dx>0.15, got {dx}");
}

#[test]
fn ladder_fixture_classifies_specifically() {
    use nimer_bim_codec::db::classify_fixture_kind;
    assert_eq!(
        classify_fixture_kind("", "Ladder", "OST_SpecialityEquipment").as_deref(),
        Some("ladder")
    );
    assert_eq!(
        classify_fixture_kind("סולם", "", "OST_SpecialityEquipment").as_deref(),
        Some("ladder")
    );
}

#[test]
fn section2_resync_ignores_false_interior_rlen_match() {
    use nimer_bim_codec::real_rvt::{decode_real_partition, CAT_LEVELS, CAT_WALLS};

    let mut s1 = Vec::new();
    let mut s2 = Vec::new();
    let build_hdr = |eid: u64, cat: i32, refs: &[u64], bb: Option<[f64; 6]>| -> Vec<u8> {
        let mut h = build_s1_header_64(eid, cat, -1, refs, bb);
        h[12 + 38..12 + 46].copy_from_slice(&(-1i64).to_le_bytes());
        h
    };
    s1.extend_from_slice(&build_hdr(501, CAT_LEVELS, &[], None));
    let mut lvl_body = vec![0u8; 460];
    let len_l = lvl_body.len();
    lvl_body[len_l - 56..len_l - 48].copy_from_slice(&0.0f64.to_le_bytes());
    lvl_body[len_l - 24..len_l - 16].copy_from_slice(&1.0f64.to_le_bytes());
    let u = utf16le_prefixed("Floor 1");
    lvl_body[16..16 + u.len()].copy_from_slice(&u);
    s2.extend_from_slice(&build_s2_block_64(501, &lvl_body));

    // Three placed walls in Section 1 so the parser uses S1+S2 framing.
    s1.extend_from_slice(&build_hdr(
        580,
        CAT_WALLS,
        &[501],
        Some([10.0, 10.0, 0.0, 14.0, 10.2, 3.0]),
    ));
    s1.extend_from_slice(&build_hdr(
        581,
        CAT_WALLS,
        &[501],
        Some([10.0, 14.0, 0.0, 14.0, 14.2, 3.0]),
    ));
    s1.extend_from_slice(&build_hdr(
        582,
        CAT_WALLS,
        &[501],
        Some([10.0, 18.0, 0.0, 14.0, 18.2, 3.0]),
    ));

    // Emit a non-tailed gap carrying a bogus [eid=49136][hash][rlen=256]...[tail=256]
    // whose span would jump directly across real contiguous records 581 and 582.
    let gap_start = s2.len();
    s2.extend_from_slice(&[0xFF; 64]);
    let fake_eid_pos = s2.len();
    s2.extend_from_slice(&49_136u64.to_le_bytes());
    s2.extend_from_slice(&256u32.to_le_bytes());
    s2.extend_from_slice(&256u32.to_le_bytes());
    let fake_body_start = s2.len();

    let rec_581 = build_s2_block_64(581, &utf16le_prefixed("Wall 581"));
    let rec_582 = build_s2_block_64(582, &utf16le_prefixed("Wall 582"));
    assert!(rec_581.len() + rec_582.len() < 256);
    s2.extend_from_slice(&rec_581);
    s2.extend_from_slice(&rec_582);
    let pad = 256 - (s2.len() - fake_body_start);
    s2.extend_from_slice(&vec![0u8; pad]);
    s2.extend_from_slice(&256u32.to_le_bytes());
    assert!(fake_eid_pos > gap_start);

    // Ensure valid 580 record is present after the gap so both 581 and 582 sit inside the fake span.
    s2.extend_from_slice(&build_s2_block_64(580, &utf16le_prefixed("Wall 580")));

    let mut payload = s1;
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&s2);
    let stream = gzip_member_with_custom_trailer(&payload, &[0x21, 0x43, 0x65, 0x87]);
    let dec = decode_real_partition(&stream, "Partitions/0", 2026, true).expect("decode ok");
    let w581 = dec.elements.iter().find(|e| e.element_id == 581).unwrap();
    let w582 = dec.elements.iter().find(|e| e.element_id == 582).unwrap();
    assert!(w581.name.contains("Wall 581"), "got {:?}", w581.name);
    assert!(w582.name.contains("Wall 582"), "got {:?}", w582.name);
}
