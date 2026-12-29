use nimer_bim_codec::adapters::{inspect_bim_bytes, read_bim_bytes};
use nimer_bim_codec::cfbf::{CfbfDocument, CfbfVersion};
use nimer_bim_codec::db::{decode_elem_table, encode_elem_table, ElemTableEntry};
use nimer_bim_codec::diff::schema_diff;
use nimer_bim_codec::error::ErrorCode;
use nimer_bim_codec::export::{to_glb, to_ifc4, to_svg};
use nimer_bim_codec::grep::evaluate_family_forms;
use nimer_bim_codec::metadata::parse_transmission_data;
use nimer_bim_codec::paging::{decode_paged, encode_paged};
use nimer_bim_codec::regen::{eval_family_formula, PatchOp};
use nimer_bim_codec::synthetic::{build_synthetic_rfa, build_synthetic_rvt, SyntheticRvtSpec};
use nimer_bim_codec::writer::{patch_bim_bytes, write_bim_bytes, PatchOptions, WriteOptions};
use std::collections::BTreeMap;

#[test]
fn cfbf_v3_and_v4_multi_sector_roundtrip() {
    for ver in [CfbfVersion::V3, CfbfVersion::V4] {
        let mut doc = CfbfDocument::new(ver);
        doc.set_stream("Small", b"hello mini".to_vec());
        // Large stream spanning multiple sectors to exercise FAT & DIFAT handling.
        let large: Vec<u8> = (0..180_000).map(|i| (i % 251) as u8).collect();
        doc.set_stream("Nested/Data/Large", large.clone());
        let bytes = doc.serialize().expect("write cfbf");
        let parsed = CfbfDocument::parse(&bytes).expect("parse cfbf");
        assert_eq!(parsed.version, ver);
        assert_eq!(parsed.get_stream("Small"), Some(&b"hello mini"[..]));
        assert_eq!(
            parsed.get_stream("Nested/Data/Large"),
            Some(large.as_slice())
        );
    }
}

#[test]
fn paged_stream_roundtrip_and_crc_detection() {
    let payload: Vec<u8> = (0..150_000).map(|i| ((i * 37) % 253) as u8).collect();
    let encoded = encode_paged(&payload).expect("encode_paged");
    let decoded = decode_paged(&encoded).expect("decode_paged");
    assert_eq!(decoded, payload);

    // Flip last byte (CRC-32 trailer) and ensure corruption is rejected.
    let mut corrupt = encoded.clone();
    if let Some(last) = corrupt.last_mut() {
        *last ^= 0xFF;
    }
    let err = decode_paged(&corrupt).expect_err("corrupt CRC must fail");
    assert_eq!(err.code, ErrorCode::CorruptPagedStream);
}

#[test]
fn encrypted_container_refused() {
    let mut doc = CfbfDocument::new(CfbfVersion::V3);
    doc.set_stream("EncryptedPackage", vec![1, 2, 3, 4]);
    let raw = doc.serialize().expect("write");
    let err = inspect_bim_bytes(&raw, "rvt").expect_err("encrypted must be refused");
    assert_eq!(err.code, ErrorCode::EncryptedOrProtectedFile);
}

#[test]
fn inspect_and_read_2023_32bit_and_2026_64bit_rvt() {
    for (year, want_width, want_64) in [(2023u16, 28usize, false), (2026u16, 40usize, true)] {
        let raw = build_synthetic_rvt(&SyntheticRvtSpec {
            format_year: year,
            workshared: false,
            include_links: true,
            include_opaque_partition: true,
            extra_schema_field: None,
        })
        .expect("build synthetic rvt");

        let insp = inspect_bim_bytes(&raw, "rvt").expect("inspect");
        assert_eq!(insp.basic_file_info.format_year, year);
        assert_eq!(insp.elem_record_width, want_width);
        assert_eq!(insp.basic_file_info.is_64bit_element_ids, want_64);
        assert!(insp.preview.is_some());
        assert_eq!(insp.linked_models.len(), 1);
        assert_eq!(insp.linked_models[0].path, "links/structure.rvt");

        let doc = read_bim_bytes(&raw, "rvt").expect("read");
        assert_eq!(doc.storeys.len(), 2);
        assert_eq!(doc.storeys[0].name, "קומת קרקע");
        assert_eq!(doc.storeys[0].elevation_m.source, "bim_level");
        assert_eq!(doc.walls.len(), 5);
        assert_eq!(doc.openings.len(), 2);
        assert_eq!(doc.spaces.len(), 2);
        assert_eq!(doc.fixtures.len(), 3);
        assert_eq!(doc.opaque_elements.len(), 1);
        assert_eq!(doc.plan_projections_2d.len(), 2);
    }
}

#[test]
fn elem_table_encoding_roundtrip() {
    let entries = vec![ElemTableEntry {
        element_id: 0x0000_0001_0000_0042,
        partition_id: 2,
        episode: 7,
        flags: 0,
        bbox_ft: [0.0, 0.0, 0.0, 10.0, 20.0, 10.0],
    }];
    let raw64 = encode_elem_table(&entries, 2026).expect("encode 64");
    let (w64, is64, dec64) = decode_elem_table(&raw64, 2026).expect("decode 64");
    assert_eq!(w64, 40);
    assert!(is64);
    assert_eq!(dec64[0].element_id, 0x0000_0001_0000_0042);

    let raw32 = encode_elem_table(
        &[ElemTableEntry {
            element_id: 42,
            partition_id: 1,
            episode: 3,
            flags: 0,
            bbox_ft: [1.0, 2.0, 3.0, 1.0, 2.0, 3.0],
        }],
        2022,
    )
    .expect("encode 32");
    let (w32, is64_32, dec32) = decode_elem_table(&raw32, 2022).expect("decode 32");
    assert_eq!(w32, 28);
    assert!(!is64_32);
    assert_eq!(dec32[0].element_id, 42);
}

#[test]
fn schema_diff_detects_new_field_without_leaking_text() {
    let old_b = build_synthetic_rvt(&SyntheticRvtSpec {
        format_year: 2026,
        ..Default::default()
    })
    .expect("old");
    let new_b = build_synthetic_rvt(&SyntheticRvtSpec {
        format_year: 2027,
        extra_schema_field: Some(("Wall".into(), "ThermalClass".into(), "u16".into())),
        ..Default::default()
    })
    .expect("new");

    let diff = schema_diff(&old_b, &new_b).expect("diff");
    assert_eq!(diff.old_format_year, 2026);
    assert_eq!(diff.new_format_year, 2027);
    assert!(diff.sanitized_structural_only);
    assert_eq!(diff.modified_classes.len(), 1);
    assert_eq!(diff.modified_classes[0].class_name, "Wall");
    assert_eq!(
        diff.modified_classes[0].added_fields,
        vec!["ThermalClass:u16".to_string()]
    );
    let json = serde_json::to_string(&diff).expect("json");
    assert!(!json.contains("סלון"));
    assert!(!json.contains("חדר שינה"));
}

#[test]
fn noop_patch_is_bit_identical_and_mutations_verify() {
    let raw = build_synthetic_rvt(&SyntheticRvtSpec::default()).expect("build");

    // 1. No-op standalone patch must preserve exact input bytes bit-for-bit.
    let noop = patch_bim_bytes(&raw, &[], &PatchOptions::default()).expect("noop patch");
    assert_eq!(noop.bytes, raw);
    assert!(noop.summary.verification.verification_passed);

    // 2. Move wall, resize door, add wall — untouched opaque partition stays bit-identical.
    let ops = vec![
        PatchOp::MoveWall {
            element_id: "w-part".into(),
            delta_xy: [0.5, 0.0],
        },
        PatchOp::ResizeOpening {
            element_id: "door-1".into(),
            width_m: Some(1.00),
            height_m: None,
            sill_m: None,
        },
        PatchOp::AddWall {
            id: "w-new-1".into(),
            storey_id: "lvl-0".into(),
            line_xy: vec![[2.0, 2.0], [4.0, 2.0]],
            thickness_m: 0.10,
            height_m: 2.80,
            structural_role: Some("partition".into()),
        },
    ];
    let patched = patch_bim_bytes(&raw, &ops, &PatchOptions::default()).expect("patch");
    assert!(patched.summary.verification.verification_passed);
    assert_eq!(patched.summary.format_year, 2026);
    assert!(!patched.summary.detached_from_central);

    let reread = read_bim_bytes(&patched.bytes, "rvt").expect("reread");
    assert_eq!(reread.walls.len(), 6);
    let moved = reread.walls.iter().find(|w| w.id == "w-part").unwrap();
    assert!((moved.line_xy[0][0] - 5.5).abs() < 1e-6);
    let door = reread.openings.iter().find(|o| o.id == "door-1").unwrap();
    assert!((door.width_m - 1.00).abs() < 1e-6);
    assert_eq!(reread.opaque_elements.len(), 1);
    assert_eq!(reread.basic_file_info.save_count, 2);
}

#[test]
fn opaque_partial_mutation_refused_and_whole_delete_allowed() {
    let raw = build_synthetic_rvt(&SyntheticRvtSpec::default()).expect("build");
    let err = patch_bim_bytes(
        &raw,
        &[PatchOp::SetParameter {
            element_id: "mep-opaque-1".into(),
            name: "Foo".into(),
            value: serde_json::json!(1),
        }],
        &PatchOptions::default(),
    )
    .err()
    .expect("partial mutation on opaque element must be refused");
    assert_eq!(err.code, ErrorCode::OpaqueMutationRefused);

    let del = patch_bim_bytes(
        &raw,
        &[PatchOp::DeleteElement {
            element_id: "mep-opaque-1".into(),
        }],
        &PatchOptions::default(),
    )
    .expect("whole deletion of opaque element should be allowed");
    assert!(del.summary.verification.verification_passed);
    let reread = read_bim_bytes(&del.bytes, "rvt").expect("reread after opaque delete");
    assert!(reread.opaque_elements.is_empty());
}

#[test]
fn workshared_file_detaches_and_unverified_year_refuses_write() {
    let ws = build_synthetic_rvt(&SyntheticRvtSpec {
        format_year: 2025,
        workshared: true,
        ..Default::default()
    })
    .expect("build ws");
    let out = patch_bim_bytes(&ws, &[], &PatchOptions::default()).expect("detach write");
    assert!(out.summary.detached_from_central);
    assert!(out.summary.verification.verification_passed);
    let insp = inspect_bim_bytes(&out.bytes, "rvt").expect("inspect detached");
    assert!(!insp.basic_file_info.is_workshared);

    let future = build_synthetic_rvt(&SyntheticRvtSpec {
        format_year: 2028,
        ..Default::default()
    })
    .expect("build 2028");
    let insp_f = inspect_bim_bytes(&future, "rvt").expect("inspect 2028");
    assert!(!insp_f.file_report.verified_write_supported);
    let err = patch_bim_bytes(&future, &[], &PatchOptions::default())
        .err()
        .expect("2028 direct write must be disabled");
    assert_eq!(err.code, ErrorCode::UnsupportedWriteVersion);
}

#[test]
fn rfa_five_primitives_formula_eval_and_exports() {
    let rfa = build_synthetic_rfa(2026).expect("build rfa");
    let insp = inspect_bim_bytes(&rfa, "rfa").expect("inspect rfa");
    assert_eq!(insp.basic_file_info.file_kind, "family");
    let pa = insp.part_atom.expect("PartAtom");
    assert_eq!(pa.family_name, "Modern Chair");
    assert_eq!(pa.types.len(), 2);

    let doc = read_bim_bytes(&rfa, "rfa").expect("read rfa");
    let geom = evaluate_family_forms(&doc.family_symbols[0].solid_forms, "wood");
    assert!(geom.vertices.len() > 20);
    assert!(geom.triangles.len() > 20);

    let params = BTreeMap::from([("Width".into(), 1.2), ("Depth".into(), 0.6)]);
    let res = eval_family_formula("if(Width > 1, Width / 2 + max(0.1, Depth), 0)", &params)
        .expect("formula");
    assert!((res - 1.2).abs() < 1e-9);

    let rvt = build_synthetic_rvt(&SyntheticRvtSpec::default()).expect("build rvt");
    let rvt_doc = read_bim_bytes(&rvt, "rvt").expect("read rvt");
    let ifc_default = to_ifc4(&rvt_doc, None);
    assert!(ifc_default.contains("Pset_SourceProvenance"));
    let ifc_custom = to_ifc4(&rvt_doc, Some("Pset_CustomSource"));
    assert!(ifc_custom.contains("Pset_CustomSource"));

    let glb = to_glb(&rvt_doc).expect("glb");
    assert_eq!(&glb[0..4], b"glTF");

    let svg = to_svg(&rvt_doc, Some("lvl-0"));
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("<line"));

    let round = write_bim_bytes(&rvt_doc, &WriteOptions::default()).expect("write_bim_bytes");
    let round_doc = read_bim_bytes(&round, "rvt").expect("read round");
    assert_eq!(round_doc.walls.len(), rvt_doc.walls.len());
    assert_eq!(round_doc.storeys.len(), rvt_doc.storeys.len());

    // Sanity check TransmissionData parser directly.
    let links = parse_transmission_data(
        b"<TransmissionData><ExternalFileReference><ExternalFileReferenceType>RVT</ExternalFileReferenceType><LastSavedPath>sub/site.rvt</LastSavedPath><PathType>Relative</PathType><DesiredLoadState>Loaded</DesiredLoadState></ExternalFileReference></TransmissionData>",
    );
    assert_eq!(links.len(), 1);
    assert!(links[0].is_relative);
}
