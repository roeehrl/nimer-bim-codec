//! Synthetic `.rvt` and `.rfa` fixture builders for deterministic tests and CLI validation.
//!
//! Zero external or customer drawings are required anywhere in the repository.

use crate::cfbf::{CfbfDocument, CfbfVersion};
use crate::db::{
    element_bbox_m, encode_elem_table, encode_history, encode_partition_payload,
    encode_partition_table, m_to_ft, BimElement, BimElementKind, CompoundLayer, ElemTableEntry,
    FamilySolidForm, FamilySymbolRecord, HistoryRecord, PartitionPayload, PartitionTableEntry,
};
use crate::error::BimResult;
use crate::metadata::{
    serialize_basic_file_info, serialize_transmission_data, BasicFileInfo, LinkedModelRef,
};
use crate::schema::{encode_schema_registry, ClassSchema, FieldSchema, SchemaRegistry};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct SyntheticRvtSpec {
    pub format_year: u16,
    pub workshared: bool,
    pub include_links: bool,
    pub include_opaque_partition: bool,
    pub extra_schema_field: Option<(String, String, String)>, // (class, field, wire_type)
}

impl Default for SyntheticRvtSpec {
    fn default() -> Self {
        Self {
            format_year: 2026,
            workshared: false,
            include_links: true,
            include_opaque_partition: true,
            extra_schema_field: None,
        }
    }
}

/// Build a deterministic synthetic two-storey residential `.rvt` container in memory.
pub fn build_synthetic_rvt(spec: &SyntheticRvtSpec) -> BimResult<Vec<u8>> {
    let mut cfbf = CfbfDocument::new(if spec.format_year >= 2024 {
        CfbfVersion::V4
    } else {
        CfbfVersion::V3
    });

    let info = BasicFileInfo {
        format_year: spec.format_year,
        build: format!("{}0101_1515(x64)", spec.format_year),
        is_workshared: spec.workshared,
        is_central: spec.workshared,
        is_local: false,
        is_saved_in_current_version: true,
        username: "architect".into(),
        central_path: if spec.workshared {
            "\\\\server\\projects\\house_central.rvt".into()
        } else {
            String::new()
        },
        last_save_path: "C:\\projects\\house.rvt".into(),
        locale: "HEB".into(),
        project_guid: "11111111-2222-3333-4444-555555555555".into(),
        episode_guid: "aaaaaaa1-bbbb-cccc-dddd-eeeeeeeeeee1".into(),
        save_count: 1,
        file_kind: "project".into(),
        is_64bit_element_ids: spec.format_year >= 2024,
        extra_lines: vec!["SyntheticFixture: true".into()],
        raw_prefix_hex: None,
    };
    cfbf.set_stream("BasicFileInfo", serialize_basic_file_info(&info));

    // Minimal valid 1x1 PNG preview stream.
    let mut preview = b"PREVIEW".to_vec();
    preview.extend_from_slice(&[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG sig
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR
        0x00, 0x00, 0x00, 0x40, // width = 64
        0x00, 0x00, 0x00, 0x40, // height = 64
        0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    cfbf.set_stream("PreviewStream", preview);

    let links = if spec.include_links {
        vec![LinkedModelRef {
            id: "link-1".into(),
            path: "links/structure.rvt".into(),
            format: "rvt".into(),
            load_state: "Loaded".into(),
            is_relative: true,
        }]
    } else {
        Vec::new()
    };
    cfbf.set_stream(
        "TransmissionData",
        serialize_transmission_data(&links, true),
    );

    // Dynamic Formats/Latest schema registry.
    let mut classes = BTreeMap::new();
    let mut wall_fields = vec![
        FieldSchema {
            name: "Thickness".into(),
            wire_type: "f64".into(),
            ordinal: 1,
        },
        FieldSchema {
            name: "Height".into(),
            wire_type: "f64".into(),
            ordinal: 2,
        },
    ];
    if let Some((ref cls, ref field, ref ty)) = spec.extra_schema_field {
        if cls == "Wall" {
            wall_fields.push(FieldSchema {
                name: field.clone(),
                wire_type: ty.clone(),
                ordinal: 3,
            });
        } else {
            classes.insert(
                cls.clone(),
                ClassSchema {
                    name: cls.clone(),
                    version: 1,
                    base_class: Some("Element".into()),
                    fields: vec![FieldSchema {
                        name: field.clone(),
                        wire_type: ty.clone(),
                        ordinal: 1,
                    }],
                },
            );
        }
    }
    classes.insert(
        "Wall".into(),
        ClassSchema {
            name: "Wall".into(),
            version: if spec.extra_schema_field.is_some() {
                2
            } else {
                1
            },
            base_class: Some("HostObject".into()),
            fields: wall_fields,
        },
    );
    classes.insert(
        "Level".into(),
        ClassSchema {
            name: "Level".into(),
            version: 1,
            base_class: Some("DatumPlane".into()),
            fields: vec![FieldSchema {
                name: "Elevation".into(),
                wire_type: "f64".into(),
                ordinal: 1,
            }],
        },
    );
    let schema = SchemaRegistry {
        format_year: spec.format_year,
        schema_magic: "nimer-bim-schema-v1".into(),
        classes,
    };
    cfbf.set_stream("Formats/Latest", encode_schema_registry(&schema)?);

    let elements_p0 = vec![
        // Storeys
        simple_level("lvl-0", 101, "קומת קרקע", 0.0),
        simple_level("lvl-1", 102, "קומה א'", 3.10),
        // Exterior & interior walls on ground floor (10m x 8m footprint)
        simple_wall(
            "w-south",
            201,
            "lvl-0",
            [0.0, 0.0],
            [10.0, 0.0],
            0.25,
            3.10,
            "load_bearing",
            true,
        ),
        simple_wall(
            "w-east",
            202,
            "lvl-0",
            [10.0, 0.0],
            [10.0, 8.0],
            0.25,
            3.10,
            "load_bearing",
            true,
        ),
        simple_wall(
            "w-north",
            203,
            "lvl-0",
            [10.0, 8.0],
            [0.0, 8.0],
            0.25,
            3.10,
            "load_bearing",
            true,
        ),
        simple_wall(
            "w-west",
            204,
            "lvl-0",
            [0.0, 8.0],
            [0.0, 0.0],
            0.25,
            3.10,
            "load_bearing",
            true,
        ),
        simple_wall(
            "w-part",
            205,
            "lvl-0",
            [5.0, 0.0],
            [5.0, 8.0],
            0.12,
            3.10,
            "partition",
            false,
        ),
        // Door & Window
        simple_opening(
            "door-1",
            301,
            BimElementKind::Door,
            "lvl-0",
            "w-south",
            [2.5, 0.0],
            0.90,
            2.10,
            0.0,
        ),
        simple_opening(
            "win-1",
            302,
            BimElementKind::Window,
            "lvl-0",
            "w-east",
            [10.0, 4.0],
            1.50,
            1.30,
            0.90,
        ),
        // Floor slab & stair
        BimElement {
            id: "slab-0".into(),
            element_id: 401,
            unique_id: "uid-slab-0".into(),
            kind: BimElementKind::Floor,
            category: "Floors".into(),
            name: "רצפת קרקע".into(),
            storey_id: Some("lvl-0".into()),
            thickness_m: Some(0.20),
            elevation_m: Some(0.0),
            polygon_xy: vec![[0.0, 0.0], [10.0, 0.0], [10.0, 8.0], [0.0, 8.0]],
            ..blank_el()
        },
        BimElement {
            id: "stair-1".into(),
            element_id: 451,
            unique_id: "uid-stair-1".into(),
            kind: BimElementKind::Stair,
            category: "Stairs".into(),
            name: "מדרגות פנימיות".into(),
            storey_id: Some("lvl-0".into()),
            width_m: Some(1.05),
            height_m: Some(3.10),
            riser_count: Some(18),
            tread_depth_m: Some(0.28),
            polygon_xy: vec![[1.0, 5.0], [4.2, 5.0], [4.2, 6.05], [1.0, 6.05]],
            ..blank_el()
        },
        // Hebrew room tags
        BimElement {
            id: "room-living".into(),
            element_id: 501,
            unique_id: "uid-room-living".into(),
            kind: BimElementKind::Room,
            category: "Rooms".into(),
            name: "סלון ומטבח".into(),
            storey_id: Some("lvl-0".into()),
            height_m: Some(2.90),
            polygon_xy: vec![[0.0, 0.0], [5.0, 0.0], [5.0, 8.0], [0.0, 8.0]],
            ..blank_el()
        },
        BimElement {
            id: "room-bed".into(),
            element_id: 502,
            unique_id: "uid-room-bed".into(),
            kind: BimElementKind::Room,
            category: "Rooms".into(),
            name: "חדר שינה".into(),
            storey_id: Some("lvl-0".into()),
            height_m: Some(2.90),
            polygon_xy: vec![[5.0, 0.0], [10.0, 0.0], [10.0, 8.0], [5.0, 8.0]],
            ..blank_el()
        },
        // Furniture & sanitary fixtures
        simple_fixture(
            "fx-sofa",
            601,
            "lvl-0",
            "ספה תלת מושבית",
            "Sofa",
            "220cm",
            "sofa",
            [2.2, 2.0],
            2.20,
            0.90,
            0.82,
        ),
        simple_fixture(
            "fx-bed",
            602,
            "lvl-0",
            "מיטה זוגית",
            "Double Bed",
            "160x200",
            "bed_double",
            [7.5, 5.0],
            1.60,
            2.00,
            0.55,
        ),
        simple_fixture(
            "fx-wc",
            603,
            "lvl-0",
            "אסלה",
            "WC",
            "Wall-hung",
            "wc",
            [9.2, 1.0],
            0.38,
            0.56,
            0.42,
        ),
    ];

    let symbols = vec![FamilySymbolRecord {
        id: "sym-sofa".into(),
        family_name: "Sofa".into(),
        type_name: "220cm".into(),
        category: "Furniture".into(),
        fixture_kind: Some("sofa".into()),
        width_m: Some(2.20),
        height_m: Some(0.82),
        depth_m: Some(0.90),
        formulas: BTreeMap::from([("SeatWidth".into(), "Width - 0.24".into())]),
        solid_forms: vec![FamilySolidForm::Extrusion {
            profile_xy: vec![[-1.1, -0.45], [1.1, -0.45], [1.1, 0.45], [-1.1, 0.45]],
            start_z: 0.0,
            end_z: 0.45,
            is_void: false,
        }],
    }];

    let p0 = PartitionPayload {
        partition_id: 0,
        format_year: spec.format_year,
        is_opaque: false,
        survey_offset_m: [180_000.0, 660_000.0, 42.0],
        true_north_rad: 0.12,
        family_symbols: symbols,
        elements: elements_p0.clone(),
    };
    cfbf.set_stream("Partitions/0", encode_partition_payload(&p0)?);

    let mut part_entries = vec![PartitionTableEntry {
        partition_id: 0,
        stream_name: "Partitions/0".into(),
        element_count: elements_p0.len() as u32,
        is_opaque: false,
    }];

    let mut all_table_entries = Vec::new();
    for el in &elements_p0 {
        let bm = element_bbox_m(el, 0.0);
        all_table_entries.push(ElemTableEntry {
            element_id: el.element_id,
            partition_id: 0,
            episode: 1,
            flags: 0,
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

    if spec.include_opaque_partition {
        let opaque_el = BimElement {
            id: "mep-opaque-1".into(),
            element_id: 801,
            unique_id: "uid-mep-opaque-1".into(),
            kind: BimElementKind::UnknownOpaque,
            category: "Ducts".into(),
            name: "Opaque HVAC Duct".into(),
            locked: true,
            is_opaque: true,
            original_blob_hex: Some("deadbeefcafebabe".into()),
            ..blank_el()
        };
        let p1 = PartitionPayload {
            partition_id: 1,
            format_year: spec.format_year,
            is_opaque: true,
            elements: vec![opaque_el],
            ..Default::default()
        };
        cfbf.set_stream("Partitions/1", encode_partition_payload(&p1)?);
        part_entries.push(PartitionTableEntry {
            partition_id: 1,
            stream_name: "Partitions/1".into(),
            element_count: 1,
            is_opaque: true,
        });
        all_table_entries.push(ElemTableEntry {
            element_id: 801,
            partition_id: 1,
            episode: 1,
            flags: 1,
            bbox_ft: [0.0; 6],
        });
    }

    cfbf.set_stream(
        "Global/ElemTable",
        encode_elem_table(&all_table_entries, spec.format_year)?,
    );
    cfbf.set_stream(
        "Global/PartitionTable",
        encode_partition_table(&part_entries)?,
    );
    cfbf.set_stream(
        "Global/History",
        encode_history(&[HistoryRecord {
            episode: 1,
            guid: info.episode_guid.clone(),
            save_count: 1,
            note: "Initial synthetic fixture".into(),
        }])?,
    );

    cfbf.serialize()
}

/// Build a synthetic standalone `.rfa` parametric family container with all 5 solid primitives.
pub fn build_synthetic_rfa(format_year: u16) -> BimResult<Vec<u8>> {
    let mut cfbf = CfbfDocument::new(CfbfVersion::V3);
    let info = BasicFileInfo {
        format_year,
        build: format!("{}0101_0000(x64)", format_year),
        is_saved_in_current_version: true,
        locale: "ENU".into(),
        project_guid: "ffffffff-1111-2222-3333-444444444444".into(),
        episode_guid: "ffffffff-aaaa-bbbb-cccc-000000000001".into(),
        save_count: 1,
        file_kind: "family".into(),
        is_64bit_element_ids: format_year >= 2024,
        ..Default::default()
    };
    cfbf.set_stream("BasicFileInfo", serialize_basic_file_info(&info));
    let part_atom = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<entry><title>Modern Chair</title><term>Furniture</term>",
        "<type name=\"Standard 55cm\"/><type name=\"Wide 65cm\"/>",
        "<param name=\"Width\"/><param name=\"Depth\"/><param name=\"Height\"/>",
        "</entry>"
    );
    cfbf.set_stream("PartAtom", part_atom.as_bytes().to_vec());

    let sym = FamilySymbolRecord {
        id: "rfa-chair".into(),
        family_name: "Modern Chair".into(),
        type_name: "Standard 55cm".into(),
        category: "Furniture".into(),
        fixture_kind: Some("armchair".into()),
        width_m: Some(0.55),
        depth_m: Some(0.58),
        height_m: Some(0.84),
        formulas: BTreeMap::from([("HalfWidth".into(), "Width / 2".into())]),
        solid_forms: vec![
            FamilySolidForm::Extrusion {
                profile_xy: vec![
                    [-0.275, -0.29],
                    [0.275, -0.29],
                    [0.275, 0.29],
                    [-0.275, 0.29],
                ],
                start_z: 0.40,
                end_z: 0.46,
                is_void: false,
            },
            FamilySolidForm::Blend {
                bottom_xy: vec![[-0.20, -0.20], [0.20, -0.20], [0.20, 0.20], [-0.20, 0.20]],
                top_xy: vec![[-0.25, -0.25], [0.25, -0.25], [0.25, 0.25], [-0.25, 0.25]],
                start_z: 0.0,
                end_z: 0.40,
                is_void: false,
            },
            FamilySolidForm::Revolve {
                profile_rz: vec![[0.05, 0.0], [0.08, 0.10], [0.04, 0.40]],
                angle_rad: std::f64::consts::TAU,
                is_void: false,
            },
            FamilySolidForm::Sweep {
                path_xyz: vec![[-0.25, -0.25, 0.46], [-0.25, -0.25, 0.84]],
                profile_wh: [0.04, 0.04],
                is_void: false,
            },
            FamilySolidForm::SweptBlend {
                path_xyz: vec![[0.25, -0.25, 0.46], [0.25, -0.25, 0.84]],
                start_wh: [0.05, 0.05],
                end_wh: [0.03, 0.03],
                is_void: false,
            },
        ],
    };

    let p0 = PartitionPayload {
        partition_id: 0,
        format_year,
        family_symbols: vec![sym],
        elements: vec![simple_fixture(
            "rfa-inst-1",
            701,
            "lvl-0",
            "Modern Chair",
            "Modern Chair",
            "Standard 55cm",
            "armchair",
            [0.0, 0.0],
            0.55,
            0.58,
            0.84,
        )],
        ..Default::default()
    };
    cfbf.set_stream("Partitions/0", encode_partition_payload(&p0)?);
    cfbf.serialize()
}

fn blank_el() -> BimElement {
    BimElement {
        id: String::new(),
        element_id: 0,
        unique_id: String::new(),
        kind: BimElementKind::UnknownOpaque,
        category: String::new(),
        name: String::new(),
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
    }
}

fn simple_level(id: &str, eid: u64, name: &str, z: f64) -> BimElement {
    BimElement {
        id: id.into(),
        element_id: eid,
        unique_id: format!("uid-{id}"),
        kind: BimElementKind::Level,
        category: "Levels".into(),
        name: name.into(),
        elevation_m: Some(z),
        ..blank_el()
    }
}

#[allow(clippy::too_many_arguments)]
fn simple_wall(
    id: &str,
    eid: u64,
    storey_id: &str,
    a: [f64; 2],
    b: [f64; 2],
    thickness_m: f64,
    height_m: f64,
    role: &str,
    external: bool,
) -> BimElement {
    BimElement {
        id: id.into(),
        element_id: eid,
        unique_id: format!("uid-{id}"),
        kind: BimElementKind::Wall,
        category: "Walls".into(),
        name: format!("Wall {id}"),
        storey_id: Some(storey_id.into()),
        structural_role: Some(role.into()),
        is_external: external,
        thickness_m: Some(thickness_m),
        height_m: Some(height_m),
        line_xy: vec![a, b],
        layers: vec![CompoundLayer {
            name: "Core".into(),
            material: "Concrete".into(),
            thickness_m,
            is_core: true,
            function: "structure".into(),
        }],
        ..blank_el()
    }
}

#[allow(clippy::too_many_arguments)]
fn simple_opening(
    id: &str,
    eid: u64,
    kind: BimElementKind,
    storey_id: &str,
    host_id: &str,
    pos: [f64; 2],
    width_m: f64,
    height_m: f64,
    sill_m: f64,
) -> BimElement {
    let is_win = matches!(kind, BimElementKind::Window);
    BimElement {
        id: id.into(),
        element_id: eid,
        unique_id: format!("uid-{id}"),
        kind,
        category: if is_win { "Windows" } else { "Doors" }.into(),
        name: format!("{} {id}", if is_win { "Window" } else { "Door" }),
        storey_id: Some(storey_id.into()),
        host_id: Some(host_id.into()),
        width_m: Some(width_m),
        height_m: Some(height_m),
        sill_m: Some(sill_m),
        rotation_rad: Some(0.0),
        line_xy: vec![pos],
        ..blank_el()
    }
}

#[allow(clippy::too_many_arguments)]
fn simple_fixture(
    id: &str,
    eid: u64,
    storey_id: &str,
    name: &str,
    family_name: &str,
    type_name: &str,
    fixture_kind: &str,
    pos: [f64; 2],
    w: f64,
    d: f64,
    h: f64,
) -> BimElement {
    BimElement {
        id: id.into(),
        element_id: eid,
        unique_id: format!("uid-{id}"),
        kind: BimElementKind::Fixture,
        category: "Furniture".into(),
        name: name.into(),
        storey_id: Some(storey_id.into()),
        family_name: Some(family_name.into()),
        type_name: Some(type_name.into()),
        fixture_kind: Some(fixture_kind.into()),
        width_m: Some(w),
        depth_m: Some(d),
        height_m: Some(h),
        sill_m: Some(0.0),
        rotation_rad: Some(0.0),
        line_xy: vec![pos],
        ..blank_el()
    }
}
