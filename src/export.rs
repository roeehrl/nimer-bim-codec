//! Exporters from `CanonicalDocument` to IFC4 STEP, binary glTF 2.0 (GLB), and 2D SVG.

use crate::adapters::CanonicalDocument;
use crate::error::{BimError, BimResult};
use crate::grep::GRepGeometry;
use std::fmt::Write as _;

/// Export a `CanonicalDocument` to IFC4 STEP text with a configurable provenance property set name.
pub fn to_ifc4(doc: &CanonicalDocument, pset_name: Option<&str>) -> String {
    let pset = pset_name.unwrap_or("Pset_SourceProvenance");
    let mut out = String::new();
    let _ = writeln!(out, "ISO-10303-21;");
    let _ = writeln!(out, "HEADER;");
    let _ = writeln!(
        out,
        "FILE_DESCRIPTION(('ViewDefinition [CoordinationView]'),'2;1');"
    );
    let _ = writeln!(
        out,
        "FILE_NAME('model.ifc','2026-01-01T00:00:00',(''),(''),'nimer-bim-codec {}','','');",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "FILE_SCHEMA(('IFC4'));");
    let _ = writeln!(out, "ENDSEC;");
    let _ = writeln!(out, "DATA;");

    let mut id = 1u64;
    let mut next_id = || {
        let cur = id;
        id += 1;
        cur
    };

    let ctx_id = next_id();
    let _ = writeln!(
        out,
        "#{ctx_id}=IFCGEOMETRICREPRESENTATIONCONTEXT($,'Model',3,1.0E-5,$,$);"
    );
    let project_id = next_id();
    let _ = writeln!(
        out,
        "#{project_id}=IFCPROJECT('{}',$,'{}',$,$,$,$,(#{ctx_id}),$);",
        ifc_guid("project", &doc.basic_file_info.project_guid),
        ifc_esc(&doc.source_format)
    );
    let site_id = next_id();
    let _ = writeln!(
        out,
        "#{site_id}=IFCSITE('{}',$,'Site',$,$,$,$,$,.ELEMENT.,$,$,$,$,$);",
        ifc_guid("site", "site-0")
    );
    let bldg_id = next_id();
    let _ = writeln!(
        out,
        "#{bldg_id}=IFCBUILDING('{}',$,'Building',$,$,$,$,$,.ELEMENT.,$,$,$);",
        ifc_guid("building", "bldg-0")
    );
    let rel_ps = next_id();
    let _ = writeln!(
        out,
        "#{rel_ps}=IFCRELAGGREGATES('{}',$,$,$,#{project_id},(#{site_id}));",
        ifc_guid("agg", "p-s")
    );
    let rel_sb = next_id();
    let _ = writeln!(
        out,
        "#{rel_sb}=IFCRELAGGREGATES('{}',$,$,$,#{site_id},(#{bldg_id}));",
        ifc_guid("agg", "s-b")
    );

    // Provenance property set.
    let p1 = next_id();
    let _ = writeln!(
        out,
        "#{p1}=IFCPROPERTYSINGLEVALUE('SourceEngine',$,IFCTEXT('nimer-bim-codec'),$);"
    );
    let p2 = next_id();
    let _ = writeln!(
        out,
        "#{p2}=IFCPROPERTYSINGLEVALUE('SourceFormatYear',$,IFCINTEGER({}),$);",
        doc.format_year
    );
    let pset_id = next_id();
    let _ = writeln!(
        out,
        "#{pset_id}=IFCPROPERTYSET('{}',$,'{}',$,(#{p1},#{p2}));",
        ifc_guid("pset", pset),
        ifc_esc(pset)
    );
    let rel_def = next_id();
    let _ = writeln!(
        out,
        "#{rel_def}=IFCRELDEFINESBYPROPERTIES('{}',$,$,$,(#{bldg_id}),#{pset_id});",
        ifc_guid("reldef", pset)
    );

    let mut storey_map = std::collections::BTreeMap::new();
    let mut storey_refs = Vec::new();
    for st in &doc.storeys {
        let sid = next_id();
        storey_map.insert(st.id.clone(), sid);
        storey_refs.push(format!("#{sid}"));
        let _ = writeln!(
            out,
            "#{sid}=IFCBUILDINGSTOREY('{}',$,'{}',$,$,$,$,$,.ELEMENT.,{:.4});",
            ifc_guid("storey", &st.id),
            ifc_esc(&st.name),
            st.elevation_m.value
        );
    }
    if !storey_refs.is_empty() {
        let rel_bs = next_id();
        let _ = writeln!(
            out,
            "#{rel_bs}=IFCRELAGGREGATES('{}',$,$,$,#{bldg_id},({}));",
            ifc_guid("agg", "b-st"),
            storey_refs.join(",")
        );
    }

    let mut contained: std::collections::BTreeMap<u64, Vec<String>> =
        std::collections::BTreeMap::new();
    let default_storey = storey_map.values().next().copied();

    for w in &doc.walls {
        let wid = next_id();
        let _ = writeln!(
            out,
            "#{wid}=IFCWALLSTANDARDCASE('{}',$,'{}',$,$,$,$,$,.STANDARD.);",
            ifc_guid("wall", &w.id),
            ifc_esc(&w.name)
        );
        if let Some(sr) = w
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{wid}"));
        }
    }

    for o in &doc.openings {
        let oid = next_id();
        let cls = if o.kind == "window" {
            "IFCWINDOW"
        } else {
            "IFCDOOR"
        };
        let _ = writeln!(
            out,
            "#{oid}={cls}('{}',$,'{}',$,$,$,$,$,{:.4},{:.4});",
            ifc_guid(&o.kind, &o.id),
            ifc_esc(&o.name),
            o.height_m,
            o.width_m
        );
        if let Some(sr) = o
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{oid}"));
        }
    }

    for s in doc.slabs.iter().chain(doc.roofs.iter()) {
        let sid = next_id();
        let cls = if s.kind == "roof" {
            "IFCROOF"
        } else {
            "IFCSLAB"
        };
        let _ = writeln!(
            out,
            "#{sid}={cls}('{}',$,'{}',$,$,$,$,$,.NOTDEFINED.);",
            ifc_guid(&s.kind, &s.id),
            ifc_esc(&s.name)
        );
        if let Some(sr) = s
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{sid}"));
        }
    }

    for sp in &doc.spaces {
        let sid = next_id();
        let _ = writeln!(
            out,
            "#{sid}=IFCSPACE('{}',$,'{}',$,$,$,$,$,.ELEMENT.,.INTERNAL.,$);",
            ifc_guid("space", &sp.id),
            ifc_esc(&sp.name)
        );
        if let Some(sr) = sp
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{sid}"));
        }
    }

    for fx in &doc.fixtures {
        let fid = next_id();
        match fx.fixture_kind.as_str() {
            "column" => {
                let _ = writeln!(
                    out,
                    "#{fid}=IFCCOLUMN('{}',$,'{}',$,$,$,$,$,.COLUMN.);",
                    ifc_guid("column", &fx.id),
                    ifc_esc(&fx.name)
                );
            }
            "beam" => {
                let _ = writeln!(
                    out,
                    "#{fid}=IFCBEAM('{}',$,'{}',$,$,$,$,$,.BEAM.);",
                    ifc_guid("beam", &fx.id),
                    ifc_esc(&fx.name)
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "#{fid}=IFCFURNISHINGELEMENT('{}',$,'{}',$,$,$,$,$);",
                    ifc_guid("fixture", &fx.id),
                    ifc_esc(&fx.name)
                );
            }
        }
        if let Some(sr) = fx
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{fid}"));
        }
    }

    for st_el in &doc.stairs {
        let sid = next_id();
        let _ = writeln!(
            out,
            "#{sid}=IFCSTAIR('{}',$,'{}',$,$,$,$,$,.NOTDEFINED.);",
            ifc_guid("stair", &st_el.id),
            ifc_esc(&st_el.name)
        );
        if let Some(sr) = st_el
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{sid}"));
        }
    }

    for rl in &doc.railings {
        let rid = next_id();
        let _ = writeln!(
            out,
            "#{rid}=IFCRAILING('{}',$,'{}',$,$,$,$,$,.NOTDEFINED.);",
            ifc_guid("railing", &rl.id),
            ifc_esc(&rl.name)
        );
        if let Some(sr) = rl
            .storey_id
            .as_ref()
            .and_then(|k| storey_map.get(k))
            .copied()
            .or(default_storey)
        {
            contained.entry(sr).or_default().push(format!("#{rid}"));
        }
    }

    for g in &doc.grids {
        let gid = next_id();
        let _ = writeln!(
            out,
            "#{gid}=IFCGRID('{}',$,'{}',$,$,$,$,$,$,$,$);",
            ifc_guid("grid", &g.id),
            ifc_esc(&g.name)
        );
        if let Some(sr) = default_storey {
            contained.entry(sr).or_default().push(format!("#{gid}"));
        }
    }

    for (sr, elems) in contained {
        let rid = next_id();
        let _ = writeln!(
            out,
            "#{rid}=IFCRELCONTAINEDINSPATIALSTRUCTURE('{}',$,$,$,({}),#{sr});",
            ifc_guid("contain", &sr.to_string()),
            elems.join(",")
        );
    }

    let _ = writeln!(out, "ENDSEC;");
    let _ = writeln!(out, "END-ISO-10303-21;");
    out
}

/// Export all solid meshes in `CanonicalDocument` into a valid binary glTF 2.0 (`.glb`) buffer.
pub fn to_glb(doc: &CanonicalDocument) -> BimResult<Vec<u8>> {
    let mut positions: Vec<f32> = Vec::new();
    let mut indices: Vec<u32> = Vec::new();
    let mut min_p = [f32::INFINITY; 3];
    let mut max_p = [f32::NEG_INFINITY; 3];

    let mut push_geom = |g: &GRepGeometry| {
        let base = (positions.len() / 3) as u32;
        for v in &g.vertices {
            // Convert Z-up metres to glTF Y-up metres: (x, z, -y)
            let p = [v[0] as f32, v[2] as f32, (-v[1]) as f32];
            for k in 0..3 {
                min_p[k] = min_p[k].min(p[k]);
                max_p[k] = max_p[k].max(p[k]);
            }
            positions.extend_from_slice(&p);
        }
        for t in &g.triangles {
            indices.push(base + t[0]);
            indices.push(base + t[1]);
            indices.push(base + t[2]);
        }
    };

    for el in &doc.elements {
        if !el.is_opaque {
            if let Some(g) = &el.grep {
                if !g.vertices.is_empty() && !g.triangles.is_empty() {
                    push_geom(g);
                }
            }
        }
    }

    // Fallback unit triangle if document has no meshed solids.
    if positions.is_empty() || indices.is_empty() {
        positions = vec![0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0];
        indices = vec![0, 1, 2];
        min_p = [0.0, 0.0, 0.0];
        max_p = [1.0, 1.0, 0.0];
    }

    let mut bin = Vec::new();
    for f in &positions {
        bin.extend_from_slice(&f.to_le_bytes());
    }
    let pos_len = bin.len();
    let idx_offset = pos_len;
    for i in &indices {
        bin.extend_from_slice(&i.to_le_bytes());
    }
    let idx_len = bin.len() - idx_offset;
    while bin.len() % 4 != 0 {
        bin.push(0);
    }

    let json = serde_json::json!({
        "asset": { "version": "2.0", "generator": format!("nimer-bim-codec {}", env!("CARGO_PKG_VERSION")) },
        "scene": 0,
        "scenes": [{ "nodes": [0] }],
        "nodes": [{ "mesh": 0, "name": "Building" }],
        "meshes": [{
            "name": "Model",
            "primitives": [{
                "attributes": { "POSITION": 0 },
                "indices": 1
            }]
        }],
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": [
            { "buffer": 0, "byteOffset": 0, "byteLength": pos_len, "target": 34962 },
            { "buffer": 0, "byteOffset": idx_offset, "byteLength": idx_len, "target": 34963 }
        ],
        "accessors": [
            {
                "bufferView": 0,
                "componentType": 5126,
                "count": positions.len() / 3,
                "type": "VEC3",
                "min": min_p,
                "max": max_p
            },
            {
                "bufferView": 1,
                "componentType": 5125,
                "count": indices.len(),
                "type": "SCALAR"
            }
        ]
    });

    let mut json_bytes =
        serde_json::to_vec(&json).map_err(|e| BimError::corrupt_stream(e.to_string()))?;
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(0x20);
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(&0x4654_6C67u32.to_le_bytes()); // "glTF"
    glb.extend_from_slice(&2u32.to_le_bytes()); // version 2
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534Au32.to_le_bytes()); // "JSON"
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E_4942u32.to_le_bytes()); // "BIN\0"
    glb.extend_from_slice(&bin);
    Ok(glb)
}

/// Export a storey's 2D cut-plane projection (or first storey) as a crisp SVG drawing.
pub fn to_svg(doc: &CanonicalDocument, storey_id: Option<&str>) -> String {
    let proj = storey_id
        .and_then(|sid| doc.plan_projections_2d.iter().find(|p| p.storey_id == sid))
        .or_else(|| doc.plan_projections_2d.first());

    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    if let Some(p) = proj {
        for s in &p.segments {
            for pt in [s.a, s.b] {
                min_x = min_x.min(pt[0]);
                min_y = min_y.min(pt[1]);
                max_x = max_x.max(pt[0]);
                max_y = max_y.max(pt[1]);
            }
        }
    }
    if !min_x.is_finite() {
        min_x = 0.0;
        min_y = 0.0;
        max_x = 10.0;
        max_y = 10.0;
    }
    let pad = 1.0;
    let w = (max_x - min_x + pad * 2.0).max(1.0);
    let h = (max_y - min_y + pad * 2.0).max(1.0);
    let vx = min_x - pad;
    let vy = min_y - pad;

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{vx:.3} {vy:.3} {w:.3} {h:.3}\">"
    );
    let _ = writeln!(
        svg,
        "  <rect x=\"{vx:.3}\" y=\"{vy:.3}\" width=\"{w:.3}\" height=\"{h:.3}\" fill=\"#FAF8F5\"/>"
    );
    if let Some(p) = proj {
        for s in &p.segments {
            let (stroke, sw) = match s.kind.as_str() {
                "wall" => ("#1F2421", "0.04"),
                "window" => ("#2B6CB0", "0.035"),
                "door" => ("#9C4221", "0.03"),
                "fixture" => ("#5A6577", "0.025"),
                "stair" => ("#7A542E", "0.025"),
                _ => ("#A0A6AB", "0.015"),
            };
            let _ = writeln!(
                svg,
                "  <line x1=\"{:.3}\" y1=\"{:.3}\" x2=\"{:.3}\" y2=\"{:.3}\" stroke=\"{stroke}\" stroke-width=\"{sw}\"/>",
                s.a[0], s.a[1], s.b[0], s.b[1]
            );
        }
        for a in &p.arcs {
            let x1 = a.center[0] + a.radius * a.start_rad.cos();
            let y1 = a.center[1] + a.radius * a.start_rad.sin();
            let x2 = a.center[0] + a.radius * a.end_rad.cos();
            let y2 = a.center[1] + a.radius * a.end_rad.sin();
            let _ = writeln!(
                svg,
                "  <path d=\"M {x1:.3} {y1:.3} A {:.3} {:.3} 0 0 1 {x2:.3} {y2:.3}\" fill=\"none\" stroke=\"#9C4221\" stroke-width=\"0.02\"/>",
                a.radius, a.radius
            );
        }
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn ifc_esc(s: &str) -> String {
    s.replace('\'', "''")
}

fn ifc_guid(kind: &str, seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update(b":");
    h.update(seed.as_bytes());
    let d = h.finalize();
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_$";
    let mut out = String::with_capacity(22);
    for i in 0..22 {
        out.push(CHARS[(d[i] as usize) % 64] as char);
    }
    out
}
