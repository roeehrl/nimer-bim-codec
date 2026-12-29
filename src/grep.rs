//! Cached `GRep` (Graphics Representation) geometry builder, solid primitives,
//! and 2D floor-plan cut-plane projector.

use crate::db::{BimElement, BimElementKind, FamilySolidForm};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GRepGeometry {
    pub vertices: Vec<[f64; 3]>,
    pub triangles: Vec<[u32; 3]>,
    #[serde(default)]
    pub material: String,
    #[serde(default)]
    pub void_boxes: Vec<[f64; 6]>, // cut openings inside host solid
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanSegment2D {
    pub entity_id: String,
    pub layer: String,
    pub kind: String, // "wall" | "door" | "window" | "slab" | "stair" | "fixture" | "room"
    pub a: [f64; 2],
    pub b: [f64; 2],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanArc2D {
    pub entity_id: String,
    pub layer: String,
    pub center: [f64; 2],
    pub radius: f64,
    pub start_rad: f64,
    pub end_rad: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanProjection2D {
    pub storey_id: String,
    pub cut_elevation_m: f64,
    pub segments: Vec<PlanSegment2D>,
    pub arcs: Vec<PlanArc2D>,
}

/// Build an axis-aligned or oriented prism `GRepGeometry` for a wall segment, slab, or fixture.
pub fn build_wall_grep(
    a: [f64; 2],
    b: [f64; 2],
    thickness: f64,
    base_z: f64,
    height: f64,
    void_boxes: Vec<[f64; 6]>,
    material: &str,
) -> GRepGeometry {
    let dx = b[0] - a[0];
    let dy = b[1] - a[1];
    let len = (dx * dx + dy * dy).sqrt().max(1e-6);
    let nx = -dy / len * (thickness * 0.5);
    let ny = dx / len * (thickness * 0.5);
    let poly = vec![
        [a[0] - nx, a[1] - ny],
        [b[0] - nx, b[1] - ny],
        [b[0] + nx, b[1] + ny],
        [a[0] + nx, a[1] + ny],
    ];
    let mut g = extrude_polygon_prism(&poly, base_z, base_z + height, material);
    g.void_boxes = void_boxes;
    g
}

pub fn extrude_polygon_prism(poly: &[[f64; 2]], z0: f64, z1: f64, material: &str) -> GRepGeometry {
    let n = poly.len();
    if n < 3 {
        return GRepGeometry {
            material: material.to_string(),
            ..Default::default()
        };
    }
    let mut vertices = Vec::with_capacity(n * 2);
    for p in poly {
        vertices.push([p[0], p[1], z0]);
    }
    for p in poly {
        vertices.push([p[0], p[1], z1]);
    }
    let mut triangles = Vec::new();
    // Bottom & top fan triangulation (safe for convex/star architectural footprints).
    for i in 1..(n - 1) {
        triangles.push([0, (i + 1) as u32, i as u32]);
        triangles.push([n as u32, (n + i) as u32, (n + i + 1) as u32]);
    }
    // Side walls.
    for i in 0..n {
        let j = (i + 1) % n;
        let b0 = i as u32;
        let b1 = j as u32;
        let t0 = (n + i) as u32;
        let t1 = (n + j) as u32;
        triangles.push([b0, b1, t1]);
        triangles.push([b0, t1, t0]);
    }
    GRepGeometry {
        vertices,
        triangles,
        material: material.to_string(),
        void_boxes: Vec::new(),
    }
}

/// Evaluate all 5 parametric family solid primitives into a merged `GRepGeometry`.
pub fn evaluate_family_forms(forms: &[FamilySolidForm], material: &str) -> GRepGeometry {
    let mut merged = GRepGeometry {
        material: material.to_string(),
        ..Default::default()
    };
    for form in forms {
        let part = match form {
            FamilySolidForm::Extrusion {
                profile_xy,
                start_z,
                end_z,
                is_void,
            } => {
                if *is_void {
                    let mut min_x = f64::INFINITY;
                    let mut min_y = f64::INFINITY;
                    let mut max_x = f64::NEG_INFINITY;
                    let mut max_y = f64::NEG_INFINITY;
                    for p in profile_xy {
                        min_x = min_x.min(p[0]);
                        min_y = min_y.min(p[1]);
                        max_x = max_x.max(p[0]);
                        max_y = max_y.max(p[1]);
                    }
                    if min_x.is_finite() {
                        merged
                            .void_boxes
                            .push([min_x, min_y, *start_z, max_x, max_y, *end_z]);
                    }
                    continue;
                }
                extrude_polygon_prism(profile_xy, *start_z, *end_z, material)
            }
            FamilySolidForm::Blend {
                bottom_xy,
                top_xy,
                start_z,
                end_z,
                is_void,
            } => {
                if *is_void || bottom_xy.len() < 3 || top_xy.len() != bottom_xy.len() {
                    continue;
                }
                let n = bottom_xy.len();
                let mut vertices = Vec::with_capacity(n * 2);
                for p in bottom_xy {
                    vertices.push([p[0], p[1], *start_z]);
                }
                for p in top_xy {
                    vertices.push([p[0], p[1], *end_z]);
                }
                let mut triangles = Vec::new();
                for i in 1..(n - 1) {
                    triangles.push([0, (i + 1) as u32, i as u32]);
                    triangles.push([n as u32, (n + i) as u32, (n + i + 1) as u32]);
                }
                for i in 0..n {
                    let j = (i + 1) % n;
                    triangles.push([i as u32, j as u32, (n + j) as u32]);
                    triangles.push([i as u32, (n + j) as u32, (n + i) as u32]);
                }
                GRepGeometry {
                    vertices,
                    triangles,
                    material: material.to_string(),
                    void_boxes: Vec::new(),
                }
            }
            FamilySolidForm::Revolve {
                profile_rz,
                angle_rad,
                is_void,
            } => {
                if *is_void || profile_rz.len() < 2 {
                    continue;
                }
                let segs = 12usize;
                let mut vertices = Vec::new();
                let mut triangles = Vec::new();
                let pn = profile_rz.len();
                for s in 0..=segs {
                    let theta = *angle_rad * (s as f64 / segs as f64);
                    let ct = theta.cos();
                    let st = theta.sin();
                    for &[r, z] in profile_rz {
                        vertices.push([r * ct, r * st, z]);
                    }
                }
                for s in 0..segs {
                    for p in 0..(pn - 1) {
                        let a = (s * pn + p) as u32;
                        let b = (s * pn + p + 1) as u32;
                        let c = ((s + 1) * pn + p + 1) as u32;
                        let d = ((s + 1) * pn + p) as u32;
                        triangles.push([a, b, c]);
                        triangles.push([a, c, d]);
                    }
                }
                GRepGeometry {
                    vertices,
                    triangles,
                    material: material.to_string(),
                    void_boxes: Vec::new(),
                }
            }
            FamilySolidForm::Sweep {
                path_xyz,
                profile_wh,
                is_void,
            } => {
                if *is_void || path_xyz.len() < 2 {
                    continue;
                }
                sweep_rect_along_path(path_xyz, *profile_wh, *profile_wh, material)
            }
            FamilySolidForm::SweptBlend {
                path_xyz,
                start_wh,
                end_wh,
                is_void,
            } => {
                if *is_void || path_xyz.len() < 2 {
                    continue;
                }
                sweep_rect_along_path(path_xyz, *start_wh, *end_wh, material)
            }
        };
        let base = merged.vertices.len() as u32;
        merged.vertices.extend(part.vertices);
        for t in part.triangles {
            merged
                .triangles
                .push([t[0] + base, t[1] + base, t[2] + base]);
        }
    }
    merged
}

fn sweep_rect_along_path(
    path: &[[f64; 3]],
    start_wh: [f64; 2],
    end_wh: [f64; 2],
    material: &str,
) -> GRepGeometry {
    let mut vertices = Vec::with_capacity(path.len() * 4);
    let mut triangles = Vec::new();
    let denom = (path.len() - 1).max(1) as f64;
    for (i, p) in path.iter().enumerate() {
        let t = i as f64 / denom;
        let hw = (start_wh[0] + (end_wh[0] - start_wh[0]) * t) * 0.5;
        let hh = (start_wh[1] + (end_wh[1] - start_wh[1]) * t) * 0.5;
        vertices.push([p[0] - hw, p[1], p[2] - hh]);
        vertices.push([p[0] + hw, p[1], p[2] - hh]);
        vertices.push([p[0] + hw, p[1], p[2] + hh]);
        vertices.push([p[0] - hw, p[1], p[2] + hh]);
    }
    for i in 0..(path.len() - 1) {
        let a = (i * 4) as u32;
        let b = ((i + 1) * 4) as u32;
        for c in 0u32..4 {
            let n = (c + 1) % 4;
            triangles.push([a + c, a + n, b + n]);
            triangles.push([a + c, b + n, b + c]);
        }
    }
    GRepGeometry {
        vertices,
        triangles,
        material: material.to_string(),
        void_boxes: Vec::new(),
    }
}

/// Regenerate `GRepGeometry` for a single element given its base storey elevation.
pub fn regenerate_element_grep(
    el: &BimElement,
    base_z: f64,
    hosted_voids: Vec<[f64; 6]>,
) -> GRepGeometry {
    match el.kind {
        BimElementKind::Wall | BimElementKind::CurtainWall => {
            if el.line_xy.len() >= 2 {
                build_wall_grep(
                    el.line_xy[0],
                    el.line_xy[el.line_xy.len() - 1],
                    el.thickness_m.unwrap_or(0.20),
                    base_z,
                    el.height_m.unwrap_or(2.80),
                    hosted_voids,
                    el.structural_role.as_deref().unwrap_or("wall"),
                )
            } else {
                el.grep.clone().unwrap_or_default()
            }
        }
        BimElementKind::Floor | BimElementKind::Ceiling | BimElementKind::Roof => {
            let thick = el.thickness_m.unwrap_or(0.20);
            let z0 = if matches!(el.kind, BimElementKind::Floor) {
                base_z - thick
            } else {
                base_z + el.elevation_m.unwrap_or(0.0)
            };
            extrude_polygon_prism(&el.polygon_xy, z0, z0 + thick, &el.category)
        }
        BimElementKind::Fixture | BimElementKind::Column | BimElementKind::Beam => {
            let cx = el.line_xy.first().map(|p| p[0]).unwrap_or(0.0);
            let cy = el.line_xy.first().map(|p| p[1]).unwrap_or(0.0);
            let hw = el.width_m.unwrap_or(0.60) * 0.5;
            let hd = el.depth_m.unwrap_or(0.60) * 0.5;
            let rot = el.rotation_rad.unwrap_or(0.0);
            let (cs, sn) = (rot.cos(), rot.sin());
            let corners = [[-hw, -hd], [hw, -hd], [hw, hd], [-hw, hd]];
            let poly: Vec<[f64; 2]> = corners
                .iter()
                .map(|[x, y]| [cx + x * cs - y * sn, cy + x * sn + y * cs])
                .collect();
            extrude_polygon_prism(
                &poly,
                base_z + el.sill_m.unwrap_or(0.0),
                base_z + el.sill_m.unwrap_or(0.0) + el.height_m.unwrap_or(0.85),
                el.fixture_kind.as_deref().unwrap_or(&el.category),
            )
        }
        _ => el.grep.clone().unwrap_or_default(),
    }
}

/// Project a storey's elements into crisp 2D plan lines/arcs for cut-plane viewing & SVG export.
pub fn project_storey_plan_2d(
    storey_id: &str,
    cut_elevation_m: f64,
    elements: &[BimElement],
) -> PlanProjection2D {
    let mut segments = Vec::new();
    let mut arcs = Vec::new();

    for el in elements {
        if el.storey_id.as_deref() != Some(storey_id) {
            continue;
        }
        match el.kind {
            BimElementKind::Wall | BimElementKind::CurtainWall => {
                if el.line_xy.len() >= 2 {
                    let a = el.line_xy[0];
                    let b = el.line_xy[el.line_xy.len() - 1];
                    let dx = b[0] - a[0];
                    let dy = b[1] - a[1];
                    let len = (dx * dx + dy * dy).sqrt().max(1e-6);
                    let ht = el.thickness_m.unwrap_or(0.20) * 0.5;
                    let nx = -dy / len * ht;
                    let ny = dx / len * ht;
                    let p0 = [a[0] - nx, a[1] - ny];
                    let p1 = [b[0] - nx, b[1] - ny];
                    let p2 = [b[0] + nx, b[1] + ny];
                    let p3 = [a[0] + nx, a[1] + ny];
                    for (u, v) in [(p0, p1), (p1, p2), (p2, p3), (p3, p0)] {
                        segments.push(PlanSegment2D {
                            entity_id: el.id.clone(),
                            layer: "A-WALL".into(),
                            kind: "wall".into(),
                            a: u,
                            b: v,
                        });
                    }
                }
            }
            BimElementKind::Door => {
                if let Some(p) = el.line_xy.first() {
                    let w = el.width_m.unwrap_or(0.90);
                    let rot = el.rotation_rad.unwrap_or(0.0);
                    let leaf_end = [
                        p[0] + w * (rot + std::f64::consts::FRAC_PI_2).cos(),
                        p[1] + w * (rot + std::f64::consts::FRAC_PI_2).sin(),
                    ];
                    segments.push(PlanSegment2D {
                        entity_id: el.id.clone(),
                        layer: "A-DOOR".into(),
                        kind: "door".into(),
                        a: *p,
                        b: leaf_end,
                    });
                    arcs.push(PlanArc2D {
                        entity_id: el.id.clone(),
                        layer: "A-DOOR".into(),
                        center: *p,
                        radius: w,
                        start_rad: rot,
                        end_rad: rot + std::f64::consts::FRAC_PI_2,
                    });
                }
            }
            BimElementKind::Window => {
                if let Some(p) = el.line_xy.first() {
                    let hw = el.width_m.unwrap_or(1.20) * 0.5;
                    let rot = el.rotation_rad.unwrap_or(0.0);
                    let a = [p[0] - hw * rot.cos(), p[1] - hw * rot.sin()];
                    let b = [p[0] + hw * rot.cos(), p[1] + hw * rot.sin()];
                    segments.push(PlanSegment2D {
                        entity_id: el.id.clone(),
                        layer: "A-GLAZ".into(),
                        kind: "window".into(),
                        a,
                        b,
                    });
                }
            }
            BimElementKind::Room | BimElementKind::Floor => {
                let layer = if matches!(el.kind, BimElementKind::Room) {
                    "A-ROOM"
                } else {
                    "A-SLAB"
                };
                for i in 0..el.polygon_xy.len() {
                    let j = (i + 1) % el.polygon_xy.len();
                    segments.push(PlanSegment2D {
                        entity_id: el.id.clone(),
                        layer: layer.into(),
                        kind: if matches!(el.kind, BimElementKind::Room) {
                            "room"
                        } else {
                            "slab"
                        }
                        .into(),
                        a: el.polygon_xy[i],
                        b: el.polygon_xy[j],
                    });
                }
            }
            BimElementKind::Fixture => {
                if let Some(p) = el.line_xy.first() {
                    let hw = el.width_m.unwrap_or(0.60) * 0.5;
                    let hd = el.depth_m.unwrap_or(0.60) * 0.5;
                    let rot = el.rotation_rad.unwrap_or(0.0);
                    let (cs, sn) = (rot.cos(), rot.sin());
                    let pts: Vec<[f64; 2]> = [[-hw, -hd], [hw, -hd], [hw, hd], [-hw, hd]]
                        .iter()
                        .map(|[x, y]| [p[0] + x * cs - y * sn, p[1] + x * sn + y * cs])
                        .collect();
                    for i in 0..4 {
                        segments.push(PlanSegment2D {
                            entity_id: el.id.clone(),
                            layer: "A-FURN".into(),
                            kind: "fixture".into(),
                            a: pts[i],
                            b: pts[(i + 1) % 4],
                        });
                    }
                }
            }
            BimElementKind::Stair if el.polygon_xy.len() >= 3 => {
                for i in 0..el.polygon_xy.len() {
                    let j = (i + 1) % el.polygon_xy.len();
                    segments.push(PlanSegment2D {
                        entity_id: el.id.clone(),
                        layer: "A-STRS".into(),
                        kind: "stair".into(),
                        a: el.polygon_xy[i],
                        b: el.polygon_xy[j],
                    });
                }
            }
            _ => {}
        }
    }

    PlanProjection2D {
        storey_id: storey_id.to_string(),
        cut_elevation_m,
        segments,
        arcs,
    }
}
