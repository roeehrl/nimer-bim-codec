//! Targeted dirty-subgraph architectural regenerator and `.rfa` family formula evaluator.
//!
//! Only touched elements and their reverse-dependency subgraph (joined neighbor walls,
//! hosted openings, bounding rooms) are recomputed; all other records stay untouched.

use crate::db::{BimElement, BimElementKind};
use crate::error::{BimError, BimResult};
use crate::grep::regenerate_element_grep;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOp {
    MoveWall {
        element_id: String,
        delta_xy: [f64; 2],
    },
    UpdateWall {
        element_id: String,
        #[serde(default)]
        line_xy: Option<Vec<[f64; 2]>>,
        #[serde(default)]
        thickness_m: Option<f64>,
        #[serde(default)]
        height_m: Option<f64>,
        #[serde(default)]
        structural_role: Option<String>,
    },
    AddWall {
        id: String,
        storey_id: String,
        line_xy: Vec<[f64; 2]>,
        thickness_m: f64,
        height_m: f64,
        #[serde(default)]
        structural_role: Option<String>,
    },
    MoveOpening {
        element_id: String,
        position_xy: [f64; 2],
    },
    ResizeOpening {
        element_id: String,
        #[serde(default)]
        width_m: Option<f64>,
        #[serde(default)]
        height_m: Option<f64>,
        #[serde(default)]
        sill_m: Option<f64>,
    },
    AddOpening {
        id: String,
        kind: String, // "door" | "window"
        host_id: String,
        storey_id: String,
        position_xy: [f64; 2],
        width_m: f64,
        height_m: f64,
        #[serde(default)]
        sill_m: Option<f64>,
    },
    EditSlab {
        element_id: String,
        polygon_xy: Vec<[f64; 2]>,
        #[serde(default)]
        thickness_m: Option<f64>,
    },
    UpdateStair {
        element_id: String,
        #[serde(default)]
        width_m: Option<f64>,
        #[serde(default)]
        riser_count: Option<u32>,
        #[serde(default)]
        tread_depth_m: Option<f64>,
    },
    UpdateRailing {
        element_id: String,
        height_m: f64,
    },
    SetParameter {
        element_id: String,
        name: String,
        value: serde_json::Value,
    },
    DeleteElement {
        element_id: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegenReport {
    pub touched_ids: Vec<String>,
    pub regenerated_ids: Vec<String>,
    pub deleted_ids: Vec<String>,
    pub joined_wall_adjustments: usize,
}

/// Apply `ops` to `elements`, recomputing only the dirty dependency subgraph.
pub fn apply_patch_ops(elements: &mut Vec<BimElement>, ops: &[PatchOp]) -> BimResult<RegenReport> {
    let mut level_z: BTreeMap<String, f64> = BTreeMap::new();
    for el in elements.iter() {
        if matches!(el.kind, BimElementKind::Level) {
            level_z.insert(el.id.clone(), el.elevation_m.unwrap_or(0.0));
        }
    }

    let mut report = RegenReport::default();
    let mut dirty_ids: BTreeSet<String> = BTreeSet::new();
    let mut next_numeric_id = elements.iter().map(|e| e.element_id).max().unwrap_or(1000) + 1;

    for op in ops {
        match op {
            PatchOp::MoveWall {
                element_id,
                delta_xy,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                if !matches!(
                    elements[idx].kind,
                    BimElementKind::Wall | BimElementKind::CurtainWall
                ) {
                    return Err(BimError::invalid_input(format!(
                        "Element '{element_id}' is not a wall"
                    )));
                }
                let old_pts = elements[idx].line_xy.clone();
                for p in &mut elements[idx].line_xy {
                    p[0] += delta_xy[0];
                    p[1] += delta_xy[1];
                }
                let new_pts = elements[idx].line_xy.clone();
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());

                // Move hosted openings along with the wall.
                for other in elements.iter_mut() {
                    if other.host_id.as_deref() == Some(element_id.as_str()) {
                        for p in &mut other.line_xy {
                            p[0] += delta_xy[0];
                            p[1] += delta_xy[1];
                        }
                        dirty_ids.insert(other.id.clone());
                    }
                }

                // Adjust L/T-joined neighbor wall endpoints matching old start/end within 0.05m.
                if old_pts.len() >= 2 && new_pts.len() >= 2 {
                    let old_a = old_pts[0];
                    let old_b = old_pts[old_pts.len() - 1];
                    let new_a = new_pts[0];
                    let new_b = new_pts[new_pts.len() - 1];
                    for other in elements.iter_mut() {
                        if other.id == *element_id
                            || other.is_opaque
                            || !matches!(other.kind, BimElementKind::Wall)
                        {
                            continue;
                        }
                        let mut changed = false;
                        for ep in &mut other.line_xy {
                            if dist(*ep, old_a) <= 0.05 {
                                *ep = new_a;
                                changed = true;
                            } else if dist(*ep, old_b) <= 0.05 {
                                *ep = new_b;
                                changed = true;
                            }
                        }
                        if changed {
                            dirty_ids.insert(other.id.clone());
                            report.joined_wall_adjustments += 1;
                        }
                    }
                }
            }
            PatchOp::UpdateWall {
                element_id,
                line_xy,
                thickness_m,
                height_m,
                structural_role,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                let el = &mut elements[idx];
                if let Some(pts) = line_xy {
                    el.line_xy = pts.clone();
                }
                if let Some(t) = thickness_m {
                    el.thickness_m = Some(*t);
                }
                if let Some(h) = height_m {
                    el.height_m = Some(*h);
                }
                if let Some(r) = structural_role {
                    el.structural_role = Some(r.clone());
                }
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::AddWall {
                id,
                storey_id,
                line_xy,
                thickness_m,
                height_m,
                structural_role,
            } => {
                let eid = next_numeric_id;
                next_numeric_id += 1;
                elements.push(BimElement {
                    id: id.clone(),
                    element_id: eid,
                    unique_id: format!("00000000-0000-0000-0000-{eid:012x}"),
                    kind: BimElementKind::Wall,
                    category: "Walls".into(),
                    name: format!("Wall {id}"),
                    storey_id: Some(storey_id.clone()),
                    family_symbol_id: None,
                    family_name: Some("Basic Wall".into()),
                    type_name: Some(format!(
                        "Generic - {}mm",
                        (*thickness_m * 1000.0).round() as i32
                    )),
                    host_id: None,
                    structural_role: structural_role.clone().or_else(|| Some("partition".into())),
                    is_external: false,
                    locked: false,
                    is_opaque: false,
                    original_blob_hex: None,
                    elevation_m: Some(0.0),
                    height_m: Some(*height_m),
                    thickness_m: Some(*thickness_m),
                    width_m: None,
                    depth_m: None,
                    sill_m: None,
                    rotation_rad: None,
                    fixture_kind: None,
                    line_xy: line_xy.clone(),
                    polygon_xy: Vec::new(),
                    holes_xy: Vec::new(),
                    layers: Vec::new(),
                    riser_count: None,
                    tread_depth_m: None,
                    parameters: BTreeMap::new(),
                    grep: None,
                });
                dirty_ids.insert(id.clone());
                report.touched_ids.push(id.clone());
            }
            PatchOp::MoveOpening {
                element_id,
                position_xy,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                let host = elements[idx].host_id.clone();
                elements[idx].line_xy = vec![*position_xy];
                dirty_ids.insert(element_id.clone());
                if let Some(hid) = host {
                    dirty_ids.insert(hid);
                }
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::ResizeOpening {
                element_id,
                width_m,
                height_m,
                sill_m,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                let host = elements[idx].host_id.clone();
                if let Some(w) = width_m {
                    elements[idx].width_m = Some(*w);
                }
                if let Some(h) = height_m {
                    elements[idx].height_m = Some(*h);
                }
                if let Some(s) = sill_m {
                    elements[idx].sill_m = Some(*s);
                }
                dirty_ids.insert(element_id.clone());
                if let Some(hid) = host {
                    dirty_ids.insert(hid);
                }
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::AddOpening {
                id,
                kind,
                host_id,
                storey_id,
                position_xy,
                width_m,
                height_m,
                sill_m,
            } => {
                let eid = next_numeric_id;
                next_numeric_id += 1;
                let ekind = if kind.eq_ignore_ascii_case("window") {
                    BimElementKind::Window
                } else {
                    BimElementKind::Door
                };
                elements.push(BimElement {
                    id: id.clone(),
                    element_id: eid,
                    unique_id: format!("00000000-0000-0000-0000-{eid:012x}"),
                    kind: ekind.clone(),
                    category: if matches!(ekind, BimElementKind::Window) {
                        "Windows".into()
                    } else {
                        "Doors".into()
                    },
                    name: format!("Opening {id}"),
                    storey_id: Some(storey_id.clone()),
                    family_symbol_id: None,
                    family_name: Some(if matches!(ekind, BimElementKind::Window) {
                        "Fixed Window".into()
                    } else {
                        "Single-Flush Door".into()
                    }),
                    type_name: Some(format!(
                        "{}x{}",
                        (*width_m * 100.0).round() as i32,
                        (*height_m * 100.0).round() as i32
                    )),
                    host_id: Some(host_id.clone()),
                    structural_role: None,
                    is_external: false,
                    locked: false,
                    is_opaque: false,
                    original_blob_hex: None,
                    elevation_m: None,
                    height_m: Some(*height_m),
                    thickness_m: None,
                    width_m: Some(*width_m),
                    depth_m: None,
                    sill_m: Some(
                        sill_m.unwrap_or(if matches!(ekind, BimElementKind::Window) {
                            0.90
                        } else {
                            0.0
                        }),
                    ),
                    rotation_rad: Some(0.0),
                    fixture_kind: None,
                    line_xy: vec![*position_xy],
                    polygon_xy: Vec::new(),
                    holes_xy: Vec::new(),
                    layers: Vec::new(),
                    riser_count: None,
                    tread_depth_m: None,
                    parameters: BTreeMap::new(),
                    grep: None,
                });
                dirty_ids.insert(id.clone());
                dirty_ids.insert(host_id.clone());
                report.touched_ids.push(id.clone());
            }
            PatchOp::EditSlab {
                element_id,
                polygon_xy,
                thickness_m,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                elements[idx].polygon_xy = polygon_xy.clone();
                if let Some(t) = thickness_m {
                    elements[idx].thickness_m = Some(*t);
                }
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::UpdateStair {
                element_id,
                width_m,
                riser_count,
                tread_depth_m,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                if let Some(w) = width_m {
                    elements[idx].width_m = Some(*w);
                }
                if let Some(r) = riser_count {
                    elements[idx].riser_count = Some(*r);
                }
                if let Some(t) = tread_depth_m {
                    elements[idx].tread_depth_m = Some(*t);
                }
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::UpdateRailing {
                element_id,
                height_m,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                elements[idx].height_m = Some(*height_m);
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::SetParameter {
                element_id,
                name,
                value,
            } => {
                let idx = find_mutable_element(elements, element_id)?;
                elements[idx].parameters.insert(name.clone(), value.clone());
                dirty_ids.insert(element_id.clone());
                report.touched_ids.push(element_id.clone());
            }
            PatchOp::DeleteElement { element_id } => {
                // Whole deletion IS permitted even on opaque elements, cleaning dangling host refs.
                let before = elements.len();
                elements.retain(|e| e.id != *element_id);
                if elements.len() == before {
                    return Err(BimError::not_found(format!(
                        "Element '{element_id}' not found"
                    )));
                }
                for other in elements.iter_mut() {
                    if other.host_id.as_deref() == Some(element_id.as_str()) {
                        other.host_id = None;
                        dirty_ids.insert(other.id.clone());
                    }
                }
                report.deleted_ids.push(element_id.clone());
            }
        }
    }

    // Regenerate GRep + void cuts for every dirty non-opaque element.
    let voids_by_host: BTreeMap<String, Vec<[f64; 6]>> = {
        let mut m: BTreeMap<String, Vec<[f64; 6]>> = BTreeMap::new();
        for el in elements.iter() {
            if matches!(el.kind, BimElementKind::Door | BimElementKind::Window) {
                if let (Some(hid), Some(pos)) = (&el.host_id, el.line_xy.first()) {
                    let bz = el
                        .storey_id
                        .as_ref()
                        .and_then(|sid| level_z.get(sid))
                        .copied()
                        .unwrap_or(0.0);
                    let hw = el.width_m.unwrap_or(0.90) * 0.5;
                    let sill = el.sill_m.unwrap_or(0.0);
                    let h = el.height_m.unwrap_or(2.10);
                    m.entry(hid.clone()).or_default().push([
                        pos[0] - hw,
                        pos[1] - 0.25,
                        bz + sill,
                        pos[0] + hw,
                        pos[1] + 0.25,
                        bz + sill + h,
                    ]);
                }
            }
        }
        m
    };

    for el in elements.iter_mut() {
        if dirty_ids.contains(&el.id) && !el.is_opaque {
            let bz = el
                .storey_id
                .as_ref()
                .and_then(|sid| level_z.get(sid))
                .copied()
                .unwrap_or(0.0);
            let voids = voids_by_host.get(&el.id).cloned().unwrap_or_default();
            el.grep = Some(regenerate_element_grep(el, bz, voids));
            report.regenerated_ids.push(el.id.clone());
        }
    }

    Ok(report)
}

fn find_mutable_element(elements: &[BimElement], id: &str) -> BimResult<usize> {
    let idx = elements
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| BimError::not_found(format!("Element '{id}' not found")))?;
    if elements[idx].is_opaque {
        return Err(BimError::opaque_refused(id));
    }
    Ok(idx)
}

fn dist(a: [f64; 2], b: [f64; 2]) -> f64 {
    ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2)).sqrt()
}

/// Safe, bounded recursive-descent formula evaluator for `.rfa` family expressions
/// (supports `+ - * / ^`, parentheses, `if(cond, a, b)`, `min`, `max`, `sin`, `cos`, `tan`,
/// `abs`, `sqrt`, and parameter references).
pub fn eval_family_formula(expr: &str, params: &BTreeMap<String, f64>) -> BimResult<f64> {
    let mut parser = FormulaParser::new(expr, params);
    let val = parser.parse_expr(0)?;
    parser.skip_ws();
    if parser.pos < parser.src.len() {
        return Err(BimError::invalid_input(format!(
            "Unexpected trailing token in formula: '{}'",
            &parser.src[parser.pos..]
        )));
    }
    Ok(val)
}

struct FormulaParser<'a> {
    src: &'a str,
    pos: usize,
    params: &'a BTreeMap<String, f64>,
    depth: usize,
}

impl<'a> FormulaParser<'a> {
    fn new(src: &'a str, params: &'a BTreeMap<String, f64>) -> Self {
        Self {
            src,
            pos: 0,
            params,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src.as_bytes()[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, ch: u8) -> bool {
        if self.peek() == Some(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self, depth: usize) -> BimResult<f64> {
        if depth > 64 || self.depth > 256 {
            return Err(BimError::limit_exceeded("Formula nesting limit exceeded"));
        }
        self.depth += 1;
        let mut lhs = self.parse_term(depth + 1)?;
        loop {
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    lhs += self.parse_term(depth + 1)?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    lhs -= self.parse_term(depth + 1)?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_term(&mut self, depth: usize) -> BimResult<f64> {
        let mut lhs = self.parse_pow(depth + 1)?;
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    lhs *= self.parse_pow(depth + 1)?;
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_pow(depth + 1)?;
                    if rhs.abs() < 1e-12 {
                        return Err(BimError::invalid_input("Division by zero in formula"));
                    }
                    lhs /= rhs;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self, depth: usize) -> BimResult<f64> {
        let base = self.parse_primary(depth + 1)?;
        if self.eat(b'^') {
            let exp = self.parse_pow(depth + 1)?;
            Ok(base.powf(exp))
        } else {
            Ok(base)
        }
    }

    fn parse_primary(&mut self, depth: usize) -> BimResult<f64> {
        self.skip_ws();
        if self.eat(b'-') {
            return Ok(-self.parse_primary(depth + 1)?);
        }
        if self.eat(b'(') {
            let v = self.parse_expr(depth + 1)?;
            if !self.eat(b')') {
                return Err(BimError::invalid_input(
                    "Missing closing parenthesis in formula",
                ));
            }
            return Ok(v);
        }
        let start = self.pos;
        if let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'.' {
                while self.pos < self.src.len()
                    && (self.src.as_bytes()[self.pos].is_ascii_digit()
                        || self.src.as_bytes()[self.pos] == b'.')
                {
                    self.pos += 1;
                }
                return self.src[start..self.pos]
                    .parse::<f64>()
                    .map_err(|_| BimError::invalid_input("Invalid number in formula"));
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                while self.pos < self.src.len()
                    && (self.src.as_bytes()[self.pos].is_ascii_alphanumeric()
                        || self.src.as_bytes()[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                let ident = &self.src[start..self.pos];
                if self.eat(b'(') {
                    let mut args = Vec::new();
                    if !self.eat(b')') {
                        loop {
                            args.push(self.parse_cmp(depth + 1)?);
                            if self.eat(b',') {
                                continue;
                            }
                            if !self.eat(b')') {
                                return Err(BimError::invalid_input(
                                    "Expected ',' or ')' in formula function call",
                                ));
                            }
                            break;
                        }
                    }
                    return match ident.to_ascii_lowercase().as_str() {
                        "if" if args.len() == 3 => {
                            Ok(if args[0] != 0.0 { args[1] } else { args[2] })
                        }
                        "min" if !args.is_empty() => {
                            Ok(args.into_iter().fold(f64::INFINITY, f64::min))
                        }
                        "max" if !args.is_empty() => {
                            Ok(args.into_iter().fold(f64::NEG_INFINITY, f64::max))
                        }
                        "abs" if args.len() == 1 => Ok(args[0].abs()),
                        "sqrt" if args.len() == 1 => Ok(args[0].max(0.0).sqrt()),
                        "sin" if args.len() == 1 => Ok(args[0].sin()),
                        "cos" if args.len() == 1 => Ok(args[0].cos()),
                        "tan" if args.len() == 1 => Ok(args[0].tan()),
                        _ => Err(BimError::invalid_input(format!(
                            "Unsupported formula function '{ident}'"
                        ))),
                    };
                }
                return self.params.get(ident).copied().ok_or_else(|| {
                    BimError::invalid_input(format!("Unknown parameter '{ident}' in formula"))
                });
            }
        }
        Err(BimError::invalid_input("Unexpected end of formula"))
    }

    fn parse_cmp(&mut self, depth: usize) -> BimResult<f64> {
        let lhs = self.parse_expr(depth + 1)?;
        self.skip_ws();
        let rest = &self.src[self.pos..];
        if rest.starts_with(">=") {
            self.pos += 2;
            Ok(if lhs >= self.parse_expr(depth + 1)? {
                1.0
            } else {
                0.0
            })
        } else if rest.starts_with("<=") {
            self.pos += 2;
            Ok(if lhs <= self.parse_expr(depth + 1)? {
                1.0
            } else {
                0.0
            })
        } else if rest.starts_with('>') {
            self.pos += 1;
            Ok(if lhs > self.parse_expr(depth + 1)? {
                1.0
            } else {
                0.0
            })
        } else if rest.starts_with('<') {
            self.pos += 1;
            Ok(if lhs < self.parse_expr(depth + 1)? {
                1.0
            } else {
                0.0
            })
        } else if rest.starts_with('=') {
            self.pos += 1;
            Ok(if (lhs - self.parse_expr(depth + 1)?).abs() < 1e-9 {
                1.0
            } else {
                0.0
            })
        } else {
            Ok(lhs)
        }
    }
}
