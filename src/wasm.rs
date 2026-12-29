//! WebAssembly bindings (`--features wasm`).

use crate::adapters::{inspect_bim_bytes, read_bim_bytes};
use crate::diff::schema_diff;
use crate::export::{to_glb, to_ifc4, to_svg};
use crate::regen::PatchOp;
use crate::writer::{patch_bim_bytes, write_bim_bytes, PatchOptions, WriteOptions};
use wasm_bindgen::prelude::*;

fn to_js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

#[wasm_bindgen]
pub fn wasm_inspect_bim(bytes: &[u8], file_ext_hint: &str) -> Result<String, JsValue> {
    let info = inspect_bim_bytes(bytes, file_ext_hint).map_err(to_js_err)?;
    serde_json::to_string(&info).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn wasm_read_bim(bytes: &[u8], file_ext_hint: &str) -> Result<String, JsValue> {
    let doc = read_bim_bytes(bytes, file_ext_hint).map_err(to_js_err)?;
    serde_json::to_string(&doc).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn wasm_patch_bim(bytes: &[u8], ops_json: &str, opts_json: &str) -> Result<Vec<u8>, JsValue> {
    let ops: Vec<PatchOp> = serde_json::from_str(ops_json).map_err(to_js_err)?;
    let opts: PatchOptions = if opts_json.trim().is_empty() {
        PatchOptions::default()
    } else {
        serde_json::from_str(opts_json).map_err(to_js_err)?
    };
    let out = patch_bim_bytes(bytes, &ops, &opts).map_err(to_js_err)?;
    Ok(out.bytes)
}

#[wasm_bindgen]
pub fn wasm_write_bim(canonical_json: &str, opts_json: &str) -> Result<Vec<u8>, JsValue> {
    let doc = serde_json::from_str(canonical_json).map_err(to_js_err)?;
    let opts: WriteOptions = if opts_json.trim().is_empty() {
        WriteOptions::default()
    } else {
        serde_json::from_str(opts_json).map_err(to_js_err)?
    };
    write_bim_bytes(&doc, &opts).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn wasm_convert_bim(
    bytes: &[u8],
    file_ext_hint: &str,
    target_format: &str,
    pset_name: &str,
) -> Result<Vec<u8>, JsValue> {
    let doc = read_bim_bytes(bytes, file_ext_hint).map_err(to_js_err)?;
    let pset = if pset_name.trim().is_empty() {
        None
    } else {
        Some(pset_name)
    };
    match target_format.to_ascii_lowercase().as_str() {
        "ifc" | "ifc4" => Ok(to_ifc4(&doc, pset).into_bytes()),
        "glb" => to_glb(&doc).map_err(to_js_err),
        "svg" => Ok(to_svg(&doc, None).into_bytes()),
        other => Err(to_js_err(format!("Unsupported target format '{other}'"))),
    }
}

#[wasm_bindgen]
pub fn wasm_schema_diff(old_bytes: &[u8], new_bytes: &[u8]) -> Result<String, JsValue> {
    let report = schema_diff(old_bytes, new_bytes).map_err(to_js_err)?;
    serde_json::to_string(&report).map_err(to_js_err)
}
