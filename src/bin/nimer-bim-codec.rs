//! Command-line interface for `nimer-bim-codec`.

use nimer_bim_codec::adapters::{inspect_bim_bytes, read_bim_bytes, CanonicalDocument};
use nimer_bim_codec::diff::schema_diff;
use nimer_bim_codec::export::{to_glb, to_ifc4, to_svg};
use nimer_bim_codec::regen::PatchOp;
use nimer_bim_codec::writer::{patch_bim_bytes, write_bim_bytes, PatchOptions, WriteOptions};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn print_help() {
    println!(
        "nimer-bim-codec {}
Usage:
  nimer-bim-codec inspect <input> [--json]
  nimer-bim-codec read <input> [--out <path>] [--json]
  nimer-bim-codec patch <input> --ops <ops.json> --out <output> [--json] [--note <text>]
  nimer-bim-codec write <canonical.json> --out <output> [--year <YYYY>] [--kind project|family]
  nimer-bim-codec convert <input> --format ifc4|glb|svg --out <output> [--pset-name <name>] [--storey <id>]
  nimer-bim-codec schema-diff <old> <new> [--json]
  nimer-bim-codec validate <input> [--json]
  nimer-bim-codec --help | --version",
        env!("CARGO_PKG_VERSION")
    );
}

fn ext_hint(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "rvt".to_string())
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        print_help();
        return Ok(());
    }
    if has_flag(&args, "--version") || has_flag(&args, "-V") {
        println!("nimer-bim-codec {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "inspect" => {
            let input = rest.first().ok_or("Missing <input> path")?;
            let bytes = fs::read(input).map_err(|e| format!("Read error: {e}"))?;
            let info = inspect_bim_bytes(&bytes, &ext_hint(input)).map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
            println!("{out}");
        }
        "read" => {
            let input = rest.first().ok_or("Missing <input> path")?;
            let bytes = fs::read(input).map_err(|e| format!("Read error: {e}"))?;
            let doc = read_bim_bytes(&bytes, &ext_hint(input)).map_err(|e| e.to_string())?;
            let json = serde_json::to_string(&doc).map_err(|e| e.to_string())?;
            if let Some(out_path) = flag_val(rest, "--out") {
                fs::write(&out_path, json.as_bytes()).map_err(|e| format!("Write error: {e}"))?;
                if has_flag(rest, "--json") {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "out": out_path,
                            "format_year": doc.format_year,
                            "storeys": doc.storeys.len(),
                            "walls": doc.walls.len(),
                            "openings": doc.openings.len(),
                            "fixtures": doc.fixtures.len()
                        })
                    );
                }
            } else {
                println!("{json}");
            }
        }
        "patch" => {
            let input = rest.first().ok_or("Missing <input> path")?;
            let ops_path = flag_val(rest, "--ops").ok_or("Missing --ops <ops.json>")?;
            let out_path = flag_val(rest, "--out").ok_or("Missing --out <output>")?;
            let raw = fs::read(input).map_err(|e| format!("Read input error: {e}"))?;
            let ops_raw =
                fs::read_to_string(&ops_path).map_err(|e| format!("Read ops error: {e}"))?;
            let ops: Vec<PatchOp> =
                serde_json::from_str(&ops_raw).map_err(|e| format!("Invalid ops JSON: {e}"))?;
            let opts = PatchOptions {
                file_ext_hint: Some(ext_hint(input)),
                note: flag_val(rest, "--note"),
                allow_unverified_year: false,
            };
            let result = patch_bim_bytes(&raw, &ops, &opts).map_err(|e| e.to_string())?;
            fs::write(&out_path, &result.bytes).map_err(|e| format!("Write output error: {e}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result.summary).map_err(|e| e.to_string())?
            );
        }
        "write" => {
            let input = rest.first().ok_or("Missing <canonical.json> path")?;
            let out_path = flag_val(rest, "--out").ok_or("Missing --out <output>")?;
            let raw = fs::read_to_string(input).map_err(|e| format!("Read error: {e}"))?;
            let doc: CanonicalDocument =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid canonical JSON: {e}"))?;
            let year = flag_val(rest, "--year")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(2026);
            let file_kind = flag_val(rest, "--kind").unwrap_or_else(|| "project".to_string());
            let bytes = write_bim_bytes(
                &doc,
                &WriteOptions {
                    format_year: year,
                    file_kind,
                    allow_unverified_year: false,
                },
            )
            .map_err(|e| e.to_string())?;
            fs::write(&out_path, &bytes).map_err(|e| format!("Write error: {e}"))?;
            println!(
                "{}",
                serde_json::json!({ "ok": true, "out": out_path, "bytes": bytes.len(), "format_year": year })
            );
        }
        "convert" => {
            let input = rest.first().ok_or("Missing <input> path")?;
            let fmt = flag_val(rest, "--format").ok_or("Missing --format ifc4|glb|svg")?;
            let out_path = flag_val(rest, "--out").ok_or("Missing --out <output>")?;
            let raw = fs::read(input).map_err(|e| format!("Read error: {e}"))?;
            let doc = read_bim_bytes(&raw, &ext_hint(input)).map_err(|e| e.to_string())?;
            let pset = flag_val(rest, "--pset-name");
            let storey = flag_val(rest, "--storey");
            let bytes = match fmt.to_ascii_lowercase().as_str() {
                "ifc" | "ifc4" => to_ifc4(&doc, pset.as_deref()).into_bytes(),
                "glb" => to_glb(&doc).map_err(|e| e.to_string())?,
                "svg" => to_svg(&doc, storey.as_deref()).into_bytes(),
                other => return Err(format!("Unsupported format '{other}'")),
            };
            fs::write(&out_path, &bytes).map_err(|e| format!("Write error: {e}"))?;
            println!(
                "{}",
                serde_json::json!({ "ok": true, "format": fmt, "out": out_path, "bytes": bytes.len() })
            );
        }
        "schema-diff" => {
            if rest.len() < 2 {
                return Err("Usage: schema-diff <old> <new> [--json]".into());
            }
            let old_b = fs::read(&rest[0]).map_err(|e| format!("Read old error: {e}"))?;
            let new_b = fs::read(&rest[1]).map_err(|e| format!("Read new error: {e}"))?;
            let report = schema_diff(&old_b, &new_b).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        "validate" => {
            let input = rest.first().ok_or("Missing <input> path")?;
            let bytes = fs::read(input).map_err(|e| format!("Read error: {e}"))?;
            let info = inspect_bim_bytes(&bytes, &ext_hint(input)).map_err(|e| e.to_string())?;
            let ok = info.elem_record_width > 0;
            println!(
                "{}",
                serde_json::json!({
                    "ok": ok,
                    "container_version": info.container_version,
                    "format_year": info.basic_file_info.format_year,
                    "stream_count": info.stream_paths.len(),
                    "elem_table_count": info.elem_table_count,
                    "verified_write_supported": info.file_report.verified_write_supported
                })
            );
        }
        other => return Err(format!("Unknown subcommand '{other}'")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"ok\":false,\"error\":{}}}", serde_json::json!(msg));
            ExitCode::FAILURE
        }
    }
}
