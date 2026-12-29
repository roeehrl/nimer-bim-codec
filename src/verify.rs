//! Mandatory in-process read-back verifier for emitted `.rvt` / `.rfa` containers.

use crate::cfbf::CfbfDocument;
use crate::db::{decode_elem_table, decode_partition_payload};
use crate::dual_store::{sha256_hex, DualStore};
use crate::error::{BimError, BimResult};
use crate::metadata::{check_not_encrypted, parse_basic_file_info};
use crate::paging::decode_auto;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub verification_passed: bool,
    pub cfbf_ok: bool,
    pub untouched_streams_verified: usize,
    pub paged_streams_verified: usize,
    pub elem_table_entries: usize,
    pub missing_expected_ids: Vec<String>,
    pub lingering_deleted_ids: Vec<String>,
    pub failures: Vec<String>,
}

/// Re-parse `emitted_bytes` and assert structural integrity, CRC-32 checksums,
/// bit-identity of all untouched streams, and element presence/absence invariants.
pub fn verify_patched_container(
    emitted_bytes: &[u8],
    dual: &DualStore,
    expected_present_ids: &[String],
    expected_deleted_ids: &[String],
) -> BimResult<VerificationReport> {
    let mut failures = Vec::new();
    let cfbf = CfbfDocument::parse(emitted_bytes)?;
    check_not_encrypted(&cfbf)?;

    // 1. Verify untouched stream bit-identity via SHA-256.
    let expected_hashes = dual.untouched_hashes();
    let mut untouched_streams_verified = 0usize;
    for (path, want_hash) in &expected_hashes {
        match cfbf.get_stream(path) {
            None => failures.push(format!("Untouched stream '{path}' missing after write")),
            Some(bytes) => {
                let got_hash = sha256_hex(bytes);
                if &got_hash != want_hash {
                    failures.push(format!(
                        "Untouched stream '{path}' checksum changed ({want_hash} -> {got_hash})"
                    ));
                } else {
                    untouched_streams_verified += 1;
                }
            }
        }
    }

    // 2. Verify BasicFileInfo & ElemTable decoding.
    let info = cfbf
        .get_stream_case_insensitive("BasicFileInfo")
        .map(|(_, b)| parse_basic_file_info(b, "rvt"))
        .unwrap_or_default();

    let elem_table_entries = match cfbf.get_stream_case_insensitive("Global/ElemTable") {
        Some((_, raw)) => match decode_elem_table(raw, info.format_year) {
            Ok((_w, _b64, entries)) => entries.len(),
            Err(e) => {
                failures.push(format!("ElemTable decode failed: {e}"));
                0
            }
        },
        None => 0,
    };

    // 3. Verify every framed/paged stream CRC-32 and collect present element IDs.
    let mut paged_streams_verified = 0usize;
    let mut present_ids = BTreeSet::new();
    for path in cfbf.stream_paths() {
        if path.starts_with("Partitions/") || path.starts_with("Global/") {
            if let Some(raw) = cfbf.get_stream(path) {
                if raw.starts_with(b"NPGE") {
                    match decode_auto(raw) {
                        Ok(_) => paged_streams_verified += 1,
                        Err(e) => failures.push(format!("Stream '{path}' CRC/inflate failed: {e}")),
                    }
                }
                if path.starts_with("Partitions/") {
                    if let Some(payload) = decode_partition_payload(raw) {
                        for el in payload.elements {
                            present_ids.insert(el.id);
                        }
                    }
                }
            }
        }
    }

    // 4. Check expected present/deleted element invariants when supplied.
    let mut missing_expected_ids = Vec::new();
    if !expected_present_ids.is_empty() {
        for id in expected_present_ids {
            if !present_ids.contains(id) {
                missing_expected_ids.push(id.clone());
            }
        }
        if !missing_expected_ids.is_empty() {
            failures.push(format!(
                "Missing expected element(s) after write: {}",
                missing_expected_ids.join(", ")
            ));
        }
    }

    let mut lingering_deleted_ids = Vec::new();
    for id in expected_deleted_ids {
        if present_ids.contains(id) {
            lingering_deleted_ids.push(id.clone());
        }
    }
    if !lingering_deleted_ids.is_empty() {
        failures.push(format!(
            "Deleted element(s) still present after write: {}",
            lingering_deleted_ids.join(", ")
        ));
    }

    let passed = failures.is_empty();
    let report = VerificationReport {
        verification_passed: passed,
        cfbf_ok: true,
        untouched_streams_verified,
        paged_streams_verified,
        elem_table_entries,
        missing_expected_ids,
        lingering_deleted_ids,
        failures,
    };

    if !passed {
        return Err(BimError::verification_failed(report.failures.join("; ")));
    }
    Ok(report)
}
