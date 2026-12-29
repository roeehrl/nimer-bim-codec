//! Dual-byte retention store for bit-identical preservation of untouched streams & records.

use crate::cfbf::CfbfDocument;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct RetainedStream {
    pub path: String,
    pub original_bytes: Vec<u8>,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Default)]
pub struct DualStore {
    pub streams: BTreeMap<String, RetainedStream>,
    pub dirty_paths: BTreeSet<String>,
}

impl DualStore {
    pub fn from_cfbf(cfbf: &CfbfDocument) -> Self {
        let mut streams = BTreeMap::new();
        for path in cfbf.stream_paths() {
            if let Some(bytes) = cfbf.get_stream(path) {
                streams.insert(
                    path.to_string(),
                    RetainedStream {
                        path: path.to_string(),
                        sha256_hex: sha256_hex(bytes),
                        original_bytes: bytes.to_vec(),
                    },
                );
            }
        }
        Self {
            streams,
            dirty_paths: BTreeSet::new(),
        }
    }

    pub fn mark_dirty(&mut self, path: &str) {
        self.dirty_paths.insert(path.to_string());
    }

    pub fn is_dirty(&self, path: &str) -> bool {
        self.dirty_paths.contains(path)
    }

    pub fn untouched_hashes(&self) -> BTreeMap<String, String> {
        self.streams
            .iter()
            .filter(|(k, _)| !self.dirty_paths.contains(*k))
            .map(|(k, v)| (k.clone(), v.sha256_hex.clone()))
            .collect()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
