//! Paged GZIP / zlib / raw-deflate stream codec with trailing CRC-32 verification.
//!
//! Handles both:
//! - Framed paged containers (`NBIM` v1 framing: fixed page slices up to 65,249 bytes with
//!   trailing little-endian CRC-32 checksums and compression flags), and
//! - Direct GZIP (`1F 8B`), zlib (`78 01` / `78 9C` / `78 DA`), and uncompressed raw streams
//!   encountered inside `.rvt` / `.rfa` CFBF entries.

use crate::error::{BimError, BimResult};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use std::io::{Read, Write};

pub const DEFAULT_PAGE_SIZE: usize = 65_249;
pub const MAX_INFLATED_BYTES: usize = 256 * 1024 * 1024;
const PAGED_MAGIC: &[u8; 4] = b"NPGE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEncoding {
    Raw,
    Zlib,
    Gzip,
    PagedGzip,
}

/// Deterministic IEEE CRC-32 used for paged-stream framing checksums.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encode `payload` using fixed-size compressed pages (<= 65,249 bytes each) with CRC-32 trailers.
pub fn encode_paged(payload: &[u8]) -> BimResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(PAGED_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes()); // framing version
    out.extend_from_slice(&(DEFAULT_PAGE_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());

    let page_count = if payload.is_empty() {
        0u32
    } else {
        payload.len().div_ceil(DEFAULT_PAGE_SIZE) as u32
    };
    out.extend_from_slice(&page_count.to_le_bytes());

    for chunk in payload.chunks(DEFAULT_PAGE_SIZE) {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(chunk)
            .map_err(|e| BimError::corrupt_stream(format!("gzip encode error: {e}")))?;
        let comp = enc
            .finish()
            .map_err(|e| BimError::corrupt_stream(format!("gzip finish error: {e}")))?;
        let crc = crc32_ieee(chunk);
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(&comp);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    Ok(out)
}

/// Decode a framed paged stream back into its inflated bytes, checking every page CRC-32.
pub fn decode_paged(bytes: &[u8]) -> BimResult<Vec<u8>> {
    if bytes.len() < 22 || &bytes[..4] != PAGED_MAGIC {
        return Err(BimError::corrupt_stream("Invalid paged stream magic"));
    }
    let _ver = u16::from_le_bytes([bytes[4], bytes[5]]);
    let _page_sz = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let total_len = u64::from_le_bytes([
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
    ]) as usize;
    let page_count = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
    if total_len > MAX_INFLATED_BYTES {
        return Err(BimError::limit_exceeded(
            "Paged stream inflated size exceeds cap",
        ));
    }
    let mut out = Vec::with_capacity(total_len.min(1024 * 1024));
    let mut cursor = 22usize;
    for idx in 0..page_count {
        if cursor + 8 > bytes.len() {
            return Err(BimError::corrupt_stream(format!(
                "Truncated header for page {idx}"
            )));
        }
        let comp_len = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        let raw_len = u32::from_le_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        cursor += 8;
        if cursor + comp_len + 4 > bytes.len() {
            return Err(BimError::corrupt_stream(format!(
                "Truncated body/checksum for page {idx}"
            )));
        }
        let comp = &bytes[cursor..cursor + comp_len];
        cursor += comp_len;
        let expected_crc = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        cursor += 4;

        let mut page_out = Vec::with_capacity(raw_len.min(DEFAULT_PAGE_SIZE * 2));
        GzDecoder::new(comp)
            .take((MAX_INFLATED_BYTES - out.len() + 1) as u64)
            .read_to_end(&mut page_out)
            .map_err(|e| BimError::corrupt_stream(format!("gzip decode error page {idx}: {e}")))?;
        if page_out.len() != raw_len {
            return Err(BimError::corrupt_stream(format!(
                "Page {idx} length mismatch: expected {raw_len}, got {}",
                page_out.len()
            )));
        }
        let actual_crc = crc32_ieee(&page_out);
        if actual_crc != expected_crc {
            return Err(BimError::corrupt_stream(format!(
                "Page {idx} CRC-32 mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
            )));
        }
        out.extend_from_slice(&page_out);
    }
    if out.len() != total_len {
        return Err(BimError::corrupt_stream(format!(
            "Paged stream total length mismatch: expected {total_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Auto-detect and decompress a stream (framed paged, gzip, zlib, or raw fallback).
pub fn decode_auto(bytes: &[u8]) -> BimResult<(StreamEncoding, Vec<u8>)> {
    if bytes.len() >= 22 && &bytes[..4] == PAGED_MAGIC {
        return Ok((StreamEncoding::PagedGzip, decode_paged(bytes)?));
    }
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        if let Ok(v) = inflate_gzip(bytes) {
            return Ok((StreamEncoding::Gzip, v));
        }
    }
    if bytes.len() >= 2 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5E | 0x9C | 0xDA) {
        if let Ok(v) = inflate_zlib(bytes) {
            return Ok((StreamEncoding::Zlib, v));
        }
    }
    Ok((StreamEncoding::Raw, bytes.to_vec()))
}

/// Scan an arbitrary binary stream (such as a third-party `Partitions/*` or `Formats/Latest`
/// stream) and inflate any embedded GZIP or zlib chunks while preserving bounded memory.
pub fn inflate_embedded_chunks(bytes: &[u8], max_chunks: usize) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total_bytes = 0usize;
    let mut i = 0usize;
    while i + 10 < bytes.len() && chunks.len() < max_chunks && total_bytes < MAX_INFLATED_BYTES / 4
    {
        // GZIP signature: 1F 8B 08
        if bytes[i] == 0x1F && bytes[i + 1] == 0x8B && bytes[i + 2] == 0x08 {
            let mut dec = GzDecoder::new(&bytes[i..]);
            let mut buf = Vec::new();
            let take = (MAX_INFLATED_BYTES / 8).min(8 * 1024 * 1024) as u64;
            if dec.by_ref().take(take).read_to_end(&mut buf).is_ok() && buf.len() >= 8 {
                let consumed = (bytes.len() - i).saturating_sub(dec.into_inner().len());
                total_bytes += buf.len();
                chunks.push(buf);
                i += consumed.max(10);
                continue;
            }
        }
        // zlib header: 78 9C / 78 DA / 78 01
        if bytes[i] == 0x78 && matches!(bytes[i + 1], 0x01 | 0x9C | 0xDA) {
            let mut dec = ZlibDecoder::new(&bytes[i..]);
            let mut buf = Vec::new();
            let take = (MAX_INFLATED_BYTES / 8).min(8 * 1024 * 1024) as u64;
            if dec.by_ref().take(take).read_to_end(&mut buf).is_ok() && buf.len() >= 16 {
                let consumed = dec.total_in() as usize;
                total_bytes += buf.len();
                chunks.push(buf);
                i += consumed.max(8);
                continue;
            }
        }
        i += 1;
    }
    chunks
}

pub fn encode_zlib(payload: &[u8]) -> BimResult<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)
        .map_err(|e| BimError::corrupt_stream(format!("zlib encode error: {e}")))?;
    enc.finish()
        .map_err(|e| BimError::corrupt_stream(format!("zlib finish error: {e}")))
}

pub fn inflate_zlib(bytes: &[u8]) -> BimResult<Vec<u8>> {
    let mut out = Vec::new();
    ZlibDecoder::new(bytes)
        .take((MAX_INFLATED_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| BimError::corrupt_stream(format!("zlib decode error: {e}")))?;
    if out.len() > MAX_INFLATED_BYTES {
        return Err(BimError::limit_exceeded(
            "Inflated zlib payload exceeded cap",
        ));
    }
    Ok(out)
}

pub fn inflate_gzip(bytes: &[u8]) -> BimResult<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(bytes)
        .take((MAX_INFLATED_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| BimError::corrupt_stream(format!("gzip decode error: {e}")))?;
    if out.len() > MAX_INFLATED_BYTES {
        return Err(BimError::limit_exceeded(
            "Inflated gzip payload exceeded cap",
        ));
    }
    Ok(out)
}

pub fn inflate_raw_deflate(bytes: &[u8]) -> BimResult<Vec<u8>> {
    let mut out = Vec::new();
    DeflateDecoder::new(bytes)
        .take((MAX_INFLATED_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| BimError::corrupt_stream(format!("deflate decode error: {e}")))?;
    if out.len() > MAX_INFLATED_BYTES {
        return Err(BimError::limit_exceeded(
            "Inflated deflate payload exceeded cap",
        ));
    }
    Ok(out)
}
