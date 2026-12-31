//! Paged GZIP / zlib / raw-deflate stream codec with trailing CRC-32 verification.
//!
//! Handles:
//! - Framed paged containers (`NPGE` v1 framing: fixed page slices up to 65,249 bytes with
//!   trailing little-endian CRC-32 checksums),
//! - Multi-member raw-DEFLATE streams wrapped in 10-byte GZIP headers (`1F 8B 08`) with
//!   custom inter-member trailers/spacers (preserving untouched members bit-identically on
//!   surgical rewrite), and
//! - Direct GZIP (`1F 8B`), zlib (`78 01` / `78 9C` / `78 DA`), and uncompressed raw streams.

use crate::error::{BimError, BimResult};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;
use std::io::{Read, Write};

pub const DEFAULT_PAGE_SIZE: usize = 65_249;
/// Fixed page stride in multi-page `[MS-CFB]` container streams (`64,896` payload + `353` trailer).
pub const CFB_PAGE_STRIDE: usize = 65_249;
pub const CFB_PAGE_PAYLOAD: usize = 64_896;
pub const CFB_PAGE_TRAILER: usize = 353;
pub const MAX_INFLATED_BYTES: usize = 768 * 1024 * 1024;
const PAGED_MAGIC: &[u8; 4] = b"NPGE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEncoding {
    Raw,
    Zlib,
    Gzip,
    PagedGzip,
    MultiMemberDeflate,
}

/// Byte span of a single compressed member inside a multi-member `1F 8B 08` raw-DEFLATE stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeflateMemberSpan {
    /// Offset of `1F 8B 08` header in original raw stream.
    pub raw_start: usize,
    /// Offset immediately after the raw DEFLATE bitstream (before any custom trailer).
    pub raw_deflate_end: usize,
    /// Offset immediately before the next member (or end of raw stream).
    pub raw_end: usize,
    /// Original 10+ byte GZIP header bytes (preserved verbatim when re-encoding).
    pub header_len: usize,
    /// Start offset in concatenated inflated output.
    pub inflated_start: usize,
    /// End offset in concatenated inflated output.
    pub inflated_end: usize,
    /// True when the raw DEFLATE member terminated at a clean EOF marker.
    pub complete_eof: bool,
}

/// Decoded multi-member raw-DEFLATE stream retaining exact original member boundaries so
/// untouched compressed blocks can be copied bit-for-bit during surgical patching.
#[derive(Debug, Clone)]
pub struct PagedDeflateStream {
    pub prefix_len: usize,
    pub members: Vec<DeflateMemberSpan>,
    pub inflated: Vec<u8>,
    /// Unpaged raw stream bytes when `65,249`-byte (`64,896 + 353`) page trailers were stripped.
    pub unpaged_raw: Option<Vec<u8>>,
    /// Original `353`-byte page trailers preserved verbatim for round-trip re-framing.
    pub cfb_page_trailers: Vec<[u8; CFB_PAGE_TRAILER]>,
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

/// Parse the byte length of a GZIP (`1F 8B 08`) member header starting at `raw[pos..]`.
pub fn gzip_header_len(raw: &[u8], pos: usize) -> Option<usize> {
    if pos + 10 > raw.len() || raw[pos] != 0x1F || raw[pos + 1] != 0x8B || raw[pos + 2] != 0x08 {
        return None;
    }
    let flg = raw[pos + 3];
    if (flg & 0xE0) != 0 {
        return None;
    }
    let mut p = pos + 10;
    if (flg & 0x04) != 0 {
        if p + 2 > raw.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([raw[p], raw[p + 1]]) as usize;
        p = p.checked_add(2 + xlen)?;
    }
    if (flg & 0x08) != 0 {
        let end = raw.get(p..)?.iter().position(|&b| b == 0)?;
        p += end + 1;
    }
    if (flg & 0x10) != 0 {
        let end = raw.get(p..)?.iter().position(|&b| b == 0)?;
        p += end + 1;
    }
    if (flg & 0x02) != 0 {
        p = p.checked_add(2)?;
    }
    if p <= raw.len() {
        Some(p - pos)
    } else {
        None
    }
}

fn gzip_member_valid_crc(buf: &[u8], idx: usize) -> Option<(usize, usize)> {
    let hlen = gzip_header_len(buf, idx)?;
    let body_start = idx + hlen;
    let mut dec = DeflateDecoder::new(&buf[body_start..]);
    let mut chunk = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut complete_eof = false;
    while chunk.len() < MAX_INFLATED_BYTES {
        match dec.read(&mut tmp) {
            Ok(0) => {
                complete_eof = true;
                break;
            }
            Ok(n) => chunk.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    }
    if !complete_eof || chunk.is_empty() {
        return None;
    }
    let deflate_end = body_start + dec.total_in() as usize;
    if deflate_end + 8 > buf.len() {
        return None;
    }
    let file_crc = u32::from_le_bytes([
        buf[deflate_end],
        buf[deflate_end + 1],
        buf[deflate_end + 2],
        buf[deflate_end + 3],
    ]);
    let file_isize = u32::from_le_bytes([
        buf[deflate_end + 4],
        buf[deflate_end + 5],
        buf[deflate_end + 6],
        buf[deflate_end + 7],
    ]);
    if crc32_ieee(&chunk) == file_crc && (chunk.len() as u32) == file_isize {
        Some((deflate_end + 8, chunk.len()))
    } else {
        None
    }
}

/// Strip fixed `353`-byte trailers embedded every `65,249` bytes (`64,896` payload + `353` trailer)
/// when a `[MS-CFB]` stream uses paged framing. Returns `Some((unpaged, trailers))` only when a
/// member crossing a page boundary passes GZIP CRC-32 + ISIZE in `unpaged` while failing in `raw`.
pub fn detect_and_unpage_cfb_stream(raw: &[u8]) -> Option<(Vec<u8>, Vec<[u8; CFB_PAGE_TRAILER]>)> {
    if raw.len() < CFB_PAGE_STRIDE || raw.starts_with(PAGED_MAGIC) {
        return None;
    }
    let page_count = raw.len() / CFB_PAGE_STRIDE;
    let rem = raw.len() - page_count * CFB_PAGE_STRIDE;
    let mut unpaged = Vec::with_capacity(page_count * CFB_PAGE_PAYLOAD + rem);
    let mut trailers = Vec::with_capacity(page_count);
    for k in 0..page_count {
        let base = k * CFB_PAGE_STRIDE;
        unpaged.extend_from_slice(&raw[base..base + CFB_PAGE_PAYLOAD]);
        let mut tr = [0u8; CFB_PAGE_TRAILER];
        tr.copy_from_slice(&raw[base + CFB_PAGE_PAYLOAD..base + CFB_PAGE_STRIDE]);
        trailers.push(tr);
    }
    if rem > 0 {
        unpaged.extend_from_slice(&raw[page_count * CFB_PAGE_STRIDE..]);
    }

    // Find a `1F 8B 08` member in `unpaged` that spans across a `64,896`-byte page boundary.
    let mut pos = 0usize;
    let scan_limit = unpaged.len().saturating_sub(18);
    while pos <= scan_limit {
        let Some(rel) = unpaged[pos..unpaged.len()]
            .windows(3)
            .position(|w| w == [0x1F, 0x8B, 0x08])
        else {
            break;
        };
        let idx = pos + rel;
        if let Some((end, _)) = gzip_member_valid_crc(&unpaged, idx) {
            let start_page = idx / CFB_PAGE_PAYLOAD;
            let end_page = end.saturating_sub(1) / CFB_PAGE_PAYLOAD;
            if end_page > start_page {
                let raw_idx = idx + start_page * CFB_PAGE_TRAILER;
                if gzip_member_valid_crc(raw, raw_idx).is_none() {
                    return Some((unpaged, trailers));
                }
                // If `raw` already has a valid CRC-32 crossing the page boundary, it is unpaged.
                return None;
            }
            pos = end;
        } else {
            pos = idx + 1;
        }
    }
    None
}

/// Decode a multi-member `1F 8B 08` raw-DEFLATE stream (with arbitrary leading prefix and
/// non-standard inter-member trailers/spacers). Transparently strips `65,249`-byte
/// (`64,896 + 353`) `[MS-CFB]` page trailers when detected via CRC-32 verification.
/// Stops cleanly at `max_inflated` bytes so huge containers stay bounded in memory.
pub fn decode_multi_member_deflate(raw: &[u8], max_inflated: usize) -> Option<PagedDeflateStream> {
    let cap = max_inflated.min(MAX_INFLATED_BYTES);
    if let Some((unpaged, trailers)) = detect_and_unpage_cfb_stream(raw) {
        let mut stream = decode_multi_member_deflate_inner(&unpaged, cap, false)
            .or_else(|| decode_multi_member_deflate_inner(&unpaged, cap, true))?;
        stream.unpaged_raw = Some(unpaged);
        stream.cfb_page_trailers = trailers;
        return Some(stream);
    }
    // Strict pass first so inter-member trailers containing accidental 1F 8B 08 bytes never inject
    // partial garbage chunks into modern multi-member streams (preserving clean EOF + patchability).
    if let Some(strict) = decode_multi_member_deflate_inner(raw, cap, false) {
        return Some(strict);
    }
    // Fallback for legacy 2008-2011 paged streams whose final member terminates at a page trailer.
    decode_multi_member_deflate_inner(raw, cap, true)
}

fn decode_multi_member_deflate_inner(
    raw: &[u8],
    cap: usize,
    allow_partial: bool,
) -> Option<PagedDeflateStream> {
    let mut pos = 0usize;
    let mut prefix_len: Option<usize> = None;
    let mut members: Vec<DeflateMemberSpan> = Vec::new();
    let mut inflated = Vec::new();

    // Only treat the stream as a multi-member deflate stream if the first valid header sits
    // inside the leading 256 bytes (covers 0B, 8B, and 44B stream prefixes).
    let scan_limit = raw.len().min(256);
    while pos + 10 <= raw.len() && inflated.len() < cap {
        let search_end = if prefix_len.is_none() {
            scan_limit
        } else {
            raw.len()
        };
        let Some(rel) = raw[pos..search_end]
            .windows(3)
            .position(|w| w == [0x1F, 0x8B, 0x08])
        else {
            break;
        };
        let idx = pos + rel;
        let Some(hlen) = gzip_header_len(raw, idx) else {
            pos = idx + 1;
            continue;
        };
        let body_start = idx + hlen;
        let mut dec = DeflateDecoder::new(&raw[body_start..]);
        let remaining = cap - inflated.len();
        let mut chunk = Vec::new();
        let mut buf = [0u8; 8192];
        let mut complete_eof = false;
        while chunk.len() < remaining {
            let max_read = buf.len().min(remaining - chunk.len());
            match dec.read(&mut buf[..max_read]) {
                Ok(0) => {
                    complete_eof = true;
                    break;
                }
                Ok(n) => chunk.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        let consumed = dec.total_in() as usize;
        let accept = if complete_eof {
            !chunk.is_empty() && consumed > 0
        } else {
            allow_partial && raw[idx + 3] == 0x00 && chunk.len() >= 64 && consumed > 0
        };
        if accept {
            if prefix_len.is_none() {
                prefix_len = Some(idx);
            } else if let Some(prev) = members.last_mut() {
                prev.raw_end = idx;
            }
            let inf_start = inflated.len();
            inflated.extend_from_slice(&chunk);
            let inf_end = inflated.len();
            let deflate_end = (body_start + consumed).min(raw.len());
            members.push(DeflateMemberSpan {
                raw_start: idx,
                raw_deflate_end: deflate_end,
                raw_end: raw.len(),
                header_len: hlen,
                inflated_start: inf_start,
                inflated_end: inf_end,
                complete_eof,
            });
            pos = deflate_end.max(idx + 1);
        } else {
            pos = idx + 1;
        }
    }

    let prefix_len = prefix_len?;
    if members.is_empty() {
        return None;
    }
    Some(PagedDeflateStream {
        prefix_len,
        members,
        inflated,
        unpaged_raw: None,
        cfb_page_trailers: Vec::new(),
    })
}

/// Re-encode a multi-member `1F 8B 08` raw-DEFLATE stream after applying sorted,
/// non-overlapping byte-range edits `(start, end, replacement)` in inflated space.
///
/// Untouched members are copied **bit-for-bit** from the unpaged source stream, preserving
/// both their exact compressed bitstreams and any original inter-member trailers/spacers.
/// When the input stream was `65,249`-byte (`64,896 + 353`) paged, the output is re-framed
/// back into `64,896`-byte payload slices with `353`-byte trailers.
pub fn reencode_multi_member_deflate(
    orig: &PagedDeflateStream,
    orig_raw: &[u8],
    edits: &[(usize, usize, Vec<u8>)],
) -> BimResult<Vec<u8>> {
    if edits.is_empty() {
        return Ok(orig_raw.to_vec());
    }
    let src_raw = orig.unpaged_raw.as_deref().unwrap_or(orig_raw);
    let mut sorted = edits.to_vec();
    sorted.sort_by_key(|(s, e, _)| (*s, *e));

    let mut out = Vec::with_capacity(src_raw.len() + 256);
    out.extend_from_slice(&src_raw[..orig.prefix_len]);

    let mut edit_idx = 0usize;
    for m in &orig.members {
        let mut overlapping = Vec::new();
        while edit_idx < sorted.len() && sorted[edit_idx].1 <= m.inflated_start {
            edit_idx += 1;
        }
        let mut j = edit_idx;
        while j < sorted.len() && sorted[j].0 < m.inflated_end {
            overlapping.push(&sorted[j]);
            j += 1;
        }
        if overlapping.is_empty() {
            out.extend_from_slice(&src_raw[m.raw_start..m.raw_end]);
            continue;
        }
        if !m.complete_eof {
            return Err(BimError::corrupt_stream(
                "cannot surgically re-encode partial legacy page stream",
            ));
        }

        // Apply edits clipped to this member's inflated window.
        let mut patched = Vec::with_capacity(m.inflated_end - m.inflated_start + 64);
        let mut cursor = m.inflated_start;
        for (es, ee, repl) in overlapping {
            let cs = (*es).max(m.inflated_start).min(m.inflated_end);
            let ce = (*ee).max(cs).min(m.inflated_end);
            if cs > cursor {
                patched.extend_from_slice(&orig.inflated[cursor..cs]);
            }
            if *es >= m.inflated_start && *es < m.inflated_end {
                patched.extend_from_slice(repl);
            }
            cursor = ce;
        }
        if cursor < m.inflated_end {
            patched.extend_from_slice(&orig.inflated[cursor..m.inflated_end]);
        }

        // Preserve original GZIP header bytes and trailer spacer bytes; re-compress raw DEFLATE.
        let header = &src_raw[m.raw_start..m.raw_start + m.header_len];
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&patched)
            .map_err(|e| BimError::corrupt_stream(format!("deflate encode error: {e}")))?;
        let comp = enc
            .finish()
            .map_err(|e| BimError::corrupt_stream(format!("deflate finish error: {e}")))?;
        out.extend_from_slice(header);
        out.extend_from_slice(&comp);

        let trailer_len = m.raw_end.saturating_sub(m.raw_deflate_end);
        if trailer_len == 8 {
            // Standard GZIP trailer: CRC-32 + ISIZE (mod 2^32)
            let crc = crc32_ieee(&patched);
            let isize_le = (patched.len() as u32).to_le_bytes();
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&isize_le);
        } else if trailer_len > 0 {
            // Preserve custom inter-member spacer bytes; update leading 8-byte trailer when present.
            if trailer_len >= 8 {
                let crc = crc32_ieee(&patched);
                let isize_le = (patched.len() as u32).to_le_bytes();
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&isize_le);
                out.extend_from_slice(&src_raw[m.raw_deflate_end + 8..m.raw_end]);
            } else {
                out.extend_from_slice(&src_raw[m.raw_deflate_end..m.raw_end]);
            }
        }
    }

    if orig.unpaged_raw.is_some() {
        let mut framed =
            Vec::with_capacity(out.len() + (out.len() / CFB_PAGE_PAYLOAD + 1) * CFB_PAGE_TRAILER);
        let full_pages = out.len() / CFB_PAGE_PAYLOAD;
        let last_tr = orig
            .cfb_page_trailers
            .last()
            .copied()
            .unwrap_or([0u8; CFB_PAGE_TRAILER]);
        for k in 0..full_pages {
            let start = k * CFB_PAGE_PAYLOAD;
            framed.extend_from_slice(&out[start..start + CFB_PAGE_PAYLOAD]);
            let tr = orig.cfb_page_trailers.get(k).copied().unwrap_or(last_tr);
            framed.extend_from_slice(&tr);
        }
        let tail_start = full_pages * CFB_PAGE_PAYLOAD;
        if tail_start < out.len() {
            framed.extend_from_slice(&out[tail_start..]);
        }
        return Ok(framed);
    }

    Ok(out)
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

/// Auto-detect and decompress a stream (`NPGE` paged, GZIP, multi-member raw DEFLATE, zlib, or raw).
pub fn decode_auto(bytes: &[u8]) -> BimResult<(StreamEncoding, Vec<u8>)> {
    if bytes.len() >= 22 && &bytes[..4] == PAGED_MAGIC {
        return Ok((StreamEncoding::PagedGzip, decode_paged(bytes)?));
    }
    if bytes.len() >= 10 && bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 0x08 {
        if let Ok(v) = inflate_gzip(bytes) {
            return Ok((StreamEncoding::Gzip, v));
        }
    }
    if let Some(stream) = decode_multi_member_deflate(bytes, MAX_INFLATED_BYTES) {
        return Ok((StreamEncoding::MultiMemberDeflate, stream.inflated));
    }
    if bytes.len() >= 2 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5E | 0x9C | 0xDA) {
        if let Ok(v) = inflate_zlib(bytes) {
            return Ok((StreamEncoding::Zlib, v));
        }
    }
    Ok((StreamEncoding::Raw, bytes.to_vec()))
}

/// Scan an arbitrary binary stream and inflate any embedded GZIP/raw-DEFLATE or zlib chunks
/// while preserving bounded memory.
pub fn inflate_embedded_chunks(bytes: &[u8], max_chunks: usize) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total_bytes = 0usize;
    let mut i = 0usize;
    while i + 10 < bytes.len() && chunks.len() < max_chunks && total_bytes < MAX_INFLATED_BYTES / 4
    {
        if bytes[i] == 0x1F && bytes[i + 1] == 0x8B && bytes[i + 2] == 0x08 {
            if let Some(hlen) = gzip_header_len(bytes, i) {
                let mut dec = DeflateDecoder::new(&bytes[i + hlen..]);
                let mut buf = Vec::new();
                let take = (MAX_INFLATED_BYTES / 8).min(8 * 1024 * 1024) as u64;
                if dec.by_ref().take(take).read_to_end(&mut buf).is_ok() && buf.len() >= 8 {
                    let consumed = hlen + dec.total_in() as usize;
                    total_bytes += buf.len();
                    chunks.push(buf);
                    i += consumed.max(10);
                    continue;
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpage_and_reencode_cfb_65249_stream_roundtrip() {
        // Synthesize incompressible-ish bytes so compressed payload spans > 2 pages (> 130 KB).
        let mut payload = vec![0u8; 220_000];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in &mut payload {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&payload).unwrap();
        let gz = gz_enc.finish().unwrap();
        assert!(gz.len() > CFB_PAGE_PAYLOAD * 2);

        let mut unpaged_stream = Vec::with_capacity(8 + gz.len());
        unpaged_stream.extend_from_slice(&[0u8; 8]);
        unpaged_stream.extend_from_slice(&gz);

        // Unpaged stream must NOT trigger false unpaging.
        assert!(detect_and_unpage_cfb_stream(&unpaged_stream).is_none());

        // Wrap into fixed 65,249-byte pages (64,896 payload + 353 trailer).
        let mut paged = Vec::new();
        let full_pages = unpaged_stream.len() / CFB_PAGE_PAYLOAD;
        for k in 0..full_pages {
            let s = k * CFB_PAGE_PAYLOAD;
            paged.extend_from_slice(&unpaged_stream[s..s + CFB_PAGE_PAYLOAD]);
            paged.extend_from_slice(&vec![(0xA0u8).wrapping_add(k as u8); CFB_PAGE_TRAILER]);
        }
        paged.extend_from_slice(&unpaged_stream[full_pages * CFB_PAGE_PAYLOAD..]);

        let decoded = decode_multi_member_deflate(&paged, MAX_INFLATED_BYTES).unwrap();
        assert!(decoded.unpaged_raw.is_some());
        assert_eq!(decoded.cfb_page_trailers.len(), full_pages);
        assert_eq!(decoded.inflated, payload);

        // Patch bytes crossing the first page's inflated area and verify round-trip re-decode.
        let edits = vec![(16, 20, b"TEST".to_vec())];
        let reencoded = reencode_multi_member_deflate(&decoded, &paged, &edits).unwrap();
        let redecoded = decode_multi_member_deflate(&reencoded, MAX_INFLATED_BYTES).unwrap();
        let mut expected = payload;
        expected[16..20].copy_from_slice(b"TEST");
        assert_eq!(redecoded.inflated, expected);
    }
}
