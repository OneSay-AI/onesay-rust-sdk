//! Pure Rust standard-library cryptographic, encoding, zeroization, and UTC timestamp utilities.
//!
//! Zero external crate dependencies and zero `unsafe` code:
//! - RFC 6234 SHA-256
//! - RFC 2104 HMAC-SHA256
//! - RFC 5869 HKDF-SHA256
//! - Constant-time byte comparison
//! - RFC 4648 Base64 standard & URL-safe encoding/decoding
//! - In-memory buffer zeroization with compiler fence
//! - Pure-std RFC 3339 & RFC 9110 IMF-fixdate timestamp parsing

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

const SHA256_BLOCK_LEN: usize = 64;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming RFC 6234 SHA-256 hasher implemented in pure Rust `std`.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; SHA256_BLOCK_LEN],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; SHA256_BLOCK_LEN],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);

        if self.buf_len > 0 {
            let need = SHA256_BLOCK_LEN - self.buf_len;
            let take = input.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == SHA256_BLOCK_LEN {
                let block = self.buf;
                compress_block(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while input.len() >= SHA256_BLOCK_LEN {
            let mut block = [0u8; SHA256_BLOCK_LEN];
            block.copy_from_slice(&input[..SHA256_BLOCK_LEN]);
            compress_block(&mut self.state, &block);
            input = &input[SHA256_BLOCK_LEN..];
        }

        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    pub fn finalize(mut self) -> [u8; SHA256_LEN] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..SHA256_BLOCK_LEN] {
                *b = 0;
            }
            let block = self.buf;
            compress_block(&mut self.state, &block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let final_block = self.buf;
        compress_block(&mut self.state, &final_block);

        let mut out = [0u8; SHA256_LEN];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        zeroize_slice(&mut self.buf);
        out
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; SHA256_BLOCK_LEN]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let offset = i * 4;
        w[i] = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the 32-byte RFC 6234 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode_lower(&sha256(data))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the 32-byte RFC 2104 HMAC-SHA256 authentication code for `message` under `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; SHA256_LEN] {
    hmac_sha256_parts(key, &[message])
}

/// Computes the 32-byte RFC 2104 HMAC-SHA256 over concatenated message slices.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_LEN] {
    let mut key_block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        let hashed = sha256(key);
        key_block[..SHA256_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
    let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let mac = outer.finalize();

    zeroize_slice(&mut key_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    zeroize_slice(&mut inner_hash);
    mac
}

/// Derives `length` bytes of keying material using RFC 5869 HKDF-SHA256.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, &'static str> {
    if ikm.is_empty() {
        return Err("HKDF input keying material must not be empty");
    }
    if length == 0 || length > 255 * SHA256_LEN {
        return Err("HKDF output length out of range");
    }
    let zero_salt = [0u8; SHA256_LEN];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };

    // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    let mut prk = hmac_sha256(effective_salt, ikm);

    // HKDF-Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || counter)
    let blocks = length.div_ceil(SHA256_LEN);
    let mut out = Vec::with_capacity(blocks * SHA256_LEN);
    let mut prev = [0u8; SHA256_LEN];
    let mut has_prev = false;

    for counter in 1..=blocks {
        let counter_byte = [counter as u8];
        let block = if has_prev {
            hmac_sha256_parts(&prk, &[&prev[..], info, &counter_byte])
        } else {
            hmac_sha256_parts(&prk, &[info, &counter_byte])
        };
        prev = block;
        has_prev = true;
        out.extend_from_slice(&block);
    }

    zeroize_slice(&mut prk);
    zeroize_slice(&mut prev);
    out.truncate(length);
    Ok(out)
}

/// Constant-time byte slice comparison (independent of mismatch position when lengths match).
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    compiler_fence(Ordering::SeqCst);
    diff == 0
}

/// Overwrites all bytes in `buf` with zeroes and inserts a compiler fence.
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites all bytes in `buf` with zeroes and clears its length.
pub fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize_slice(buf.as_mut_slice());
    buf.clear();
}

/// Encodes `input` using RFC 4648 standard Base64 with `=` padding.
pub fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Encodes `input` using RFC 4648 URL-safe Base64 without padding.
pub fn base64_encode_url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Strictly decodes RFC 4648 standard Base64 (with or without `=` padding).
/// Rejects whitespace, invalid characters, misplaced padding, non-zero trailing bits, and invalid lengths.
pub fn base64_decode_std(input: &str) -> Result<Vec<u8>, &'static str> {
    base64_decode_impl(input, false)
}

/// Strictly decodes RFC 4648 URL-safe Base64 (with or without `=` padding).
pub fn base64_decode_url(input: &str) -> Result<Vec<u8>, &'static str> {
    base64_decode_impl(input, true)
}

fn base64_decode_impl(input: &str, url_safe: bool) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    let pad_count = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    if pad_count > 0 && bytes.len() % 4 != 0 {
        return Err("invalid base64 padding length");
    }
    let data = &bytes[..bytes.len() - pad_count];
    if data.len() % 4 == 1 {
        return Err("invalid base64 length");
    }

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let mut vals = [0u8; 4];
    let mut count = 0usize;

    for &b in data {
        let v = decode_base64_char(b, url_safe)?;
        vals[count] = v;
        count += 1;
        if count == 4 {
            out.push((vals[0] << 2) | (vals[1] >> 4));
            out.push((vals[1] << 4) | (vals[2] >> 2));
            out.push((vals[2] << 6) | vals[3]);
            count = 0;
        }
    }

    match count {
        0 => {}
        2 => {
            if (vals[1] & 0x0f) != 0 {
                return Err("non-canonical trailing base64 bits");
            }
            out.push((vals[0] << 2) | (vals[1] >> 4));
        }
        3 => {
            if (vals[2] & 0x03) != 0 {
                return Err("non-canonical trailing base64 bits");
            }
            out.push((vals[0] << 2) | (vals[1] >> 4));
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        _ => return Err("invalid base64 tail length"),
    }

    Ok(out)
}

fn decode_base64_char(b: u8, url_safe: bool) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' if !url_safe => Ok(62),
        b'/' if !url_safe => Ok(63),
        b'-' if url_safe => Ok(62),
        b'_' if url_safe => Ok(63),
        _ => Err("invalid base64 character"),
    }
}

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates 16 unpredictable bytes using OS-seeded `RandomState` entropy mixed through SHA-256.
pub fn random_uuid_v4_bytes() -> [u8; 16] {
    let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut hasher = Sha256::new();
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&now_nanos.to_le_bytes());
    for round in 0u64..4 {
        let state = RandomState::new();
        let mut sip = state.build_hasher();
        sip.write_u64(seq);
        sip.write_u64(round);
        hasher.update(&sip.finish().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x40; // RFC 4122 version 4
    uuid[8] = (uuid[8] & 0x3f) | 0x80; // RFC 4122 variant
    uuid
}

/// Returns current UTC Unix timestamp in whole seconds (used strictly for webhook anti-replay
/// and E2EE key activation scheduling, NEVER for RTC JWT expiry validation).
pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// High-precision UTC timestamp in seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixTimestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl UnixTimestamp {
    pub const fn new(secs: i64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// Returns the current UTC timestamp (used strictly for E2EE media-key `starts_at` scheduling).
    pub fn now_utc() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs() as i64,
                nanos: d.subsec_nanos(),
            },
            Err(_) => Self { secs: 0, nanos: 0 },
        }
    }

    /// Computes positive duration `self - earlier`, or `None` if `self <= earlier`
    /// or either timestamp carries invalid sub-second nanoseconds (`>= 1_000_000_000`).
    pub fn duration_since(&self, earlier: Self) -> Option<std::time::Duration> {
        if self.nanos >= 1_000_000_000 || earlier.nanos >= 1_000_000_000 {
            return None;
        }
        if *self <= earlier {
            return None;
        }
        let mut secs = i128::from(self.secs).checked_sub(i128::from(earlier.secs))?;
        let nanos = if self.nanos >= earlier.nanos {
            self.nanos - earlier.nanos
        } else {
            secs = secs.checked_sub(1)?;
            (1_000_000_000u32 - earlier.nanos) + self.nanos
        };
        let secs_u64 = u64::try_from(secs).ok()?;
        Some(std::time::Duration::new(secs_u64, nanos))
    }
}

/// Parses an RFC 3339 UTC/offset timestamp (including arbitrary fractional second precision)
/// into a `UnixTimestamp` without external crate dependencies.
pub fn parse_rfc3339_utc(input: &str) -> Result<UnixTimestamp, &'static str> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return Err("timestamp too short");
    }
    let year = parse_digits(bytes, 0, 4)? as i64;
    if bytes[4] != b'-' {
        return Err("expected '-' after year");
    }
    let month = parse_digits(bytes, 5, 2)?;
    if bytes[7] != b'-' {
        return Err("expected '-' after month");
    }
    let day = parse_digits(bytes, 8, 2)?;
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return Err("expected 'T' separator");
    }
    let hour = parse_digits(bytes, 11, 2)?;
    if bytes[13] != b':' {
        return Err("expected ':' after hour");
    }
    let minute = parse_digits(bytes, 14, 2)?;
    if bytes[16] != b':' {
        return Err("expected ':' after minute");
    }
    let second = parse_digits(bytes, 17, 2)?;

    if !(1..=12).contains(&month) {
        return Err("month out of range");
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err("day out of range");
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err("time field out of range");
    }

    let mut pos = 19usize;
    let mut nanos: u32 = 0;
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100_000_000u32;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            if scale > 0 {
                nanos += u32::from(bytes[pos] - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return Err("empty fractional seconds");
        }
    }

    if pos >= bytes.len() {
        return Err("missing timezone offset");
    }

    let offset_secs: i64 = match bytes[pos] {
        b'Z' | b'z' => {
            if pos + 1 != bytes.len() {
                return Err("trailing characters after Z");
            }
            0
        }
        b'+' | b'-' => {
            let sign = if bytes[pos] == b'+' { 1i64 } else { -1i64 };
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return Err("malformed numeric timezone offset");
            }
            let off_h = parse_digits(bytes, pos + 1, 2)?;
            let off_m = parse_digits(bytes, pos + 4, 2)?;
            if off_h > 23 || off_m > 59 {
                return Err("timezone offset out of range");
            }
            sign * (i64::from(off_h) * 3600 + i64::from(off_m) * 60)
        }
        _ => return Err("invalid timezone marker"),
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)))
        .and_then(|v| v.checked_sub(offset_secs))
        .ok_or("timestamp overflow")?;
    Ok(UnixTimestamp::new(secs, nanos))
}

/// Parses an RFC 9110 IMF-fixdate (`"Wed, 21 Oct 2015 07:28:00 GMT"`) into Unix seconds.
pub fn parse_http_date_unix_secs(input: &str) -> Option<i64> {
    let trimmed = input.trim();
    let (_, rest) = trimmed.split_once(',')?;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    if parts[0].is_empty()
        || parts[0].len() > 2
        || !parts[0].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    if parts[2].len() != 4 || !parts[2].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = parts[2].parse().ok()?;
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() != 3
        || time_parts
            .iter()
            .any(|seg| seg.len() != 2 || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let minute: u32 = time_parts[1].parse().ok()?;
    let second: u32 = time_parts[2].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn parse_digits(bytes: &[u8], start: usize, len: usize) -> Result<u32, &'static str> {
    if start + len > bytes.len() {
        return Err("unexpected end of timestamp");
    }
    let mut val = 0u32;
    for &b in &bytes[start..start + len] {
        if !b.is_ascii_digit() {
            return Err("expected ASCII digit");
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact days-from-civil algorithm relative to 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
