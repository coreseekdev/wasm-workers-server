use base64::Engine as _;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const ALGORITHMS: [&str; 5] = ["SHA256", "SHA1", "CRC32", "CRC32C", "CRC64NVME"];

pub fn is_valid_algorithm(algo: &str) -> bool {
    ALGORITHMS.iter().any(|a| *a == algo)
}

pub fn header_name(algo: &str) -> String {
    format!("x-amz-checksum-{}", algo.to_ascii_lowercase())
}

pub fn field_name(algo: &str) -> String {
    format!("Checksum{algo}")
}

fn raw_len(algo: &str) -> usize {
    match algo {
        "SHA256" => 32,
        "SHA1" => 20,
        "CRC64NVME" => 8,
        "CRC32" | "CRC32C" => 4,
        _ => 0,
    }
}

fn ieee_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| make_table(0xEDB88320))
}

fn crc32c_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| make_table(0x82F63B78))
}

fn crc64nvme_table() -> &'static [u64; 256] {
    static T: OnceLock<[u64; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u64; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u64;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x9a6c9329ac4bc9b5
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    })
}

fn crc64xz_table() -> &'static [u64; 256] {
    static T: OnceLock<[u64; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u64; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u64;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xC96C5795D7870F42
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    })
}

#[derive(Clone, Copy)]
pub struct Crc64Ecma {
    crc: u64,
}

impl Crc64Ecma {
    pub fn new() -> Self {
        Self { crc: u64::MAX }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        let t = crc64xz_table();
        while let Some((b, rest)) = data.split_first() {
            self.crc = t[((self.crc as u8) ^ *b) as usize] ^ (self.crc >> 8);
            data = rest;
        }
    }

    pub fn finalize(self) -> u64 {
        !self.crc
    }
}

fn make_table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
        }
        *slot = c;
    }
    t
}

pub enum AlgoHasher {
    Sha256(Box<Sha256>),
    Sha1(Box<Sha1>),
    Crc32 { crc: u32 },
    Crc32c { crc: u32 },
    Crc64 { crc: u64 },
}

impl AlgoHasher {
    pub fn new(algo: &str) -> Option<Self> {
        Some(match algo {
            "SHA256" => Self::Sha256(Box::new(Sha256::new())),
            "SHA1" => Self::Sha1(Box::new(Sha1::new())),
            "CRC32" => Self::Crc32 { crc: 0xffff_ffff },
            "CRC32C" => Self::Crc32c { crc: 0xffff_ffff },
            "CRC64NVME" => Self::Crc64 { crc: u64::MAX },
            _ => return None,
        })
    }

    pub fn update(&mut self, mut data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Crc32 { crc } => {
                let t = ieee_table();
                while let Some((b, rest)) = data.split_first() {
                    *crc = t[(*crc as u8 ^ *b) as usize] ^ (*crc >> 8);
                    data = rest;
                }
            }
            Self::Crc32c { crc } => {
                let t = crc32c_table();
                while let Some((b, rest)) = data.split_first() {
                    *crc = t[(*crc as u8 ^ *b) as usize] ^ (*crc >> 8);
                    data = rest;
                }
            }
            Self::Crc64 { crc } => {
                let t = crc64nvme_table();
                while let Some((b, rest)) = data.split_first() {
                    *crc = t[((*crc as u8) ^ *b) as usize] ^ (*crc >> 8);
                    data = rest;
                }
            }
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Crc32 { crc } => (!crc).to_be_bytes().to_vec(),
            Self::Crc32c { crc } => (!crc).to_be_bytes().to_vec(),
            Self::Crc64 { crc } => (!crc).to_be_bytes().to_vec(),
        }
    }
}

pub fn compute_b64(algo: &str, data: &[u8]) -> String {
    let mut h = AlgoHasher::new(algo).expect("supported checksum algorithm");
    h.update(data);
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

/// Computes the S3 checksum value and `ChecksumType` for a completed multipart upload.
/// `part_cksums_b64` are the per-part base64 checksum strings; `full_data_b64` is the full
/// object checksum when `checksum_type == FULL_OBJECT` (computed by streaming full object).
pub fn multipart_checksum_value(
    algo: &str,
    checksum_type: Option<&str>,
    part_cksums_b64: &[String],
    full_object_cksum_b64: &str,
) -> (String, String) {
    let ct = checksum_type.unwrap_or(match algo {
        "SHA256" | "SHA1" => "COMPOSITE",
        _ => "FULL_OBJECT",
    });
    if ct == "FULL_OBJECT" {
        (full_object_cksum_b64.to_string(), "FULL_OBJECT".to_string())
    } else {
        // COMPOSITE: digest over concatenated raw part digest bytes, suffixed with -<part_count>.
        let mut concat_raw = Vec::new();
        for b in part_cksums_b64 {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b) {
                concat_raw.extend_from_slice(&raw);
            }
        }
        let digest = compute_b64(algo, &concat_raw);
        (
            format!("{digest}-{}", part_cksums_b64.len()),
            "COMPOSITE".to_string(),
        )
    }
}

pub fn find_checksum_header(
    headers: &wasm_workers_rs::http::HeaderMap,
) -> Option<(String, String)> {
    for algo in ALGORITHMS {
        if let Some(v) = headers
            .get(header_name(&algo))
            .and_then(|v| header_bytes_str(v))
        {
            return Some((algo.to_string(), v));
        }
    }
    None
}

pub fn requested_checksum_algorithm(headers: &wasm_workers_rs::http::HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get("x-amz-checksum-algorithm")
        .or_else(|| headers.get("x-amz-sdk-checksum-algorithm"))
        .and_then(|v| header_bytes_str(v))
    {
        let up = v.trim().to_ascii_uppercase();
        if is_valid_algorithm(&up) {
            return Some(up);
        }
    }
    None
}

fn header_bytes_str(v: &wasm_workers_rs::http::HeaderValue) -> Option<String> {
    String::from_utf8(v.as_bytes().to_vec()).ok()
}

/// Returns (clean_value_for_meta, raw_wire_value_for_response_header).
/// For composite values containing '-' we still return raw header value (S3 returns composite with '-' in header too).
pub fn validate_and_compute(
    algo: &str,
    expected_b64: Option<&str>,
    computed_raw: &[u8],
) -> Result<String, String> {
    let computed_b64 = base64::engine::general_purpose::STANDARD.encode(computed_raw);
    match expected_b64 {
        Some(exp) => {
            // Strip optional -N suffix for single-object/part validation (S3 part/object checksums have no suffix).
            let exp_clean = exp.trim();
            let decoded = base64::engine::general_purpose::STANDARD.decode(exp_clean.as_bytes());
            match decoded {
                Ok(bytes) if bytes.len() == raw_len(algo) && bytes == computed_raw => {
                    Ok(computed_b64)
                }
                _ => Err("BadDigest".to_string()),
            }
        }
        None => Ok(computed_b64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64ecma_oss_official_crcmod_vectors_match() {
        for (data, expected) in [
            (b"".as_slice(), 0u64),
            (b"123456789".as_slice(), 11051210869376104954u64),
            (b"hello world".as_slice(), 5981764153023615706u64),
        ] {
            let mut h = Crc64Ecma::new();
            for chunk in data.chunks(3) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), expected);
        }
    }

    #[test]
    fn known_aws_vectors_match() {
        assert_eq!(compute_b64("CRC64NVME", &b"A".repeat(1024)), "Qeh8oXvGiSo=");
        assert_eq!(
            compute_b64("SHA256", &b"A".repeat(1024)),
            "arcu6553sHVAiX4MjW0j7I7vD4w6R+Gz9Ok0Q9lTa+0="
        );
        let mut data = Vec::new();
        data.extend(vec![b'A'; 5 * 1024 * 1024]);
        data.extend(vec![b'B'; 5 * 1024 * 1024]);
        data.extend(vec![b'C'; 5 * 1024 * 1024]);
        assert_eq!(compute_b64("CRC64NVME", &data), "i+6LR0y3eFo=");
        assert_eq!(compute_b64("CRC32", &data), "WgDhBQ==");
        assert_eq!(compute_b64("CRC32C", &data), "xU+Krw==");

        let p_cksums = vec![
            "275VF5loJr1YYawit0XSHREhkFXYkkPKGuoK0x9VKxI=".to_string(),
            "mrHwOfjTL5Zwfj74F05HOQGLdUb7E5szdCbxgUSq6NM=".to_string(),
            "Vw7oB/nKQ5xWb3hNgbyfkvDiivl+U+/Dft48nfJfDow=".to_string(),
        ];
        let (val, ct) = multipart_checksum_value("SHA256", None, &p_cksums, "");
        assert_eq!(val, "uWBwpe1dxI4Vw8Gf0X9ynOdw/SS6VBzfWm9giiv1sf4=-3");
        assert_eq!(ct, "COMPOSITE");
    }
}
