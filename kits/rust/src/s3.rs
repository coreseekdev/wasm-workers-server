use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::PathBuf;

pub const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sha256_hex_reader<R: Read + ?Sized>(reader: &mut R) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// AWS SigV4 URI encoding. When `encode_slash` is false, `/` is preserved.
pub fn uri_encode_bytes(data: &[u8], encode_slash: bool) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        if is_unreserved(b) || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn uri_encode_key(key: &str) -> String {
    uri_encode_bytes(key.as_bytes(), false)
}

pub fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if plus_as_space && b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Canonicalizes an already URL path (preserving valid `%XX` escapes with uppercase hex).
pub fn canonical_uri_from_path(path: &str) -> String {
    let b = path.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && hex_val(b[i + 1]).is_some()
            && hex_val(b[i + 2]).is_some()
        {
            out.push('%');
            out.push_str(&s_to_upper_hex(&b[i + 1..i + 3]));
            i += 3;
            continue;
        }
        if is_unreserved(b[i]) || b[i] == b'/' {
            out.push(b[i] as char);
        } else {
            out.push_str(&format!("%{:02X}", b[i]));
        }
        i += 1;
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn s_to_upper_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| (*b as char).to_ascii_uppercase())
        .collect()
}

pub fn canonical_query_from_pairs(pairs: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| {
            (
                uri_encode_bytes(k.as_bytes(), true),
                uri_encode_bytes(v.as_bytes(), true),
            )
        })
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn canonical_headers_and_names(
    headers: &[(String, String)],
    signed_names: &[String],
) -> (String, String) {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if signed_names.iter().any(|s| s == &kl) {
            let clean = v.split_whitespace().collect::<Vec<_>>().join(" ");
            map.entry(kl).or_default().push(clean);
        }
    }
    let mut canonical = String::new();
    let names: Vec<String> = signed_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut sorted_names = names.clone();
    sorted_names.sort();
    sorted_names.dedup();
    for name in &sorted_names {
        let vals = map.get(name).cloned().unwrap_or_default().join(",");
        canonical.push_str(&format!("{name}:{vals}\n"));
    }
    (canonical, sorted_names.join(";"))
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

#[allow(clippy::too_many_arguments)]
pub fn compute_v4_signature(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    signed_header_names: &[String],
    payload_hash: &str,
    secret_key: &str,
    date: &str,
    region: &str,
    service: &str,
    amz_datetime: &str,
) -> (String, String) {
    let (canon_headers, signed_names) = canonical_headers_and_names(headers, signed_header_names);
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canon_headers}\n{signed_names}\n{payload_hash}"
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_datetime}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = signing_key(secret_key, date, region, service);
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    (sig, signed_names)
}

pub fn parse_amz_datetime(s: &str) -> Option<(i64, String)> {
    // Format: YYYYMMDD'T'HHMMSS'Z'
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(4..6)?.parse().ok()?;
    let day: u32 = s.get(6..8)?.parse().ok()?;
    let hour: u32 = s.get(9..11)?.parse().ok()?;
    let minute: u32 = s.get(11..13)?.parse().ok()?;
    let second: u32 = s.get(13..15)?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    let ts = days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64;
    Some((ts, s[0..8].to_string()))
}

pub fn amz_datetime_from_unix(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

pub fn iso8601_from_unix(ts: i64) -> String {
    let s = amz_datetime_from_unix(ts);
    format!(
        "{}-{}-{}T{}:{}:{}.000Z",
        &s[0..4],
        &s[4..6],
        &s[6..8],
        &s[9..11],
        &s[11..13],
        &s[13..15]
    )
}

pub fn http_date_from_unix(ts: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    // 1970-01-01 was Thursday (index 4 with Sun=0)
    let wday = (days + 4).rem_euclid(7) as usize;
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[wday],
        d,
        MONTHS[(m - 1) as usize],
        y,
        hh,
        mm,
        ss
    )
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

pub fn xml_tag(tag: &str, value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => text.push_str("&amp;"),
            '<' => text.push_str("&lt;"),
            '>' => text.push_str("&gt;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {}
            c => text.push(c),
        }
    }
    format!("<{tag}>{text}</{tag}>")
}

pub fn extract_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(xml_unescape(&block[start..end]))
}

pub fn extract_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after = &rest[s + open.len()..];
        if let Some(e) = after.find(&close) {
            out.push(&after[..e]);
            rest = &after[e + close.len()..];
        } else {
            break;
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct S3ClientError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl fmt::Display for S3ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "S3 error {} {}: {}",
            self.status, self.code, self.message
        )
    }
}

impl std::error::Error for S3ClientError {}

impl From<io::Error> for S3ClientError {
    fn from(e: io::Error) -> Self {
        Self {
            status: 0,
            code: "IO".into(),
            message: e.to_string(),
        }
    }
}

pub type S3Result<T> = std::result::Result<T, S3ClientError>;

fn header_val(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

#[derive(Clone)]
pub struct S3Client {
    pub endpoint: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub service: String,
}

pub struct PutObjectOutput {
    pub etag: Option<String>,
    pub version_id: Option<String>,
}

pub struct ListObjectsOutput {
    pub contents: Vec<S3ObjectSummary>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
}

pub struct S3ObjectSummary {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

pub struct InitMultipartOutput {
    pub upload_id: String,
}

pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

impl S3Client {
    pub fn new(endpoint: &str, region: &str, access_key: &str, secret_key: &str) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            region: region.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            service: "s3".to_string(),
        }
    }

    pub fn from_env() -> Self {
        let endpoint =
            std::env::var("S3_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8088/s3".to_string());
        let region = std::env::var("S3_REGION").unwrap_or_else(|_| "us-east-1".to_string());
        let access_key = std::env::var("S3_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .unwrap_or_default();
        let secret_key = std::env::var("S3_SECRET_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .unwrap_or_default();
        Self::new(&endpoint, &region, &access_key, &secret_key)
    }

    fn endpoint_parts(&self) -> S3Result<(String, String)> {
        let e = &self.endpoint;
        let scheme_end = e.find("://").ok_or_else(|| S3ClientError {
            status: 0,
            code: "BAD_ENDPOINT".into(),
            message: format!("endpoint '{e}' is not an http(s) URL"),
        })?;
        let authority_end = e[scheme_end + 3..]
            .find('/')
            .map(|i| scheme_end + 3 + i)
            .unwrap_or(e.len());
        let authority = &e[scheme_end + 3..authority_end];
        let base_path = e[authority_end..].trim_end_matches('/');
        Ok((authority.to_string(), base_path.to_string()))
    }

    fn signed_request(
        &self,
        method: &str,
        target_path: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload_hash: &str,
    ) -> S3Result<(u32, String)> {
        let (authority, base_path) = self.endpoint_parts()?;
        let full_path = format!("{}{}", base_path, target_path);
        let url = if query.is_empty() {
            format!("{}{}", self.endpoint, target_path)
        } else {
            format!(
                "{}{}?{}",
                self.endpoint,
                target_path,
                canonical_query_from_pairs(query)
            )
        };
        let now = unix_now();
        let amz_date = amz_datetime_from_unix(now);
        let date = &amz_date[0..8];

        let mut headers: Vec<(String, String)> = vec![
            ("host".to_string(), authority.to_lowercase()),
            ("x-amz-date".to_string(), amz_date.clone()),
            ("x-amz-content-sha256".to_string(), payload_hash.to_string()),
        ];
        for (k, v) in extra_headers {
            headers.push((k.to_ascii_lowercase(), v.clone()));
        }

        let signed_names: Vec<String> = headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        let c_uri = canonical_uri_from_path(&full_path);
        let c_query = canonical_query_from_pairs(query);

        let (sig, signed_header_names) = compute_v4_signature(
            method,
            &c_uri,
            &c_query,
            &headers,
            &signed_names,
            payload_hash,
            &self.secret_key,
            date,
            &self.region,
            &self.service,
            &amz_date,
        );
        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_header_names}, Signature={sig}",
            self.access_key
        );
        headers.push(("authorization".to_string(), auth));

        let h = crate::web::client::begin(method, &url, &headers).map_err(S3ClientError::from)?;
        Ok((h, full_path))
    }

    fn read_error_body(handle: u32) -> (String, String, String) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        while buf.len() < 256 * 1024 {
            match crate::web::client::read_chunk(handle, &mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        crate::web::client::close(handle);
        let text = String::from_utf8_lossy(&buf).to_string();
        let code = extract_tag(&text, "Code").unwrap_or_else(|| "S3Error".to_string());
        let message =
            extract_tag(&text, "Message").unwrap_or_else(|| text.chars().take(200).collect());
        (code, message, text)
    }

    pub fn create_bucket(&self, bucket: &str) -> S3Result<()> {
        let (h, _) = self.signed_request(
            "PUT",
            &Self::target_for(bucket, None),
            &[],
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        crate::web::client::close(h);
        Ok(())
    }

    fn target_for(bucket: &str, key: Option<&str>) -> String {
        let mut t = format!("/{}", uri_encode_key(bucket));
        if let Some(k) = key {
            t.push('/');
            t.push_str(&uri_encode_key(k));
        }
        t
    }

    pub fn put_object<R: Read + ?Sized>(
        &self,
        bucket: &str,
        key: &str,
        reader: &mut R,
        content_type: Option<&str>,
    ) -> S3Result<PutObjectOutput> {
        self.put_object_internal(bucket, key, reader, content_type, UNSIGNED_PAYLOAD)
    }

    pub fn put_object_bytes(
        &self,
        bucket: &str,
        key: &str,
        data: &[u8],
        content_type: Option<&str>,
    ) -> S3Result<PutObjectOutput> {
        let mut c = io::Cursor::new(data);
        self.put_object_internal(bucket, key, &mut c, content_type, &sha256_hex(data))
    }

    fn put_object_internal<R: Read + ?Sized>(
        &self,
        bucket: &str,
        key: &str,
        reader: &mut R,
        content_type: Option<&str>,
        payload_hash: &str,
    ) -> S3Result<PutObjectOutput> {
        let mut extra = Vec::new();
        if let Some(ct) = content_type {
            extra.push(("content-type".to_string(), ct.to_string()));
        }
        let (h, _) = self.signed_request(
            "PUT",
            &Self::target_for(bucket, Some(key)),
            &[],
            &extra,
            payload_hash,
        )?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Err(e) = crate::web::client::write_all(h, &buf[..n]) {
                crate::web::client::close(h);
                return Err(e.into());
            }
        }
        let status = crate::web::client::finish(h)?;
        let headers = crate::web::client::res_headers(h);
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let etag = header_val(&headers, "etag");
        crate::web::client::close(h);
        Ok(PutObjectOutput {
            etag,
            version_id: header_val(&headers, "x-amz-version-id"),
        })
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> S3Result<S3ObjectStream> {
        self.get_object_with_query(bucket, key, &[])
    }

    pub fn get_object_with_query(
        &self,
        bucket: &str,
        key: &str,
        query: &[(String, String)],
    ) -> S3Result<S3ObjectStream> {
        let (h, _) = self.signed_request(
            "GET",
            &Self::target_for(bucket, Some(key)),
            query,
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        let headers = crate::web::client::res_headers(h);
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        Ok(S3ObjectStream {
            handle: h,
            status,
            headers,
            closed: false,
        })
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> S3Result<Vec<(String, String)>> {
        let (h, _) = self.signed_request(
            "HEAD",
            &Self::target_for(bucket, Some(key)),
            &[],
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        let headers = crate::web::client::res_headers(h);
        crate::web::client::close(h);
        if (200..300).contains(&status) {
            Ok(headers)
        } else {
            Err(S3ClientError {
                status,
                code: header_val(&headers, "x-amz-error-code")
                    .unwrap_or_else(|| format!("HTTP{status}")),
                message: header_val(&headers, "x-amz-error-message")
                    .unwrap_or_else(|| "HeadObject failed".to_string()),
            })
        }
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> S3Result<()> {
        let (h, _) = self.signed_request(
            "DELETE",
            &Self::target_for(bucket, Some(key)),
            &[],
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        let headers = crate::web::client::res_headers(h);
        crate::web::client::close(h);
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(S3ClientError {
                status,
                code: header_val(&headers, "x-amz-error-code")
                    .unwrap_or_else(|| format!("HTTP{status}")),
                message: "DeleteObject failed".to_string(),
            })
        }
    }

    pub fn list_objects_v2(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        max_keys: Option<u32>,
        continuation_token: Option<&str>,
    ) -> S3Result<ListObjectsOutput> {
        let mut query: Vec<(String, String)> = vec![("list-type".to_string(), "2".to_string())];
        if !prefix.is_empty() {
            query.push(("prefix".to_string(), prefix.to_string()));
        }
        if let Some(d) = delimiter {
            query.push(("delimiter".to_string(), d.to_string()));
        }
        if let Some(m) = max_keys {
            query.push(("max-keys".to_string(), m.to_string()));
        }
        if let Some(t) = continuation_token {
            query.push(("continuation-token".to_string(), t.to_string()));
        }
        let (h, _) = self.signed_request(
            "GET",
            &Self::target_for(bucket, None),
            &query,
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let body = self.drain_body(h)?;
        let xml = String::from_utf8_lossy(&body).to_string();
        let mut contents = Vec::new();
        for block in extract_blocks(&xml, "Contents") {
            contents.push(S3ObjectSummary {
                key: extract_tag(block, "Key").unwrap_or_default(),
                size: extract_tag(block, "Size")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                etag: extract_tag(block, "ETag"),
                last_modified: extract_tag(block, "LastModified"),
            });
        }
        let common_prefixes = extract_blocks(&xml, "CommonPrefixes")
            .iter()
            .filter_map(|b| extract_tag(b, "Prefix"))
            .collect();
        let is_truncated = extract_tag(&xml, "IsTruncated")
            .map(|s| s == "true")
            .unwrap_or(false);
        let next_continuation_token = extract_tag(&xml, "NextContinuationToken");
        Ok(ListObjectsOutput {
            contents,
            common_prefixes,
            is_truncated,
            next_continuation_token,
        })
    }

    fn drain_body(&self, handle: u32) -> S3Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = crate::web::client::read_chunk(handle, &mut buf)?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > 64 * 1024 * 1024 {
                crate::web::client::close(handle);
                return Err(S3ClientError {
                    status: 0,
                    code: "RESPONSE_TOO_LARGE".into(),
                    message: "S3 XML response exceeds 64 MiB".into(),
                });
            }
            out.extend_from_slice(&buf[..n]);
        }
        crate::web::client::close(handle);
        Ok(out)
    }

    pub fn copy_object(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
    ) -> S3Result<Option<String>> {
        let copy_source = format!("/{}/{}", src_bucket, uri_encode_key(src_key));
        let extra = vec![("x-amz-copy-source".to_string(), copy_source)];
        let (h, _) = self.signed_request(
            "PUT",
            &Self::target_for(dst_bucket, Some(dst_key)),
            &[],
            &extra,
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let body = self.drain_body(h)?;
        let xml = String::from_utf8_lossy(&body).to_string();
        Ok(extract_tag(&xml, "ETag"))
    }

    pub fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<&str>,
    ) -> S3Result<InitMultipartOutput> {
        let extra = content_type
            .map(|ct| vec![("content-type".to_string(), ct.to_string())])
            .unwrap_or_default();
        let (h, _) = self.signed_request(
            "POST",
            &Self::target_for(bucket, Some(key)),
            &[("uploads".to_string(), "".to_string())],
            &extra,
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let body = self.drain_body(h)?;
        let xml = String::from_utf8_lossy(&body).to_string();
        let upload_id = extract_tag(&xml, "UploadId").ok_or_else(|| S3ClientError {
            status,
            code: "BAD_RESPONSE".into(),
            message: format!("missing UploadId in response: {xml}"),
        })?;
        Ok(InitMultipartOutput { upload_id })
    }

    pub fn upload_part<R: Read + ?Sized>(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        reader: &mut R,
    ) -> S3Result<String> {
        // Spool part to a sandboxed /tmp file so we can compute SHA256 and re-send
        // with fixed Content-Length using signed payload hash.
        let dir = "/tmp/s3-client-parts";
        let _ = std::fs::create_dir_all(dir);
        let spool_path: PathBuf = PathBuf::from(dir).join(format!(
            "part-{}-{part_number}.bin",
            upload_id.chars().take(12).collect::<String>()
        ));
        let mut out_file = std::fs::File::create(&spool_path)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out_file.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        out_file.flush()?;
        drop(out_file);
        let payload_hash = hex::encode(hasher.finalize());

        let query = vec![
            ("partNumber".to_string(), part_number.to_string()),
            ("uploadId".to_string(), upload_id.to_string()),
        ];
        let extra = vec![("content-length".to_string(), total.to_string())];
        let (h, _) = self.signed_request(
            "PUT",
            &Self::target_for(bucket, Some(key)),
            &query,
            &extra,
            &payload_hash,
        )?;
        let mut f = std::fs::File::open(&spool_path)?;
        let send_res = (|| -> S3Result<()> {
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                crate::web::client::write_all(h, &buf[..n])?;
            }
            Ok(())
        })();
        let _ = std::fs::remove_file(&spool_path);
        if let Err(e) = send_res {
            crate::web::client::close(h);
            return Err(e);
        }
        let status = crate::web::client::finish(h)?;
        let headers = crate::web::client::res_headers(h);
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let etag = header_val(&headers, "etag").ok_or_else(|| S3ClientError {
            status,
            code: "MISSING_ETAG".into(),
            message: "UploadPart response missing ETag header".into(),
        });
        crate::web::client::close(h);
        etag
    }

    pub fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> S3Result<String> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for p in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                p.part_number,
                xml_escape(&p.etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let payload_hash = sha256_hex(xml.as_bytes());
        let extra = vec![("content-length".to_string(), xml.len().to_string())];
        let (h, _) = self.signed_request(
            "POST",
            &Self::target_for(bucket, Some(key)),
            &[("uploadId".to_string(), upload_id.to_string())],
            &extra,
            &payload_hash,
        )?;
        crate::web::client::write_all(h, xml.as_bytes())?;
        let status = crate::web::client::finish(h)?;
        if !(200..300).contains(&status) {
            let (code, message, _) = Self::read_error_body(h);
            return Err(S3ClientError {
                status,
                code,
                message,
            });
        }
        let body = self.drain_body(h)?;
        let text = String::from_utf8_lossy(&body).to_string();
        if let Some(err_xml) = extract_blocks(&text, "Error").into_iter().next() {
            return Err(S3ClientError {
                status: 200,
                code: extract_tag(err_xml, "Code").unwrap_or_else(|| "InternalError".into()),
                message: extract_tag(err_xml, "Message").unwrap_or_else(|| text.clone()),
            });
        }
        Ok(extract_tag(&text, "ETag").unwrap_or_default())
    }

    pub fn abort_multipart_upload(&self, bucket: &str, key: &str, upload_id: &str) -> S3Result<()> {
        let (h, _) = self.signed_request(
            "DELETE",
            &Self::target_for(bucket, Some(key)),
            &[("uploadId".to_string(), upload_id.to_string())],
            &[],
            &sha256_hex(b""),
        )?;
        let status = crate::web::client::finish(h)?;
        crate::web::client::close(h);
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(S3ClientError {
                status,
                code: format!("HTTP{status}"),
                message: "AbortMultipartUpload failed".into(),
            })
        }
    }
}

pub struct S3ObjectStream {
    handle: u32,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    closed: bool,
}

impl S3ObjectStream {
    pub fn content_length(&self) -> Option<u64> {
        header_val(&self.headers, "content-length").and_then(|v| v.parse().ok())
    }

    pub fn etag(&self) -> Option<String> {
        header_val(&self.headers, "etag")
    }

    pub fn content_type(&self) -> Option<String> {
        header_val(&self.headers, "content-type")
    }
}

impl Read for S3ObjectStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let n = crate::web::client::read_chunk(self.handle, buf)?;
        if n == 0 {
            crate::web::client::close(self.handle);
            self.closed = true;
        }
        Ok(n)
    }
}

impl Drop for S3ObjectStream {
    fn drop(&mut self) {
        if !self.closed {
            crate::web::client::close(self.handle);
            self.closed = true;
        }
    }
}

pub fn url_path_for_key(bucket: &str, key: &str) -> String {
    format!("/{}/{}", bucket, uri_encode_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_roundtrip() {
        let ts = parse_amz_datetime("20261227T120000Z").unwrap().0;
        assert_eq!(iso8601_from_unix(ts), "2026-12-27T12:00:00.000Z");
        assert_eq!(http_date_from_unix(ts), "Sun, 27 Dec 2026 12:00:00 GMT");
        let epoch = parse_amz_datetime("19700101T000000Z").unwrap().0;
        assert_eq!(epoch, 0);
    }

    #[test]
    fn aws_sigv4_official_get_object_example() {
        // AWS documentation SigV4 test vector: GET object examplebucket/test.txt
        let example_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let headers = vec![
            (
                "host".to_string(),
                "examplebucket.s3.amazonaws.com".to_string(),
            ),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), sha256_hex(b"")),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];

        let names: Vec<String> = vec![
            "host".into(),
            "range".into(),
            "x-amz-content-sha256".into(),
            "x-amz-date".into(),
        ];
        let (sig, _) = compute_v4_signature(
            "GET",
            "/test.txt",
            "",
            &headers,
            &names,
            &sha256_hex(b""),
            example_key,
            "20130524",
            "us-east-1",
            "s3",
            "20130524T000000Z",
        );
        assert_eq!(
            sig,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn uri_encoding_matches_s3_rules() {
        assert_eq!(
            uri_encode_key("a b/中文.txt"),
            "a%20b/%E4%B8%AD%E6%96%87.txt"
        );
        assert_eq!(
            canonical_uri_from_path("/s3/a%20b/%e4%b8%ad"),
            "/s3/a%20b/%E4%B8%AD"
        );
        let q = canonical_query_from_pairs(&[
            ("uploadId".into(), "a+b/=".into()),
            ("partNumber".into(), "1".into()),
        ]);
        assert_eq!(q, "partNumber=1&uploadId=a%2Bb%2F%3D");
    }

    #[test]
    fn xml_escape_and_extract() {
        let xml = format!(
            "<List>{}{}</List>",
            xml_tag("Key", "a&<b>"),
            xml_tag("Size", "3")
        );
        assert_eq!(extract_tag(&xml, "Key").unwrap(), "a&<b>");
        assert_eq!(extract_tag(&xml, "Size").unwrap(), "3");
    }
}
