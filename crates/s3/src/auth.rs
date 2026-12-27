use crate::parse_http_date_unix;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::collections::BTreeMap;
use wasm_workers_rs::s3::{
    canonical_query_from_pairs, canonical_uri_from_path, compute_v4_signature, parse_amz_datetime,
    unix_now,
};
use wasm_workers_rs::web::Request;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub allow_anonymous: bool,
}

#[derive(Debug)]
pub struct AuthError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

fn err(status: u16, code: &str, message: &str) -> AuthError {
    AuthError {
        status,
        code: code.to_string(),
        message: message.to_string(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn collect_headers(req: &Request) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for (k, v) in req.headers().iter() {
        if let Ok(vs) = v.to_str() {
            headers.push((k.as_str().to_ascii_lowercase(), vs.to_string()));
        }
    }
    if !headers.iter().any(|(k, _)| k == "host") {
        let host = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_else(|| "localhost".to_string());
        headers.push(("host".to_string(), host.to_lowercase()));
    }
    headers
}

fn parse_authorization(value: &str) -> Option<(String, String, String, Vec<String>, String)> {
    let rest = value.trim().strip_prefix("AWS4-HMAC-SHA256 ")?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        match k.trim() {
            "Credential" => credential = Some(v.trim().to_string()),
            "SignedHeaders" => signed_headers = Some(v.trim().to_string()),
            "Signature" => signature = Some(v.trim().to_ascii_lowercase()),
            _ => {}
        }
    }
    let cred = credential?;
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[3] != "s3" {
        return None;
    }
    let sh = signed_headers?;
    let names: Vec<String> = sh
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if names.is_empty() || !names.iter().any(|n| n == "host") {
        return None;
    }
    Some((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
        names,
        signature?.to_ascii_lowercase(),
    ))
}

pub use crate::policy::Identity;

pub fn verify_request(
    req: &Request,
    cfg: &AuthConfig,
    oss_v1: bool,
    oss_canon_base: &str,
) -> Result<Identity, AuthError> {
    if cfg.allow_anonymous {
        return Ok(Identity::Owner);
    }
    let query = req.query_pairs();
    let has_oss_v1_q = oss_v1 && query.iter().any(|(k, _)| k == "OSSAccessKeyId");
    let has_presign_q = query
        .iter()
        .any(|(k, _)| k == "X-Amz-Algorithm" || k == "AWSAccessKeyId")
        || has_oss_v1_q;
    let has_auth_header = req.headers().get("authorization").is_some();
    if !has_presign_q && !has_auth_header {
        return Ok(Identity::Anonymous);
    }
    let algorithm_q = query
        .iter()
        .find(|(k, _)| k == "X-Amz-Algorithm")
        .map(|(_, v)| v.as_str());

    let headers = collect_headers(req);
    let c_uri = canonical_uri_from_path(req.uri().path());

    if algorithm_q == Some("AWS4-HMAC-SHA256") {
        let get_q = |name: &str| -> Option<String> {
            query
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        let credential = get_q("X-Amz-Credential")
            .ok_or_else(|| err(403, "AccessDenied", "Missing X-Amz-Credential"))?;
        let cred_parts: Vec<&str> = credential.split('/').collect();
        if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" || cred_parts[3] != "s3" {
            return Err(err(
                400,
                "AuthorizationHeaderMalformed",
                "Invalid X-Amz-Credential scope",
            ));
        }
        if cred_parts[0] != cfg.access_key {
            return Err(err(
                403,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist",
            ));
        }
        let amz_date =
            get_q("X-Amz-Date").ok_or_else(|| err(403, "AccessDenied", "Missing X-Amz-Date"))?;
        let (req_ts, date_from_amz) = parse_amz_datetime(&amz_date).ok_or_else(|| {
            err(
                403,
                "AuthorizationHeaderMalformed",
                "Invalid X-Amz-Date format",
            )
        })?;
        if date_from_amz != cred_parts[1] {
            return Err(err(
                403,
                "SignatureDoesNotMatch",
                "Date in credential scope does not match X-Amz-Date",
            ));
        }
        let expires: i64 = get_q("X-Amz-Expires")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| err(403, "AccessDenied", "Missing or invalid X-Amz-Expires"))?;
        if expires <= 0 || expires > 604_800 {
            return Err(err(
                403,
                "AccessDenied",
                "X-Amz-Expires must be between 1 and 604800 seconds",
            ));
        }
        let now = unix_now();
        if now > req_ts + expires || req_ts > now + 86400 {
            return Err(err(403, "AccessDenied", "Request has expired"));
        }
        let signed_names: Vec<String> = get_q("X-Amz-SignedHeaders")
            .unwrap_or_default()
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let expected_sig = get_q("X-Amz-Signature")
            .unwrap_or_default()
            .to_ascii_lowercase();

        let filtered_query: Vec<(String, String)> = query
            .iter()
            .filter(|(k, _)| k != "X-Amz-Signature")
            .cloned()
            .collect();
        let c_query = canonical_query_from_pairs(&filtered_query);
        let payload_hash = headers
            .iter()
            .find(|(k, _)| k == "x-amz-content-sha256")
            .map(|(_, v)| v.as_str())
            .unwrap_or(wasm_workers_rs::s3::UNSIGNED_PAYLOAD);

        let (computed, _) = compute_v4_signature(
            req.method().as_str(),
            &c_uri,
            &c_query,
            &headers,
            &signed_names,
            payload_hash,
            &cfg.secret_key,
            &cred_parts[1],
            cred_parts[2],
            cred_parts[3],
            &amz_date,
        );
        if !constant_time_eq(computed.as_bytes(), expected_sig.as_bytes()) {
            return Err(err(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided",
            ));
        }
        return Ok(Identity::Owner);
    }

    if has_oss_v1_q {
        verify_oss_v1_presign(req, cfg, &query, oss_canon_base)?;
        return Ok(Identity::Owner);
    }

    // SigV2 query-string presigned URLs (some S3 clients default to SigV2 over plain HTTP).
    let access_key_q = query
        .iter()
        .find(|(k, _)| k == "AWSAccessKeyId")
        .map(|(_, v)| v.clone());
    let sig_q = query
        .iter()
        .find(|(k, _)| k == "Signature")
        .map(|(_, v)| v.clone());
    if let (Some(ak_q), Some(sig_q)) = (access_key_q, sig_q) {
        if ak_q != cfg.access_key {
            return Err(err(
                403,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist",
            ));
        }
        let expires_str = query
            .iter()
            .find(|(k, _)| k == "Expires")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let expires_ts: i64 = expires_str
            .parse()
            .map_err(|_| err(403, "AccessDenied", "Invalid Expires parameter"))?;
        if unix_now() > expires_ts {
            return Err(err(403, "AccessDenied", "Request has expired"));
        }
        let content_md5 = req.header("content-md5").unwrap_or("");
        let content_type = req.header("content-type").unwrap_or("");
        let mut amz_hdrs: Vec<(String, String)> = Vec::new();
        for (k, v) in &headers {
            if k.starts_with("x-amz-") {
                amz_hdrs.push((k.clone(), v.clone()));
            }
        }
        amz_hdrs.sort_by(|a, b| a.0.cmp(&b.0));
        let canon_amz: String = amz_hdrs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let full_p = req.path().to_string();
        let without_mount = full_p
            .find('/')
            .and_then(|_| {
                let rest = &full_p[1..];
                rest.find('/').map(|i| format!("/{}", &rest[i + 1..]))
            })
            .unwrap_or_else(|| full_p.clone());
        let mut matched = false;
        for res_path in [full_p, without_mount] {
            let string_to_sign = format!(
                "{}\n{}\n{}\n{}\n{}{}",
                req.method().as_str(),
                content_md5,
                content_type,
                expires_ts,
                canon_amz,
                res_path
            );
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(cfg.secret_key.as_bytes()).unwrap();
            mac.update(string_to_sign.as_bytes());
            let expected_b64 =
                base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
            if constant_time_eq(expected_b64.as_bytes(), sig_q.as_bytes()) {
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(err(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided",
            ));
        }
        return Ok(Identity::Owner);
    }

    let auth_header_owned = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| err(403, "AccessDenied", "Missing Authorization header"))?;
    let auth_header = auth_header_owned.as_str();

    if let Some(rest) = auth_header.strip_prefix("OSS ") {
        if !oss_v1 {
            return Err(err(
                400,
                "InvalidArgument",
                "Unsupported Authorization scheme",
            ));
        }
        let (ak, sig) = rest
            .split_once(':')
            .ok_or_else(|| err(400, "InvalidArgument", "Invalid OSS Authorization format"))?;
        let ak = ak.trim();
        if ak != cfg.access_key {
            return Err(err(
                403,
                "InvalidAccessKeyId",
                "The AccessKey ID you provided does not exist",
            ));
        }
        let date = header_string_oss(req, "x-oss-date")
            .or_else(|| header_string_oss(req, "date"))
            .ok_or_else(|| err(403, "AccessDenied", "Missing Date header"))?;
        let ts = parse_http_date_unix(&date)
            .ok_or_else(|| err(403, "AccessDenied", "Invalid Date header format"))?;
        if (unix_now() - ts).abs() > 900 {
            return Err(err(
                403,
                "RequestTimeTooSkewed",
                "The difference between the request time and the current time is too large.",
            ));
        }
        let string_to_sign = oss_string_to_sign(req, &date, oss_canon_base);
        let expected = hmac_sha1_b64(&cfg.secret_key, string_to_sign.as_bytes());
        if !constant_time_eq(expected.as_bytes(), sig.trim().as_bytes()) {
            return Err(err(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided",
            ));
        }
        return Ok(Identity::Owner);
    }

    let Some((ak, cred_date, cred_region, signed_names, expected_sig)) =
        parse_authorization(auth_header)
    else {
        return Err(err(
            400,
            "AuthorizationHeaderMalformed",
            "Malformed AWS4-HMAC-SHA256 Authorization header",
        ));
    };
    if ak != cfg.access_key {
        return Err(err(
            403,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist",
        ));
    }

    let amz_date = headers
        .iter()
        .find(|(k, _)| k == "x-amz-date")
        .map(|(_, v)| v.clone())
        .ok_or_else(|| err(403, "AccessDenied", "Missing x-amz-date header"))?;
    let (_, date_str) = parse_amz_datetime(&amz_date).ok_or_else(|| {
        err(
            403,
            "AuthorizationHeaderMalformed",
            "Invalid x-amz-date header",
        )
    })?;
    if cred_date != date_str {
        return Err(err(
            403,
            "SignatureDoesNotMatch",
            "Credential date does not match x-amz-date",
        ));
    }

    let c_query = canonical_query_from_pairs(&query.to_vec());
    let payload_hash = headers
        .iter()
        .find(|(k, _)| k == "x-amz-content-sha256")
        .map(|(_, v)| v.as_str())
        .unwrap_or(wasm_workers_rs::s3::UNSIGNED_PAYLOAD);

    let (computed, _) = compute_v4_signature(
        req.method().as_str(),
        &c_uri,
        &c_query,
        &headers,
        &signed_names,
        payload_hash,
        &cfg.secret_key,
        &cred_date,
        &cred_region,
        "s3",
        &amz_date,
    );
    if !constant_time_eq(computed.as_bytes(), expected_sig.as_bytes()) {
        return Err(err(
            403,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided",
        ));
    }

    Ok(Identity::Owner)
}

fn header_string_oss(req: &Request, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn hmac_sha1_b64(secret: &str, msg: &[u8]) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn is_oss_subresource(k: &str) -> bool {
    if k.starts_with("response-") || k.starts_with("x-oss-ac-") {
        return matches!(
            k,
            "response-content-type"
                | "response-content-language"
                | "response-expires"
                | "response-cache-control"
                | "response-content-disposition"
                | "response-content-encoding"
        ) || k.starts_with("x-oss-ac-");
    }
    matches!(
        k,
        "acl"
            | "append"
            | "bucketInfo"
            | "callback"
            | "callback-var"
            | "cname"
            | "comp"
            | "cors"
            | "delete"
            | "img"
            | "lifecycle"
            | "live"
            | "location"
            | "logging"
            | "objectMeta"
            | "partNumber"
            | "policy"
            | "position"
            | "qos"
            | "referer"
            | "replication"
            | "replicationLocation"
            | "replicationProgress"
            | "restore"
            | "security-token"
            | "status"
            | "style"
            | "styleName"
            | "symlink"
            | "tagging"
            | "uploadId"
            | "uploads"
            | "versionId"
            | "versioning"
            | "website"
            | "worm"
            | "x-oss-process"
    )
}

fn oss_canonical_resource(req: &Request, base: &str) -> String {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in req.query_pairs() {
        if is_oss_subresource(&k) {
            map.insert(k.clone(), v.clone());
        }
    }
    if map.is_empty() {
        return base.to_string();
    }
    let qs: Vec<String> = map
        .into_iter()
        .map(|(k, v)| if v.is_empty() { k } else { format!("{k}={v}") })
        .collect();
    format!("{base}?{}", qs.join("&"))
}

fn oss_string_to_sign(req: &Request, date_field: &str, base: &str) -> String {
    let mut oss_h: Vec<(String, String)> = Vec::new();
    for (k, v) in req.headers().iter() {
        let kl = k.as_str().to_ascii_lowercase();
        if kl.starts_with("x-oss-") {
            if let Ok(vs) = v.to_str() {
                oss_h.push((kl, vs.trim().to_string()));
            }
        }
    }
    oss_h.sort_by(|a, b| a.0.cmp(&b.0));
    oss_h.dedup_by(|a, b| a.0 == b.0);
    let canon_oss: String = oss_h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let md5 = header_string_oss(req, "content-md5").unwrap_or_default();
    let ctype = header_string_oss(req, "content-type").unwrap_or_default();
    let canon_res = oss_canonical_resource(req, base);
    format!(
        "{}\n{}\n{}\n{}\n{}{}",
        req.method().as_str(),
        md5,
        ctype,
        date_field,
        canon_oss,
        canon_res
    )
}

fn verify_oss_v1_presign(
    req: &Request,
    cfg: &AuthConfig,
    query: &[(String, String)],
    base: &str,
) -> Result<(), AuthError> {
    let get_q = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let ak = get_q("OSSAccessKeyId")
        .ok_or_else(|| err(403, "AccessDenied", "Missing OSSAccessKeyId"))?;
    if ak != cfg.access_key {
        return Err(err(
            403,
            "InvalidAccessKeyId",
            "The AccessKey ID you provided does not exist",
        ));
    }
    let expires_str =
        get_q("Expires").ok_or_else(|| err(403, "AccessDenied", "Missing Expires"))?;
    let expires_ts: i64 = expires_str
        .trim()
        .parse()
        .map_err(|_| err(403, "AccessDenied", "Invalid Expires parameter"))?;
    if unix_now() > expires_ts {
        return Err(err(403, "AccessDenied", "Request has expired"));
    }
    let sig = get_q("Signature").ok_or_else(|| err(403, "AccessDenied", "Missing Signature"))?;
    let string_to_sign = oss_string_to_sign(req, expires_str.trim(), base);
    let expected = hmac_sha1_b64(&cfg.secret_key, string_to_sign.as_bytes());
    if !constant_time_eq(expected.as_bytes(), sig.trim().as_bytes()) {
        return Err(err(
            403,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided",
        ));
    }
    Ok(())
}
