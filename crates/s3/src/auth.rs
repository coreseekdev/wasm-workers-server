use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha1::Sha1;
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

pub fn verify_request(req: &Request, cfg: &AuthConfig) -> Result<(), AuthError> {
    if cfg.allow_anonymous {
        return Ok(());
    }
    let query = req.query_pairs();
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
        return Ok(());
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
        return Ok(());
    }

    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(403, "AccessDenied", "Missing Authorization header"))?;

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

    Ok(())
}
