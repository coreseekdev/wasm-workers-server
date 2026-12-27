use crate::{read_small_body, S3Error, S3Server};
use std::fs;
use wasm_workers_rs::s3::{extract_blocks, extract_tag};
use wasm_workers_rs::web::{Body, Request};

struct CorsRule {
    allowed_origins: Vec<String>,
    allowed_methods: Vec<String>,
    allowed_headers: Vec<String>,
    expose_headers: Vec<String>,
    max_age: Option<String>,
}

fn parse_cors_rules(xml: &str) -> Option<Vec<CorsRule>> {
    let blocks = extract_blocks(xml, "CORSRule");
    if blocks.is_empty() {
        return None;
    }
    let mut rules = Vec::new();
    for b in blocks {
        let allowed_origins: Vec<String> = extract_blocks(b, "AllowedOrigin")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let allowed_methods: Vec<String> = extract_blocks(b, "AllowedMethod")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        if allowed_origins.is_empty() || allowed_methods.is_empty() {
            return None;
        }
        for m in &allowed_methods {
            if !matches!(m.as_str(), "GET" | "PUT" | "HEAD" | "POST" | "DELETE") {
                return None;
            }
        }
        let allowed_headers: Vec<String> = extract_blocks(b, "AllowedHeader")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let expose_headers: Vec<String> = extract_blocks(b, "ExposeHeader")
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let max_age = extract_tag(b, "MaxAgeSeconds").filter(|s| !s.is_empty());
        rules.push(CorsRule {
            allowed_origins,
            allowed_methods,
            allowed_headers,
            expose_headers,
            max_age,
        });
    }
    Some(rules)
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    // Case-insensitive glob with '*' (S3 CORS wildcard semantics).
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let v: Vec<char> = value.to_lowercase().chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star, mut match_pos) = (usize::MAX, 0usize);
    while vi < v.len() {
        if pi < p.len() && (p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            match_pos = vi;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            match_pos += 1;
            vi = match_pos;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn find_matching_rule<'a>(
    rules: &'a [CorsRule],
    origin: &str,
    method: &str,
    req_headers: Option<&str>,
) -> Option<(&'a CorsRule, bool)> {
    for r in rules {
        let origin_match = r
            .allowed_origins
            .iter()
            .any(|p| p == "*" || wildcard_match(p, origin));
        if !origin_match {
            continue;
        }
        if !r
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
        {
            continue;
        }
        let mut headers_ok = true;
        if let Some(rh) = req_headers {
            for h in rh.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let ok = r
                    .allowed_headers
                    .iter()
                    .any(|pat| pat == "*" || wildcard_match(pat, h));
                if !ok {
                    headers_ok = false;
                    break;
                }
            }
        }
        if !headers_ok {
            continue;
        }
        let wildcard_origin = r.allowed_origins.iter().any(|p| p == "*");
        return Some((r, wildcard_origin));
    }
    None
}

fn build_cors_headers(
    rule: &CorsRule,
    origin: &str,
    wildcard_origin: bool,
    is_preflight: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let allow_origin_val = if wildcard_origin && !is_preflight {
        "*".to_string()
    } else if wildcard_origin {
        origin.to_string()
    } else {
        origin.to_string()
    };
    out.push(("access-control-allow-origin".to_string(), allow_origin_val));
    out.push((
        "access-control-allow-methods".to_string(),
        rule.allowed_methods.join(","),
    ));
    if is_preflight && !rule.allowed_headers.is_empty() {
        out.push((
            "access-control-allow-headers".to_string(),
            rule.allowed_headers.join(","),
        ));
    }
    if !rule.expose_headers.is_empty() {
        out.push((
            "access-control-expose-headers".to_string(),
            rule.expose_headers.join(","),
        ));
    }
    if let Some(ma) = &rule.max_age {
        out.push(("access-control-max-age".to_string(), ma.clone()));
    }
    out.push(("vary".to_string(), "Origin".to_string()));
    out
}

fn plain_resp(status: u16, body: Vec<u8>, content_type: &str) -> http::Response<Body> {
    let mut b = http::Response::builder().status(status);
    if !content_type.is_empty() {
        b = b.header("content-type", content_type);
    }
    b.body(Body::from(body))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

use wasm_workers_rs::http;

pub(crate) fn handle_preflight(srv: &S3Server, req: &Request) -> http::Response<Body> {
    let origin = req.header("origin");
    let acrm = req.header("access-control-request-method");
    if origin.is_none() || acrm.is_none() {
        return plain_resp(400, b"Bad Request".to_vec(), "text/plain");
    }
    let origin = origin.unwrap();
    let acrm = acrm.unwrap();
    let (bucket, _) = srv.extract_bucket_key(req.path());
    let Some(bucket) = bucket.filter(|b| !b.is_empty()) else {
        return plain_resp(403, b"Forbidden".to_vec(), "text/plain");
    };
    let xml = fs::read_to_string(srv.cors_path(&bucket)).ok();
    let Some(xml) = xml else {
        return plain_resp(403, b"Forbidden".to_vec(), "text/plain");
    };
    let Some(rules) = parse_cors_rules(&xml) else {
        return plain_resp(403, b"Forbidden".to_vec(), "text/plain");
    };
    match find_matching_rule(
        &rules,
        &origin,
        acrm,
        req.header("access-control-request-headers"),
    ) {
        Some((rule, wildcard_origin)) => {
            let headers = build_cors_headers(rule, &origin, wildcard_origin, true);
            let mut builder = http::Response::builder().status(200);
            for (k, v) in headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            builder
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty()))
        }
        None => plain_resp(403, b"Forbidden".to_vec(), "text/plain"),
    }
}

pub(crate) fn apply_cors(
    srv: &S3Server,
    bucket: Option<&str>,
    req: &Request,
    resp: &mut http::Response<Body>,
) {
    let Some(origin) = req.header("origin") else {
        return;
    };
    // Skip preflight responses handled in handle_preflight (already have headers).
    if req.method() == http::Method::OPTIONS {
        return;
    }
    let bucket_cors_xml = bucket.and_then(|b| fs::read_to_string(srv.cors_path(b)).ok());
    if let Some(xml) = bucket_cors_xml {
        if let Some(rules) = parse_cors_rules(&xml) {
            // S3 matches Access-Control-Request-Method header when present, else actual method.
            let method_to_match = req
                .header("access-control-request-method")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| req.method().as_str());
            if let Some((rule, wildcard_origin)) =
                find_matching_rule(&rules, &origin, method_to_match, None)
            {
                let headers = build_cors_headers(rule, &origin, wildcard_origin, false);
                for (k, v) in headers {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        http::header::HeaderValue::from_str(&v),
                    ) {
                        resp.headers_mut().insert(hn, hv);
                    }
                }
            }
        }
        return;
    }

    // No bucket CORS configuration: optional global lab fallback for cross-origin SDK clients.
    let global = srv.cors_origin.trim();
    if global.is_empty() {
        return;
    }
    let val = if global == "*" { "*" } else { global };
    if let Ok(hv) = http::HeaderValue::from_str(val) {
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("access-control-allow-origin"),
            hv,
        );
    }
}

impl S3Server {
    pub(crate) fn put_bucket_cors(
        &self,
        req: &mut Request,
        bucket: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let body = read_small_body(req, 1024 * 1024)?;
        let text = String::from_utf8_lossy(&body).to_string();
        if parse_cors_rules(&text).is_none() {
            return Err(S3Error::new(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema"));
        }
        if let Some(dir) = self.cors_path(bucket).parent().map(|p| p.to_path_buf()) {
            fs::create_dir_all(dir).map_err(|e| crate::map_fs_err(e, bucket))?;
        }
        fs::write(self.cors_path(bucket), &body).map_err(|e| crate::map_fs_err(e, bucket))?;
        Ok(http::Response::builder()
            .status(200)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_bucket_cors(&self, bucket: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let raw = fs::read(self.cors_path(bucket)).map_err(|_| {
            S3Error::new(
                404,
                "NoSuchCORSConfiguration",
                "The CORS configuration does not exist",
            )
        })?;
        Ok(http::Response::builder()
            .status(200)
            .header("content-type", "application/xml")
            .body(Body::from(raw))
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn delete_bucket_cors(&self, bucket: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let _ = fs::remove_file(self.cors_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn put_public_access_block(
        &self,
        req: &mut Request,
        bucket: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let body = read_small_body(req, 1024 * 1024)?;
        let text = String::from_utf8_lossy(&body).to_string();
        let fields = [
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        ];
        let mut bools = Vec::new();
        for f in fields {
            let Some(v) = extract_tag(&text, f) else {
                return Err(S3Error::new(
                    400,
                    "InvalidArgument",
                    "PublicAccessBlockConfiguration requires all four boolean fields",
                ));
            };
            match v.trim() {
                "true" => bools.push(true),
                "false" => bools.push(false),
                _ => {
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "PublicAccessBlockConfiguration boolean field invalid",
                    ))
                }
            }
        }
        if let Some(dir) = self.pab_path(bucket).parent().map(|p| p.to_path_buf()) {
            fs::create_dir_all(dir).map_err(|e| crate::map_fs_err(e, bucket))?;
        }
        // Build clean canonical XML so boto3 parses all four fields predictably.
        let canonical = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PublicAccessBlockConfiguration>{}</PublicAccessBlockConfiguration>",
            fields
                .iter()
                .enumerate()
                .map(|(i, f)| format!("<{f}>{}</{f}>", bools[i]))
                .collect::<Vec<_>>()
                .join("")
        );
        fs::write(self.pab_path(bucket), canonical.as_bytes())
            .map_err(|e| crate::map_fs_err(e, bucket))?;
        Ok(http::Response::builder()
            .status(200)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let raw = fs::read(self.pab_path(bucket)).map_err(|_| {
            S3Error::new(
                404,
                "NoSuchPublicAccessBlockConfiguration",
                "The public access block configuration was not found",
            )
        })?;
        Ok(http::Response::builder()
            .status(200)
            .header("content-type", "application/xml")
            .body(Body::from(raw))
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn delete_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let _ = fs::remove_file(self.pab_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }
}
