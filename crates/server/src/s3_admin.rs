use actix_web::{
    post,
    web::{Data, Json, ServiceConfig},
    HttpResponse,
};
use serde::Deserialize;
use serde_json::json;
use wws_router::manifest;

use crate::lab_bridge::{bridge_state, random_bridge_token};
use crate::releases::ReleaseContext;

const S3_WASM: &[u8] = include_bytes!("../../../vendor/s3/prebuilt/s3.wasm");

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct EnableS3Request {
    pub prefix: Option<String>,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub region: Option<String>,
    pub allow_anonymous: Option<bool>,
    pub data_dir: Option<String>,
    pub max_bucket_bytes: Option<u64>,
    pub max_bucket_objects: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_multipart_uploads: Option<u64>,
    pub max_parts_per_upload: Option<u32>,
    pub key_locks: Option<bool>,
    pub key_lock_timeout_ms: Option<u64>,
    pub lifecycle_auto_run: Option<bool>,
    pub lifecycle_interval_secs: Option<u64>,
    pub public_read_buckets: Option<String>,
    pub virtual_host_suffix: Option<String>,
    pub fault_injection: Option<bool>,
    pub fault_rules: Option<String>,
    pub profile: Option<String>,
    pub feature_flags: Option<std::collections::BTreeMap<String, bool>>,
}

/// Normalizes the S3 path prefix. `"/"` or `""` selects root mounting (`S3_PREFIX = ""`).
fn norm_prefix(raw: Option<&str>) -> Result<String, String> {
    let p = raw.unwrap_or("/s3").trim();
    let trimmed = p.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains("..")
        || trimmed.contains(' ')
        || trimmed.contains('\t')
        || trimmed.contains("//")
    {
        return Err("prefix contains invalid characters".into());
    }
    Ok(format!("/{trimmed}"))
}

fn s3_patterns(prefix: &str) -> Vec<String> {
    if prefix.is_empty() {
        vec!["/".to_string(), "/[...rest]".to_string()]
    } else {
        vec![prefix.to_string(), format!("{prefix}/[...rest]")]
    }
}

fn s3_endpoint_url(base: &str, prefix: &str) -> String {
    format!("{base}{prefix}")
}

fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn build_s3_config_toml(
    req: &EnableS3Request,
    prefix: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> String {
    let data_dir = toml_str(req.data_dir.as_deref().unwrap_or("s3"));
    let allow_anon = if req.allow_anonymous.unwrap_or(false) {
        "1"
    } else {
        "0"
    };
    let mut out = format!(
        "name = \"wws-s3\"\nversion = \"1\"\n\n[storage]\ndata_dir = {data_dir}\n\n[limits]\nrequest_timeout_ms = 120000\n\n[vars]\nS3_ROOT = \"/data\"\nS3_PREFIX = {}\nS3_ACCESS_KEY = {}\nS3_SECRET_KEY = {}\nS3_REGION = {}\nS3_ALLOW_ANONYMOUS = \"{allow_anon}\"\n",
        toml_str(prefix),
        toml_str(access_key),
        toml_str(secret_key),
        toml_str(region),
    );
    let fmt_u64 =
        |key: &str, v: Option<u64>| v.map(|v| format!("{key} = \"{v}\"\n")).unwrap_or_default();
    out.push_str(&fmt_u64("S3_MAX_BUCKET_BYTES", req.max_bucket_bytes));
    out.push_str(&fmt_u64("S3_MAX_BUCKET_OBJECTS", req.max_bucket_objects));
    out.push_str(&fmt_u64("S3_MAX_TOTAL_BYTES", req.max_total_bytes));
    out.push_str(&fmt_u64(
        "S3_MAX_MULTIPART_UPLOADS",
        req.max_multipart_uploads,
    ));
    out.push_str(&fmt_u64(
        "S3_MAX_PARTS_PER_UPLOAD",
        req.max_parts_per_upload.map(|v| v as u64),
    ));
    out.push_str(&fmt_u64("S3_KEY_LOCK_TIMEOUT_MS", req.key_lock_timeout_ms));
    if let Some(v) = req.key_locks {
        let s = if v { "1" } else { "0" };
        out.push_str(&format!("S3_KEY_LOCKS = \"{s}\"\n"));
    }
    if let Some(v) = req.lifecycle_auto_run {
        let s = if v { "1" } else { "0" };
        out.push_str(&format!("S3_LIFECYCLE_AUTO_RUN = \"{s}\"\n"));
    }
    out.push_str(&fmt_u64(
        "S3_LIFECYCLE_INTERVAL_SECS",
        req.lifecycle_interval_secs,
    ));
    if let Some(b) = req
        .public_read_buckets
        .as_deref()
        .filter(|b| !b.trim().is_empty())
    {
        out.push_str(&format!("S3_PUBLIC_READ_BUCKETS = {}\n", toml_str(b)));
    }
    if let Some(vh) = req
        .virtual_host_suffix
        .as_deref()
        .filter(|b| !b.trim().is_empty())
    {
        out.push_str(&format!("S3_VIRTUAL_HOST_SUFFIX = {}\n", toml_str(vh)));
    }
    if let Some(f) = req.fault_injection {
        let s = if f { "1" } else { "0" };
        out.push_str(&format!("S3_FAULT_INJECTION = \"{s}\"\n"));
    }
    if let Some(fr) = req.fault_rules.as_deref().filter(|b| !b.trim().is_empty()) {
        out.push_str(&format!("S3_FAULT_RULES = {}\n", toml_str(fr)));
    }
    if let Some(p) = req.profile.as_deref().filter(|b| !b.trim().is_empty()) {
        out.push_str(&format!("S3_EMULATE_PROFILE = {}\n", toml_str(p)));
    }
    if let Some(flags) = &req.feature_flags {
        for (k, v) in flags {
            if !k.is_empty()
                && k.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            {
                let env_key = format!("S3_FEAT_{}", k.to_ascii_uppercase());
                let val = if *v { "1" } else { "0" };
                out.push_str(&format!("{env_key} = \"{val}\"\n"));
            }
        }
    }
    out
}

fn bad_request(msg: String) -> HttpResponse {
    HttpResponse::BadRequest().json(json!({
        "ok": false,
        "error": { "code": "S3_CONFIG_INVALID", "message": msg }
    }))
}

/// Publishes the built-in S3 Wasm worker into `.wws/published` and binds
/// `<prefix>` and `<prefix>/[...rest]` on the business port (loopback testable).
#[post("/_api/v1/s3/enable")]
pub async fn enable_native_s3(
    ctx: Data<ReleaseContext>,
    req: Json<EnableS3Request>,
) -> HttpResponse {
    let prefix = match norm_prefix(req.prefix.as_deref()) {
        Ok(p) => p,
        Err(e) => return bad_request(e),
    };
    let access_key = req.access_key.as_deref().unwrap_or("wws-lab").to_string();
    let secret_key = req
        .secret_key
        .as_deref()
        .unwrap_or("wws-lab-secret")
        .to_string();
    let region = req.region.as_deref().unwrap_or("us-east-1").to_string();

    let _guard = ctx.publish_lock.lock().await;
    let toml_text = build_s3_config_toml(&req, &prefix, &access_key, &secret_key, &region);
    let rec = match manifest::upload_staging_artifact(
        &ctx.root_path,
        "wws-s3",
        S3_WASM,
        &toml_text,
        &ctx.project_config,
    ) {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::InternalServerError().json(json!({
                "ok": false,
                "error": { "code": "S3_STAGE_FAILED", "message": e }
            }));
        }
    };

    for pat in s3_patterns(&prefix) {
        if let Err(e) =
            manifest::publish_rule(&ctx.root_path, &pat, &rec.context_hash, &ctx.project_config)
        {
            return HttpResponse::InternalServerError().json(json!({
                "ok": false,
                "error": { "code": "S3_PUBLISH_FAILED", "message": e, "pattern": pat }
            }));
        }
    }

    let host_data_dir = ctx
        .root_path
        .join(".wws")
        .join("data")
        .join(req.data_dir.as_deref().unwrap_or("s3"));

    HttpResponse::Ok().json(json!({
        "ok": true,
        "scope": "native",
        "endpoint": s3_endpoint_url(&format!("http://127.0.0.1:{}", ctx.business_port), &prefix),
        "prefix": prefix,
        "patterns": s3_patterns(&prefix),
        "access_key": access_key,
        "secret_key": secret_key,
        "region": region,
        "context_hash": rec.context_hash,
        "version_tag": rec.version_tag,
        "host_data_dir": host_data_dir.display().to_string(),
        "env": {
            "S3_ENDPOINT": s3_endpoint_url(&format!("http://127.0.0.1:{}", ctx.business_port), &prefix),
            "S3_REGION": region,
            "S3_ACCESS_KEY": access_key,
            "S3_SECRET_KEY": secret_key,
        }
    }))
}

/// Configures the browser lab HTTP bridge (`<lab_origin>/s3/...` -> browser Wasm -> OPFS FS).
#[post("/_api/v1/s3/lab-bridge")]
pub async fn enable_lab_bridge(
    ctx: Data<ReleaseContext>,
    req: Json<EnableS3Request>,
) -> HttpResponse {
    let prefix = match norm_prefix(req.prefix.as_deref()) {
        Ok(p) => p,
        Err(e) => return bad_request(e),
    };
    let access_key = req.access_key.as_deref().unwrap_or("wws-lab").to_string();
    let secret_key = req
        .secret_key
        .as_deref()
        .unwrap_or("wws-lab-secret")
        .to_string();
    let region = req.region.as_deref().unwrap_or("us-east-1").to_string();
    let allow_anon = req.allow_anonymous.unwrap_or(false);

    let token = format!("{}{}", random_bridge_token(), random_bridge_token());
    let state = bridge_state();
    state.set_token(&token);
    let lab_origin = format!("http://127.0.0.1:{}", ctx.lab_port);

    HttpResponse::Ok().json(json!({
        "ok": true,
        "scope": "browser",
        "bridge_token": token,
        "lab_origin": lab_origin,
        "s3_wasm_url": format!("{lab_origin}/_lab/s3.wasm"),
        "endpoint": s3_endpoint_url(&lab_origin, &prefix),
        "prefix": prefix,
        "access_key": access_key,
        "secret_key": secret_key,
        "region": region,
        "backend": "OPFS (browser WASI FS)",
        "env": {
            "S3_ROOT": "/data",
            "S3_PREFIX": prefix,
            "S3_ACCESS_KEY": access_key,
            "S3_SECRET_KEY": secret_key,
            "S3_REGION": region,
            "S3_ALLOW_ANONYMOUS": if allow_anon { "1" } else { "0" },
        }
    }))
}

pub fn config_s3_handlers(cfg: &mut ServiceConfig) {
    cfg.service(enable_native_s3).service(enable_lab_bridge);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wws_worker::config::Config as WorkerConfig;

    #[test]
    fn s3_toml_escapes_strings_and_validates_prefix() {
        let req = EnableS3Request {
            prefix: Some("/my-s3/".to_string()),
            data_dir: Some("dir-with-\"quote\"".to_string()),
            ..Default::default()
        };
        let prefix = norm_prefix(req.prefix.as_deref()).unwrap();
        assert_eq!(prefix, "/my-s3");
        let toml_text = build_s3_config_toml(&req, &prefix, "ak\"x", "sk\\y", "us-east-1");
        let cfg: WorkerConfig = toml::from_str(&toml_text).expect("S3 config TOML must parse");
        assert_eq!(
            cfg.vars.get("S3_ACCESS_KEY").map(String::as_str),
            Some("ak\"x")
        );
        assert_eq!(
            cfg.vars.get("S3_SECRET_KEY").map(String::as_str),
            Some("sk\\y")
        );
        assert_eq!(cfg.storage.data_dir.as_deref(), Some("dir-with-\"quote\""));
        assert_eq!(cfg.limits.request_timeout_ms, 120_000);

        let req_flags = EnableS3Request {
            profile: Some("oss".to_string()),
            feature_flags: Some(
                [
                    ("multi_range".to_string(), true),
                    ("put_if_headers".to_string(), false),
                ]
                .into_iter()
                .collect(),
            ),
            ..Default::default()
        };
        let toml_flags = build_s3_config_toml(&req_flags, "/s3", "ak", "sk", "us-east-1");
        let cfg_flags: WorkerConfig = toml::from_str(&toml_flags).unwrap();
        assert_eq!(
            cfg_flags.vars.get("S3_EMULATE_PROFILE").map(String::as_str),
            Some("oss")
        );
        assert_eq!(
            cfg_flags
                .vars
                .get("S3_FEAT_MULTI_RANGE")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            cfg_flags
                .vars
                .get("S3_FEAT_PUT_IF_HEADERS")
                .map(String::as_str),
            Some("0")
        );

        assert_eq!(norm_prefix(Some("/")).unwrap(), "");
        assert_eq!(s3_patterns(""), vec!["/", "/[...rest]"]);
        assert!(norm_prefix(Some("/../bad")).is_err());
    }
}
