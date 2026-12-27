pub mod auth;
mod checksum;
mod cors;
mod guard;
mod lifecycle;
mod listing;
mod multipart;
mod object;
mod policy;
mod post;
mod profile;
mod tagging;

pub use guard::{FaultConfig, KeyLock, LimitsConfig};
pub use lifecycle::LifecycleRunStats;
pub use profile::{EmulateProfile, FeatureFlags};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{extract_tag, percent_decode, sha256_hex, unix_now, xml_tag, S3_XMLNS};
use wasm_workers_rs::web::{self, Body};

pub(crate) const TMP_PREFIX: &str = ".wws-tmp-";
pub(crate) const OWNER_ID: &str = "wws-local";
pub(crate) const OWNER_NAME: &str = "wws";

pub(crate) fn random_hex(n: usize) -> String {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        #[link(wasm_import_module = "wasi_snapshot_preview1")]
        extern "C" {
            fn random_get(ptr: i32, len: i32) -> i32;
        }
        let mut buf = vec![0u8; n];
        if random_get(buf.as_mut_ptr() as i32, buf.len() as i32) == 0 {
            return hex::encode(buf);
        }
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let now = unix_now() as u64;
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let seed = format!("{now}-{seq}-{}", sha256_hex(&now.to_le_bytes()));
    let mut out = String::new();
    let mut counter = 0u32;
    while out.len() < n * 2 {
        out.push_str(&sha256_hex(format!("{seed}-{counter}").as_bytes()));
        counter += 1;
    }
    out.truncate(n * 2);
    out
}

#[derive(Debug, Clone)]
pub struct S3Error {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub resource: String,
    pub header_name: Option<String>,
}

impl S3Error {
    pub(crate) fn new(status: u16, code: &str, message: &str) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.to_string(),
            resource: String::new(),
            header_name: None,
        }
    }

    pub(crate) fn with_header_name(mut self, name: &str) -> Self {
        self.header_name = Some(name.to_string());
        self
    }

    pub(crate) fn with_res(mut self, r: String) -> Self {
        self.resource = r;
        self
    }

    pub(crate) fn no_bucket(bucket: &str) -> Self {
        Self::new(404, "NoSuchBucket", "The specified bucket does not exist")
            .with_res(format!("/{bucket}"))
    }

    pub(crate) fn no_key(bucket: &str, key: &str) -> Self {
        Self::new(404, "NoSuchKey", "The specified key does not exist")
            .with_res(format!("/{bucket}/{key}"))
    }

    pub(crate) fn no_upload() -> Self {
        Self::new(404, "NoSuchUpload", "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.")
    }

    pub(crate) fn precondition_failed(msg: &str) -> Self {
        Self::new(412, "PreconditionFailed", msg)
    }

    pub(crate) fn to_response(&self, is_head: bool, request_id: &str) -> http::Response<Body> {
        let builder = http::Response::builder()
            .status(self.status)
            .header("content-type", "application/xml")
            .header("x-amz-request-id", request_id)
            .header("x-amz-error-code", self.code.as_str())
            .header("x-amz-error-message", self.message.as_str());
        if is_head || self.status == 304 {
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty()));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error>{}{}{}{}{}</Error>",
            xml_tag("Code", &self.code),
            xml_tag("Message", &self.message),
            self.header_name
                .as_deref()
                .map(|h| xml_tag("Header", h))
                .unwrap_or_default(),
            if self.resource.is_empty() {
                String::new()
            } else {
                xml_tag("Resource", &self.resource)
            },
            xml_tag("RequestId", request_id),
        );
        builder
            .body(Body::from(xml))
            .unwrap_or_else(|_| http::Response::new(Body::empty()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct ObjectMeta {
    pub key: String,
    pub etag: String,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub user_metadata: BTreeMap<String, String>,
    #[serde(default = "default_storage_class")]
    pub storage_class: String,
    #[serde(default)]
    pub cache_control: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub content_encoding: Option<String>,
    #[serde(default)]
    pub content_disposition: Option<String>,
    #[serde(default)]
    pub content_language: Option<String>,
    #[serde(default)]
    pub part_sizes: Vec<u64>,
    #[serde(default)]
    pub checksum: Option<(String, String)>,
    #[serde(default)]
    pub checksum_type: Option<String>,
    #[serde(default)]
    pub part_checksums: Vec<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub crc64ecma: Option<u64>,
}

fn default_content_type() -> String {
    "application/octet-stream".to_string()
}
fn default_storage_class() -> String {
    "STANDARD".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UploadInfo {
    pub upload_id: String,
    pub bucket: String,
    pub key: String,
    pub content_type: String,
    #[serde(default)]
    pub user_metadata: BTreeMap<String, String>,
    pub initiated: i64,
    #[serde(default)]
    pub cache_control: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub content_encoding: Option<String>,
    #[serde(default)]
    pub content_disposition: Option<String>,
    #[serde(default)]
    pub content_language: Option<String>,
    #[serde(default)]
    pub checksum_algorithm: Option<String>,
    #[serde(default)]
    pub checksum_type: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PartMeta {
    pub etag: String,
    pub size: u64,
    pub key: String,
    #[serde(default)]
    pub checksum_value: Option<String>,
    #[serde(default)]
    pub crc64ecma: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CompletedUploadRecord {
    pub etag: String,
    pub xml: String,
    #[serde(default)]
    pub checksum_header: Option<(String, String)>,
}

pub struct S3Server {
    pub root: PathBuf,
    pub s3_prefix: String,
    pub auth: auth::AuthConfig,
    pub min_part_size: u64,
    pub max_object_size: u64,
    pub cors_origin: String,
    pub location_constraint: String,
    pub limits: guard::LimitsConfig,
    pub fault: guard::FaultConfig,
    pub lifecycle_auto_run: bool,
    pub lifecycle_interval_secs: u64,
    pub public_read_buckets: Vec<String>,
    pub virtual_host_suffix: Option<String>,
    pub features: FeatureFlags,
    pub profile_header_switch: bool,
}

impl S3Server {
    pub fn from_env() -> Self {
        let root = std::env::var("S3_ROOT").unwrap_or_else(|_| "/data".to_string());
        let raw_prefix = std::env::var("S3_PREFIX").unwrap_or_else(|_| "/s3".to_string());
        let s3_prefix = normalize_prefix(&raw_prefix);
        let access_key = std::env::var("S3_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .unwrap_or_else(|_| "wws-lab".to_string());
        let secret_key = std::env::var("S3_SECRET_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .unwrap_or_else(|_| "wws-lab-secret".to_string());
        let region = std::env::var("S3_REGION").unwrap_or_else(|_| "us-east-1".to_string());
        let allow_anonymous = matches!(
            std::env::var("S3_ALLOW_ANONYMOUS").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );
        let min_part_size = std::env::var("S3_MIN_PART_SIZE_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5 * 1024 * 1024);
        Self::new(
            root,
            s3_prefix,
            access_key,
            secret_key,
            region,
            allow_anonymous,
            min_part_size,
        )
    }

    fn with_env_extras(mut self) -> Self {
        self.cors_origin = std::env::var("S3_CORS_ORIGIN").unwrap_or_else(|_| "*".to_string());
        self.location_constraint =
            std::env::var("S3_LOCATION_CONSTRAINT").unwrap_or_else(|_| "default".to_string());
        let env_u64 = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
        self.limits.max_bucket_bytes = env_u64("S3_MAX_BUCKET_BYTES").unwrap_or(0);
        self.limits.max_bucket_objects = env_u64("S3_MAX_BUCKET_OBJECTS").unwrap_or(0);
        self.limits.max_total_bytes = env_u64("S3_MAX_TOTAL_BYTES").unwrap_or(0);
        self.limits.max_active_multipart_uploads = env_u64("S3_MAX_MULTIPART_UPLOADS").unwrap_or(0);
        if let Some(v) = env_u64("S3_MAX_PARTS_PER_UPLOAD") {
            self.limits.max_parts_per_upload = v.clamp(1, 10_000) as u32;
        }
        self.limits.key_locks = !matches!(
            std::env::var("S3_KEY_LOCKS").as_deref(),
            Ok("0") | Ok("false") | Ok("FALSE")
        );
        self.limits.key_lock_timeout_ms = env_u64("S3_KEY_LOCK_TIMEOUT_MS").unwrap_or(10_000);
        self.limits.key_lock_stale_ms = env_u64("S3_KEY_LOCK_STALE_MS").unwrap_or(60_000);

        let fault_enabled = matches!(
            std::env::var("S3_FAULT_INJECTION").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );
        self.fault = guard::FaultConfig::from_env_str(
            fault_enabled,
            std::env::var("S3_FAULT_RULES").ok().as_deref(),
        );
        self.lifecycle_auto_run = !matches!(
            std::env::var("S3_LIFECYCLE_AUTO_RUN").as_deref(),
            Ok("0") | Ok("false") | Ok("FALSE")
        );
        self.lifecycle_interval_secs = env_u64("S3_LIFECYCLE_INTERVAL_SECS").unwrap_or(60);
        self.public_read_buckets = std::env::var("S3_PUBLIC_READ_BUCKETS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|b| b.trim().to_string())
                    .filter(|b| !b.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        self.features = FeatureFlags::from_env();
        self.profile_header_switch = !matches!(
            std::env::var("S3_PROFILE_HEADER_SWITCH").as_deref(),
            Ok("0") | Ok("false") | Ok("FALSE")
        );
        self.virtual_host_suffix = std::env::var("S3_VIRTUAL_HOST_SUFFIX")
            .ok()
            .map(|s| {
                s.trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty());
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root: impl Into<PathBuf>,
        s3_prefix: String,
        access_key: String,
        secret_key: String,
        region: String,
        allow_anonymous: bool,
        min_part_size: u64,
    ) -> Self {
        Self {
            root: root.into(),
            s3_prefix: normalize_prefix(&s3_prefix),
            auth: auth::AuthConfig {
                access_key,
                secret_key,
                region,
                allow_anonymous,
            },
            min_part_size,
            max_object_size: 5 * 1024 * 1024 * 1024,
            cors_origin: String::new(),
            location_constraint: String::new(),
            limits: guard::LimitsConfig::default(),
            fault: guard::FaultConfig::default(),
            lifecycle_auto_run: true,
            lifecycle_interval_secs: 60,
            public_read_buckets: Vec::new(),
            virtual_host_suffix: None,
            features: FeatureFlags::for_profile(EmulateProfile::S3),
            profile_header_switch: true,
        }
        .with_env_extras()
    }

    pub(crate) fn buckets_dir(&self) -> PathBuf {
        self.root.join("buckets")
    }
    pub(crate) fn bucket_dir(&self, bucket: &str) -> PathBuf {
        self.buckets_dir().join(bucket)
    }
    pub(crate) fn object_data_path(&self, bucket: &str, key: &str) -> PathBuf {
        self.bucket_dir(bucket).join(sha256_hex(key.as_bytes()))
    }
    pub(crate) fn meta_path(&self, bucket: &str, key: &str) -> PathBuf {
        self.meta_bucket_dir(bucket)
            .join(format!("{}.json", sha256_hex(key.as_bytes())))
    }
    pub(crate) fn meta_bucket_dir(&self, bucket: &str) -> PathBuf {
        self.root.join("meta").join(bucket)
    }
    pub(crate) fn cors_path(&self, bucket: &str) -> PathBuf {
        self.root.join("cors").join(format!("{bucket}.xml"))
    }
    pub(crate) fn pab_path(&self, bucket: &str) -> PathBuf {
        self.root.join("pab").join(format!("{bucket}.xml"))
    }
    pub(crate) fn location_path(&self, bucket: &str) -> PathBuf {
        self.root.join("location").join(format!("{bucket}.txt"))
    }
    pub(crate) fn multipart_root(&self) -> PathBuf {
        self.root.join("multipart")
    }
    pub(crate) fn upload_dir(&self, upload_id: &str) -> PathBuf {
        self.multipart_root().join(sha256_hex(upload_id.as_bytes()))
    }
    pub(crate) fn done_upload_path(&self, upload_id: &str) -> PathBuf {
        self.root
            .join("multipart_done")
            .join(format!("{}.json", sha256_hex(upload_id.as_bytes())))
    }

    /// Splits a raw (still percent-encoded) request path into (bucket, key) after stripping `s3_prefix`.
    pub(crate) fn extract_bucket_key(&self, raw_path: &str) -> (Option<String>, Option<String>) {
        let rel_raw = if self.s3_prefix.is_empty() {
            raw_path.trim_start_matches('/').to_string()
        } else if raw_path == self.s3_prefix {
            String::new()
        } else if let Some(r) = raw_path.strip_prefix(&format!("{}/", self.s3_prefix)) {
            r.to_string()
        } else {
            return (None, None);
        };
        let rel = percent_decode(&rel_raw, false);
        match rel.find('/') {
            Some(idx) => {
                let b = rel[..idx].to_string();
                let k = &rel[idx + 1..];
                (
                    Some(b),
                    if k.is_empty() {
                        None
                    } else {
                        Some(k.to_string())
                    },
                )
            }
            None => (Some(rel), None),
        }
    }

    fn virtual_host_bucket(&self, req: &web::Request) -> Option<String> {
        let sfx = self.virtual_host_suffix.as_ref()?;
        let host_raw = header_string(req, "host")?;
        let host = host_raw
            .trim()
            .to_ascii_lowercase()
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        let suffix_dot = format!(".{sfx}");
        let vbucket = host.strip_suffix(&suffix_dot)?;
        if vbucket.is_empty() || vbucket.contains('.') {
            return None;
        }
        Some(vbucket.to_string())
    }

    pub(crate) fn extract_request_bucket_key(
        &self,
        req: &web::Request,
    ) -> (Option<String>, Option<String>) {
        if let Some(vbucket) = self.virtual_host_bucket(req) {
            let raw_path = req.path();
            let rel_raw = if self.s3_prefix.is_empty() {
                raw_path.trim_start_matches('/').to_string()
            } else if raw_path == self.s3_prefix {
                String::new()
            } else if let Some(r) = raw_path.strip_prefix(&format!("{}/", self.s3_prefix)) {
                r.to_string()
            } else {
                return self.extract_bucket_key(raw_path);
            };
            let key = percent_decode(&rel_raw, false);
            return (Some(vbucket), if key.is_empty() { None } else { Some(key) });
        }
        self.extract_bucket_key(req.path())
    }

    pub fn features_for(&self, req: &web::Request) -> FeatureFlags {
        profile::features_for_request(&self.features, req, self.profile_header_switch)
    }

    fn oss_canonical_base(
        &self,
        req: &web::Request,
        bucket: Option<&str>,
        key: Option<&str>,
    ) -> String {
        let raw_path = req.path();
        if self.virtual_host_bucket(req).is_some() {
            let rel = if self.s3_prefix.is_empty() {
                raw_path.trim_start_matches('/').to_string()
            } else if let Some(r) = raw_path.strip_prefix(&format!("{}/", self.s3_prefix)) {
                r.to_string()
            } else {
                String::new()
            };
            let b = bucket.unwrap_or("");
            return if rel.is_empty() {
                format!("/{b}/")
            } else {
                format!("/{b}/{rel}")
            };
        }
        let rel_raw = if self.s3_prefix.is_empty() {
            raw_path.trim_start_matches('/').to_string()
        } else if raw_path == self.s3_prefix {
            String::new()
        } else if let Some(r) = raw_path.strip_prefix(&format!("{}/", self.s3_prefix)) {
            r.to_string()
        } else {
            raw_path.trim_start_matches('/').to_string()
        };
        match (bucket, key) {
            (None, _) => "/".to_string(),
            (Some(b), None) => format!("/{b}/"),
            (Some(_), Some(_)) => format!("/{rel_raw}"),
        }
    }

    pub fn handle(&self, req: web::Request) -> http::Response<Body> {
        let feats = self.features_for(&req);
        let is_head = req.method() == http::Method::HEAD;
        let is_obj_method = matches!(req.method().as_str(), "GET" | "HEAD");
        let key_opt = self.extract_request_bucket_key(&req).1;
        let mut resp = self.handle_inner(req);
        if feats.oss_vendor_headers {
            let rid = resp
                .headers()
                .get("x-amz-request-id")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_else(|| random_hex(16).to_ascii_uppercase());
            object::insert_h(&mut resp, "x-oss-request-id", &rid);
            object::insert_h(&mut resp, "server", "AliyunOSS");
            let st = resp.status().as_u16();
            if is_obj_method && key_opt.is_some() && (st == 200 || st == 206) {
                object::insert_h(&mut resp, "x-oss-object-type", "Normal");
                if is_head && st == 200 {
                    object::insert_h(&mut resp, "x-oss-storage-class", "Standard");
                }
            }
            let is_xml = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.contains("xml"))
                .unwrap_or(false);
            if is_xml && !is_head && st != 304 {
                let (parts, mut body) = resp.into_parts();
                let mut raw = Vec::new();
                if std::io::Read::read_to_end(&mut body, &mut raw).is_ok() {
                    let ns_decl = format!(" xmlns=\"{S3_XMLNS}\"");
                    let text = String::from_utf8_lossy(&raw).replace(&ns_decl, "");
                    let bytes = text.into_bytes();
                    let mut rebuilt = http::Response::from_parts(parts, Body::from(bytes.clone()));
                    object::insert_h(&mut rebuilt, "content-length", &bytes.len().to_string());
                    resp = rebuilt;
                } else {
                    resp = http::Response::from_parts(parts, body);
                }
            }
        }
        resp
    }

    fn handle_inner(&self, mut req: web::Request) -> http::Response<Body> {
        let request_id = random_hex(16);
        let is_head = req.method() == http::Method::HEAD;
        let _ = fs::create_dir_all(self.buckets_dir());

        let (bucket_hint, key_hint) = self.extract_request_bucket_key(&req);

        if req.method() == http::Method::OPTIONS {
            let mut resp = cors::handle_preflight(self, &req);
            set_request_id(&mut resp, &request_id);
            return resp;
        }

        let q_pairs: Vec<(String, String)> = req.query_pairs().to_vec();
        let is_form_post = req.method() == http::Method::POST
            && key_hint.is_none()
            && bucket_hint.is_some()
            && !q_pairs.iter().any(|(k, _)| {
                matches!(
                    k.as_str(),
                    "delete" | "uploads" | "uploadId" | "lifecycle-run" | "tagging"
                )
            });

        let feats = self.features_for(&req);
        let mut identity = policy::Identity::Anonymous;
        if !is_form_post {
            let oss_base =
                self.oss_canonical_base(&req, bucket_hint.as_deref(), key_hint.as_deref());
            match auth::verify_request(&req, &self.auth, feats.oss_v1_auth, &oss_base) {
                Ok(id) => identity = id,
                Err(ae) => {
                    let e = S3Error::new(ae.status, &ae.code, &ae.message)
                        .with_res(req.path().to_string());
                    let mut resp = e.to_response(is_head, &request_id);
                    cors::apply_cors(self, bucket_hint.as_deref(), &req, &mut resp);
                    return resp;
                }
            }
            if let Err(e) =
                self.authorize_request(identity, &req, bucket_hint.as_deref(), key_hint.as_deref())
            {
                let mut resp = e.to_response(is_head, &request_id);
                cors::apply_cors(self, bucket_hint.as_deref(), &req, &mut resp);
                return resp;
            }
        }

        let route_result = self.route(&mut req, bucket_hint.clone(), key_hint, identity);
        let mut resp = match route_result {
            Ok(r) => r,
            Err(e) => e.to_response(is_head, &request_id),
        };
        cors::apply_cors(self, bucket_hint.as_deref(), &req, &mut resp);
        set_request_id(&mut resp, &request_id);
        resp
    }

    fn route(
        &self,
        req: &mut web::Request,
        bucket_hint: Option<String>,
        key_hint: Option<String>,
        identity: policy::Identity,
    ) -> Result<http::Response<Body>, S3Error> {
        let raw_path = req.path().to_string();
        if !self.s3_prefix.is_empty()
            && raw_path != self.s3_prefix
            && !raw_path.starts_with(&format!("{}/", self.s3_prefix))
        {
            return Err(S3Error::new(
                404,
                "InvalidRequest",
                "request path is outside the configured S3 prefix",
            )
            .with_res(raw_path));
        }
        let bucket = bucket_hint.filter(|b| !b.is_empty());
        let key_opt = key_hint;
        let method = req.method().as_str().to_string();

        let feats = self.features_for(req);
        let q: Vec<(String, String)> = req.query_pairs().to_vec();
        let has_q = |name: &str| q.iter().any(|(k, _)| k == name);
        let get_q = |name: &str| q.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        let has_noncore_subresource = [
            "acl",
            "policyStatus",
            "logging",
            "versioning",
            "replication",
            "encryption",
            "object-lock",
            "retention",
            "legalHold",
            "website",
            "cors_",
            "accelerate",
            "requestPayment",
            "notification",
            "metrics",
            "analytics",
            "inventory",
            "ownershipControls",
            "intelligent-tiering",
            "access-point",
        ]
        .iter()
        .any(|s| has_q(s));

        if let Some(bucket) = bucket {
            validate_bucket_name(&bucket)?;
            let res_path = format!(
                "/{bucket}{}",
                key_opt
                    .as_deref()
                    .map(|k| format!("/{k}"))
                    .unwrap_or_default()
            );
            if method == "GET" {
                self.maybe_auto_run_lifecycle(&bucket);
            }
            if let Some(key) = key_opt {
                if !is_valid_object_key(&key) {
                    return Err(S3Error::new(
                        400,
                        "InvalidURI",
                        "Couldn't parse the specified URI.",
                    )
                    .with_res(res_path));
                }
                return match method.as_str() {
                    "GET" => {
                        if has_q("tagging") {
                            self.get_object_tagging(req, &bucket, &key, &res_path)
                        } else if has_q("attributes")
                            || req.headers().get("x-amz-object-attributes").is_some()
                        {
                            self.get_object_attributes(&req, &bucket, &key, &res_path)
                        } else if has_q("uploadId") {
                            let uid = get_q("uploadId").unwrap_or_default();
                            self.list_parts(&bucket, &key, &uid, &res_path)
                        } else if has_q("partNumber") {
                            let pn: u32 = get_q("partNumber")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            self.get_or_head_part(&req, &bucket, &key, pn, false, identity)
                        } else {
                            self.get_or_head_object(req, &bucket, &key, false, identity)
                        }
                    }
                    "HEAD" => {
                        if has_q("partNumber") {
                            let pn: u32 = get_q("partNumber")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            self.get_or_head_part(req, &bucket, &key, pn, true, identity)
                        } else {
                            self.get_or_head_object(req, &bucket, &key, true, identity)
                        }
                    }
                    "PUT" => {
                        if has_q("tagging") {
                            self.put_object_tagging(req, &bucket, &key, &res_path)
                        } else if has_q("partNumber") && has_q("uploadId") {
                            let pn: u32 = get_q("partNumber")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let uid = get_q("uploadId").unwrap_or_default();
                            if req.headers().get("x-amz-copy-source").is_some()
                                || (feats.oss_copy_headers
                                    && req.headers().get("x-oss-copy-source").is_some())
                            {
                                self.upload_part_copy(req, &bucket, &key, &uid, pn, &res_path)
                            } else {
                                self.upload_part(req, &bucket, &key, &uid, pn, &res_path)
                            }
                        } else if req.headers().get("x-amz-copy-source").is_some()
                            || (feats.oss_copy_headers
                                && req.headers().get("x-oss-copy-source").is_some())
                        {
                            self.copy_object(req, &bucket, &key, &res_path)
                        } else if has_q("acl") {
                            Err(S3Error::new(
                                501,
                                "NotImplemented",
                                "ACL API is not enabled in minimal S3",
                            ))
                        } else {
                            self.put_object(req, &bucket, &key, &res_path)
                        }
                    }
                    "POST" => {
                        if has_q("uploads") {
                            self.create_multipart_upload(req, &bucket, &key, &res_path)
                        } else if has_q("uploadId") {
                            let uid = get_q("uploadId").unwrap_or_default();
                            self.complete_multipart_upload(req, &bucket, &key, &uid, &res_path)
                        } else {
                            Err(
                                S3Error::new(400, "InvalidArgument", "Unsupported POST operation")
                                    .with_res(res_path),
                            )
                        }
                    }
                    "DELETE" => {
                        if has_q("tagging") {
                            self.delete_object_tagging(&bucket, &key, &res_path)
                        } else if has_q("uploadId") {
                            let uid = get_q("uploadId").unwrap_or_default();
                            self.abort_multipart_upload(&bucket, &key, &uid)
                        } else {
                            self.delete_object(req, &bucket, &key)
                        }
                    }
                    _ => Err(S3Error::new(
                        405,
                        "MethodNotAllowed",
                        "HTTP method not supported on object resource",
                    )
                    .with_res(res_path)),
                };
            }

            // Bucket-level operations with explicit subresources.
            if method == "GET" {
                if has_q("tagging") {
                    return self.get_bucket_tagging(&bucket, &res_path);
                }
                if has_q("policy") {
                    return self.get_bucket_policy(&bucket, &res_path);
                }
                if has_q("lifecycle") {
                    return self.get_bucket_lifecycle(&bucket, &res_path);
                }
                if has_q("cors") {
                    return self.get_bucket_cors(&bucket);
                }
                if has_q("publicAccessBlock") {
                    return self.get_public_access_block(&bucket);
                }
                if has_q("location") {
                    return self.get_bucket_location(&bucket);
                }
                if has_q("versions") {
                    return self.list_object_versions(&bucket, req, &res_path);
                }
                if has_q("uploads") {
                    return self.list_multipart_uploads(&bucket, &res_path);
                }
                if has_noncore_subresource || has_q("cors_") {
                    return Err(S3Error::new(
                        501,
                        "NotImplemented",
                        "bucket subresource not implemented",
                    ));
                }
                return self.list_objects(&bucket, req, &res_path);
            }
            if method == "HEAD" {
                return self.head_bucket(&bucket, &res_path);
            }
            if method == "PUT" {
                if has_q("tagging") {
                    return self.put_bucket_tagging(req, &bucket, &res_path);
                }
                if has_q("policy") {
                    return self.put_bucket_policy(req, &bucket, &res_path);
                }
                if has_q("lifecycle") {
                    return self.put_bucket_lifecycle(req, &bucket, &res_path);
                }
                if has_q("cors") {
                    return self.put_bucket_cors(req, &bucket);
                }
                if has_q("publicAccessBlock") {
                    return self.put_public_access_block(req, &bucket);
                }
                if has_noncore_subresource {
                    return Err(S3Error::new(
                        501,
                        "NotImplemented",
                        "bucket subresource not implemented",
                    ));
                }
                return self.create_bucket(req, &bucket, &res_path);
            }
            if method == "DELETE" {
                if has_q("tagging") {
                    return self.delete_bucket_tagging(&bucket, &res_path);
                }
                if has_q("policy") {
                    return self.delete_bucket_policy(&bucket, &res_path);
                }
                if has_q("lifecycle") {
                    return self.delete_bucket_lifecycle(&bucket, &res_path);
                }
                if has_q("cors") {
                    return self.delete_bucket_cors(&bucket);
                }
                if has_q("publicAccessBlock") {
                    return self.delete_public_access_block(&bucket);
                }
                if has_noncore_subresource {
                    return Err(S3Error::new(
                        501,
                        "NotImplemented",
                        "bucket subresource not implemented",
                    ));
                }
                return self.delete_bucket(&bucket);
            }
            if method == "POST" {
                if has_q("lifecycle-run") {
                    return self.run_lifecycle_now(&bucket, &res_path);
                }
                if has_q("delete") {
                    return self.delete_objects_batch(req, &bucket, &res_path);
                }
                if has_noncore_subresource {
                    return Err(S3Error::new(
                        501,
                        "NotImplemented",
                        "bucket POST subresource not implemented",
                    ));
                }
                return post::handle_post_object(self, req, &bucket, &res_path);
            }
            return Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "HTTP method not supported on bucket resource",
            )
            .with_res(res_path));
        }

        if method == "GET" {
            return self.list_buckets(req);
        }
        Err(S3Error::new(
            405,
            "MethodNotAllowed",
            "Only GET is supported on the S3 root",
        ))
    }

    pub(crate) fn ensure_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        if !self.bucket_dir(bucket).is_dir() {
            return Err(S3Error::no_bucket(bucket));
        }
        Ok(())
    }

    fn create_bucket(
        &self,
        req: &mut web::Request,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let dir = self.bucket_dir(bucket);
        if dir.is_dir() {
            // Same-owner idempotent CreateBucket: keep existing objects untouched.
            return Ok(http::Response::builder()
                .status(200)
                .header("location", format!("/{bucket}"))
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty())));
        }
        fs::create_dir_all(&dir).map_err(|e| map_fs_err(e, res_path))?;
        let _ = fs::create_dir_all(self.meta_bucket_dir(bucket));

        let body_bytes = read_small_body(req, 1024 * 1024).unwrap_or_default();
        let mut loc = self.location_constraint.clone();
        if let Some(lc) = extract_tag(&String::from_utf8_lossy(&body_bytes), "LocationConstraint") {
            if !lc.is_empty() {
                loc = lc;
            }
        }
        if let Some(p) = self.location_path(bucket).parent().map(|p| p.to_path_buf()) {
            let _ = fs::create_dir_all(p);
        }
        let _ = fs::write(self.location_path(bucket), loc.as_bytes());

        Ok(http::Response::builder()
            .status(200)
            .header("location", format!("/{bucket}"))
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn head_bucket(&self, bucket: &str, res_path: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        Ok(http::Response::builder()
            .status(200)
            .header("content-length", "0")
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn delete_bucket(&self, bucket: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        if !self.bucket_is_empty(bucket)? {
            return Err(S3Error::new(
                409,
                "BucketNotEmpty",
                "The bucket you tried to delete is not empty",
            ));
        }
        let dir = self.bucket_dir(bucket);
        fs::remove_dir(&dir).map_err(|e| {
            if e.raw_os_error() == Some(39) {
                S3Error::new(
                    409,
                    "BucketNotEmpty",
                    "The bucket you tried to delete is not empty",
                )
            } else {
                map_fs_err(e, bucket)
            }
        })?;
        let _ = fs::remove_dir_all(self.meta_bucket_dir(bucket));
        let _ = fs::remove_file(self.cors_path(bucket));
        let _ = fs::remove_file(self.pab_path(bucket));
        let _ = fs::remove_file(self.location_path(bucket));
        let _ = fs::remove_file(self.bucket_tagging_path(bucket));
        let _ = fs::remove_file(self.policy_path(bucket));
        let _ = fs::remove_file(self.lifecycle_path(bucket));
        let _ = fs::remove_file(self.lifecycle_state_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn get_bucket_location(&self, bucket: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let loc = fs::read_to_string(self.location_path(bucket))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.location_constraint.clone());
        Ok(http::Response::builder()
            .status(200)
            .header("content-type", "application/xml")
            .body(Body::from(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><LocationConstraint xmlns=\"{S3_XMLNS}\">{}</LocationConstraint>",
                xml_tag_text(&loc)
            )))
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn delete_objects_batch(
        &self,
        req: &mut web::Request,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let bytes = read_small_body(req, 32 * 1024 * 1024)?;
        let xml = String::from_utf8_lossy(&bytes).to_string();
        let quiet = extract_tag(&xml, "Quiet")
            .map(|q| q.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let blocks = wasm_workers_rs::s3::extract_blocks(&xml, "Object");
        if blocks.len() > 1000 {
            return Err(S3Error::new(
                400,
                "MalformedXML",
                "The XML you provided was not well-formed: too many keys in Delete (max 1000).",
            )
            .with_res(res_path.to_string()));
        }
        let mut out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"{S3_XMLNS}\">"
        );
        for obj_block in blocks {
            if let Some(key) = extract_tag(obj_block, "Key") {
                if validate_object_key(&key).is_ok() {
                    let path = self.object_data_path(bucket, &key);
                    let exists = path.is_file();
                    if let Some(exp_etag) = extract_tag(obj_block, "ETag") {
                        if exists {
                            let meta = self.read_object_meta(bucket, &key);
                            let want = exp_etag.trim().trim_matches('"');
                            if meta.etag != want {
                                if !quiet {
                                    // Errors are always emitted regardless of Quiet
                                }
                                out.push_str(&format!(
                                    "<Error>{}{}{}</Error>",
                                    xml_tag("Key", &key),
                                    xml_tag("Code", "PreconditionFailed"),
                                    xml_tag("Message", "At least one of the pre-conditions you specified did not hold")
                                ));
                                continue;
                            }
                        }
                    }
                    if exists {
                        let _ = fs::remove_file(&path);
                    }
                    let _ = fs::remove_file(self.meta_path(bucket, &key));
                    if !quiet {
                        out.push_str(&format!("<Deleted>{}</Deleted>", xml_tag("Key", &key)));
                    }
                    continue;
                }
                out.push_str(&format!(
                    "<Error>{}{}</Error>",
                    xml_tag("Key", &key),
                    xml_tag("Code", "InvalidArgument")
                ));
            }
        }
        out.push_str("</DeleteResult>");
        Ok(xml_response(200, out))
    }

    pub(crate) fn read_object_meta(&self, bucket: &str, key: &str) -> ObjectMeta {
        self.recover_object_txn(bucket, key);
        let p = self.meta_path(bucket, key);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(m) = serde_json::from_str::<ObjectMeta>(&raw) {
                return m;
            }
        }
        ObjectMeta {
            key: key.to_string(),
            etag: String::new(),
            ..Default::default()
        }
    }

    pub(crate) fn write_meta_direct(&self, bucket: &str, meta: &ObjectMeta) -> Result<(), S3Error> {
        let dir = self.meta_bucket_dir(bucket);
        fs::create_dir_all(&dir).map_err(|e| map_fs_err(e, &meta.key))?;
        let dst = self.meta_path(bucket, &meta.key);
        let tmp = dir.join(format!("{TMP_PREFIX}{}", random_hex(8)));
        let bytes = serde_json::to_vec(meta)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(&tmp, bytes).map_err(|e| map_fs_err(e, &meta.key))?;
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            map_fs_err(e, &meta.key)
        })?;
        Ok(())
    }

    pub(crate) fn remove_object_files(&self, bucket: &str, key: &str) {
        let path = self.object_data_path(bucket, key);
        if path.is_file() {
            let _ = fs::remove_file(&path);
        }
        let _ = fs::remove_file(self.meta_path(bucket, key));
    }

    pub(crate) fn bucket_is_empty(&self, bucket: &str) -> Result<bool, S3Error> {
        let rd = fs::read_dir(self.bucket_dir(bucket)).map_err(|e| map_fs_err(e, bucket))?;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(TMP_PREFIX) {
                continue;
            }
            if let Ok(ft) = entry.file_type() {
                if ft.is_file() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Returns sorted `(key, data_path, size, mtime_unix)` for all objects in a bucket (flat namespace).
    pub(crate) fn list_bucket_keys(
        &self,
        bucket: &str,
    ) -> Result<Vec<(String, PathBuf, u64, i64)>, S3Error> {
        let rd = fs::read_dir(self.bucket_dir(bucket)).map_err(|e| map_fs_err(e, bucket))?;
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| map_fs_err(e, bucket))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(TMP_PREFIX) || name.starts_with('.') {
                continue;
            }
            let ft = entry.file_type().map_err(|e| map_fs_err(e, bucket))?;
            if !ft.is_file() {
                continue;
            }
            let meta =
                fs::read_to_string(self.meta_bucket_dir(bucket).join(format!("{name}.json")))
                    .ok()
                    .and_then(|s| serde_json::from_str::<ObjectMeta>(&s).ok())
                    .unwrap_or_else(|| ObjectMeta {
                        key: String::new(),
                        etag: String::new(),
                        ..Default::default()
                    });
            let key = meta.key.clone();
            if key.is_empty() {
                continue;
            }
            let md = entry.metadata().map_err(|e| map_fs_err(e, &key))?;
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or_else(unix_now);
            out.push((key, entry.path(), md.len(), mtime));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
}

pub(crate) fn xml_tag_text(s: &str) -> String {
    wasm_workers_rs::s3::xml_tag("x", s)
        .trim_start_matches("<x>")
        .trim_end_matches("</x>")
        .to_string()
}

pub(crate) fn set_request_id(resp: &mut http::Response<Body>, request_id: &str) {
    if let Ok(hv) = http::HeaderValue::from_str(request_id) {
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("x-amz-request-id"),
            hv,
        );
    }
}

pub(crate) fn xml_response(status: u16, xml: String) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(Body::from(xml))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

pub(crate) fn write_file_atomic(
    path: &std::path::Path,
    bytes: &[u8],
    res: &str,
) -> Result<(), S3Error> {
    let dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&dir).map_err(|e| map_fs_err(e, res))?;
    let tmp = dir.join(format!("{TMP_PREFIX}{}", random_hex(8)));
    fs::write(&tmp, bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        map_fs_err(e, res)
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        map_fs_err(e, res)
    })
}

pub(crate) fn map_fs_err(e: io::Error, res: &str) -> S3Error {
    let mut mapped = match e.kind() {
        io::ErrorKind::NotFound => (404, "NoSuchKey"),
        io::ErrorKind::AlreadyExists => (409, "BucketAlreadyExists"),
        io::ErrorKind::PermissionDenied => (403, "AccessDenied"),
        io::ErrorKind::StorageFull => (507, "InsufficientStorage"),
        _ => (500, "InternalError"),
    };
    if mapped.1 == "InternalError"
        && (e.raw_os_error() == Some(28) || e.to_string().contains("No space left"))
    {
        mapped = (507, "InsufficientStorage");
    }
    S3Error::new(mapped.0, mapped.1, &format!("{e}")).with_res(res.to_string())
}

pub(crate) fn read_small_body(req: &mut web::Request, max: u64) -> Result<Vec<u8>, S3Error> {
    let mut out = Vec::new();
    req.body_mut()
        .take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| S3Error::new(400, "InvalidRequest", &e.to_string()))?;
    if out.len() as u64 > max {
        return Err(S3Error::new(
            400,
            "EntityTooLarge",
            "request body too large",
        ));
    }
    Ok(out)
}

pub(crate) fn normalize_content_encoding(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("aws-chunked"))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(", "))
    }
}

pub(crate) fn header_string(req: &web::Request, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .filter(|s| !s.is_empty())
}

pub(crate) fn user_metadata_from_headers(req: &web::Request) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (k, v) in req.headers().iter() {
        let name = k.as_str().to_ascii_lowercase();
        let suffix_opt = name
            .strip_prefix("x-amz-meta-")
            .or_else(|| name.strip_prefix("x-oss-meta-"));
        if let Some(suffix) = suffix_opt {
            m.insert(
                suffix.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            );
        }
    }
    m
}

pub(crate) fn parse_http_date_unix(s: &str) -> Option<i64> {
    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    let t = s.trim();
    let rest = t.split_once(", ")?.1;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| parts[1].eq_ignore_ascii_case(m))? as u32
        + 1;
    let year: i64 = parts[2].parse().ok()?;
    let hms: Vec<u32> = parts[3].split(':').filter_map(|x| x.parse().ok()).collect();
    if hms.len() != 3 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hms[0] as i64 * 3600 + hms[1] as i64 * 60 + hms[2] as i64)
}

pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn validate_bucket_name(name: &str) -> Result<(), S3Error> {
    let bad = || {
        S3Error::new(
            400,
            "InvalidBucketName",
            "The specified bucket is not valid.",
        )
    };
    let bytes = name.as_bytes();
    if bytes.len() < 3 || bytes.len() > 63 {
        return Err(bad());
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(bad());
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(bad());
    }
    if name.contains("..") || name.contains(".-") || name.contains("-.") {
        return Err(bad());
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') {
            return Err(bad());
        }
    }
    let ip_parts: Vec<&str> = name.split('.').collect();
    if ip_parts.len() == 4 && ip_parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return Err(bad());
    }
    Ok(())
}

pub fn validate_object_key(key: &str) -> Result<(), S3Error> {
    if is_valid_object_key(key) {
        Ok(())
    } else {
        Err(S3Error::new(
            400,
            "InvalidURI",
            "Couldn't parse the specified URI.",
        ))
    }
}

pub(crate) fn is_valid_object_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 1024 {
        return false;
    }
    for seg in key.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn normalize_prefix(raw: &str) -> String {
    let t = raw.trim().trim_matches('/');
    if t.is_empty() {
        String::new()
    } else {
        format!("/{t}")
    }
}
