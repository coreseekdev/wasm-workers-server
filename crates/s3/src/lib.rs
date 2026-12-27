pub mod auth;

use base64::Engine as _;
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{
    extract_blocks, extract_tag, http_date_from_unix, iso8601_from_unix, percent_decode, unix_now,
    uri_encode_key, xml_escape, xml_tag, S3_XMLNS,
};
use wasm_workers_rs::web::{self, Body};

const TMP_PREFIX: &str = ".wws-tmp-";

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn random_get(ptr: i32, len: i32) -> i32;
}

fn random_bytes(buf: &mut [u8]) {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        if random_get(buf.as_mut_ptr() as i32, buf.len() as i32) == 0 {
            return;
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seed = unix_now() as u128 ^ ((SEQ.fetch_add(1, Ordering::Relaxed) as u128) << 32);
        let b = seed.to_le_bytes();
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = b[i % b.len()] ^ ((i as u8).wrapping_mul(31));
        }
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    random_bytes(&mut b);
    hex::encode(b)
}

#[derive(Debug)]
pub struct S3Error {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub resource: String,
}

impl S3Error {
    fn new(status: u16, code: &str, message: &str) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.to_string(),
            resource: String::new(),
        }
    }

    fn no_bucket(bucket: &str) -> Self {
        Self::new(404, "NoSuchBucket", "The specified bucket does not exist")
            .with_res(format!("/{bucket}"))
    }

    fn no_key(bucket: &str, key: &str) -> Self {
        Self::new(404, "NoSuchKey", "The specified key does not exist")
            .with_res(format!("/{bucket}/{key}"))
    }

    fn no_upload() -> Self {
        Self::new(404, "NoSuchUpload", "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.")
    }

    fn with_res(mut self, r: String) -> Self {
        self.resource = r;
        self
    }

    fn to_response(&self, is_head: bool, request_id: &str) -> http::Response<Body> {
        let builder = http::Response::builder()
            .status(self.status)
            .header("content-type", "application/xml")
            .header("x-amz-request-id", request_id)
            .header("x-amz-error-code", self.code.as_str())
            .header("x-amz-error-message", self.message.as_str());
        if is_head {
            return builder
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty()));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error>{}{}{}{}</Error>",
            xml_tag("Code", &self.code),
            xml_tag("Message", &self.message),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObjectMeta {
    etag: String,
    content_type: String,
    #[serde(default)]
    user_metadata: BTreeMap<String, String>,
    #[serde(default = "default_storage_class")]
    storage_class: String,
    key: String,
}

fn default_storage_class() -> String {
    "STANDARD".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMeta {
    etag: String,
    size: u64,
    key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UploadInfo {
    upload_id: String,
    bucket: String,
    key: String,
    content_type: String,
    user_metadata: BTreeMap<String, String>,
    initiated: i64,
}

pub struct S3Server {
    pub root: PathBuf,
    pub s3_prefix: String,
    pub auth: auth::AuthConfig,
    pub min_part_size: u64,
    pub max_object_size: u64,
    pub cors_origin: String,
}

impl S3Server {
    pub fn from_env() -> Self {
        let root = std::env::var("S3_ROOT").unwrap_or_else(|_| "/data/s3".to_string());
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
            cors_origin: std::env::var("S3_CORS_ORIGIN").unwrap_or_else(|_| "*".to_string()),
        }
    }

    fn buckets_dir(&self) -> PathBuf {
        self.root.join("buckets")
    }
    fn bucket_dir(&self, bucket: &str) -> PathBuf {
        self.buckets_dir().join(bucket)
    }
    fn meta_bucket_dir(&self, bucket: &str) -> PathBuf {
        self.root.join("meta").join(bucket)
    }
    fn meta_path(&self, bucket: &str, key: &str) -> PathBuf {
        self.meta_bucket_dir(bucket).join(format!(
            "{}.json",
            wasm_workers_rs::s3::sha256_hex(key.as_bytes())
        ))
    }
    fn multipart_root(&self) -> PathBuf {
        self.root.join("multipart")
    }
    fn upload_dir(&self, upload_id: &str) -> PathBuf {
        self.multipart_root()
            .join(wasm_workers_rs::s3::sha256_hex(upload_id.as_bytes()))
    }

    fn object_path(&self, bucket: &str, key: &str) -> PathBuf {
        let mut p = self.bucket_dir(bucket);
        for seg in key.split('/') {
            p.push(seg);
        }
        p
    }

    pub fn handle(&self, req: web::Request) -> http::Response<Body> {
        let request_id = random_hex(16);
        let is_head = req.method() == http::Method::HEAD;

        if let Err(e) = fs::create_dir_all(self.buckets_dir()) {
            return S3Error::new(500, "InternalError", &format!("storage init failed: {e}"))
                .to_response(is_head, &request_id);
        }

        if req.method() == http::Method::OPTIONS {
            return preflight_response(&req, &request_id);
        }

        let origin_hdr = req.header("origin").map(|s| s.to_string());
        if let Err(ae) = auth::verify_request(&req, &self.auth) {
            let e = S3Error::new(ae.status, &ae.code, &ae.message).with_res(req.path().to_string());
            return with_cors(
                e.to_response(is_head, &request_id),
                origin_hdr.as_deref(),
                &self.cors_origin,
            );
        }

        match self.route(req) {
            Ok(resp) => with_cors(
                add_common_headers(resp, &request_id),
                origin_hdr.as_deref(),
                &self.cors_origin,
            ),
            Err(e) => with_cors(
                e.to_response(is_head, &request_id),
                origin_hdr.as_deref(),
                &self.cors_origin,
            ),
        }
    }

    fn route(&self, mut req: web::Request) -> Result<http::Response<Body>, S3Error> {
        let raw_path = req.path();
        let rel_raw = if self.s3_prefix.is_empty() {
            raw_path.trim_start_matches('/')
        } else if raw_path == self.s3_prefix {
            ""
        } else if let Some(r) = raw_path.strip_prefix(&format!("{}/", self.s3_prefix)) {
            r
        } else {
            return Err(S3Error::new(
                404,
                "InvalidRequest",
                "request path is outside the configured S3 prefix",
            )
            .with_res(raw_path.to_string()));
        };
        let rel = percent_decode(rel_raw, false);
        let (bucket_opt, key_opt) = match rel.find('/') {
            Some(idx) => {
                let b = &rel[..idx];
                let k = &rel[idx + 1..];
                if k.is_empty() {
                    (b, None)
                } else {
                    (b, Some(k))
                }
            }
            None => (rel.as_str(), None),
        };

        let method = req.method().as_str();
        let q: Vec<(String, String)> = req.query_pairs().to_vec();
        let has_q = |name: &str| q.iter().any(|(k, _)| k == name);
        let get_q = |name: &str| q.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());

        if bucket_opt.is_empty() {
            return match method {
                "GET" => self.list_buckets(),
                _ => Err(S3Error::new(
                    405,
                    "MethodNotAllowed",
                    "Only GET is supported on the S3 root",
                )),
            };
        }

        validate_bucket_name(bucket_opt)?;
        let bucket = bucket_opt;
        let res_path = format!(
            "/{bucket}{}",
            key_opt.map(|k| format!("/{k}")).unwrap_or_default()
        );

        if let Some(key) = key_opt {
            validate_object_key(key).map_err(|mut e| {
                e.resource = res_path.clone();
                e
            })?;
            match method {
                "GET" => {
                    if has_q("uploadId") {
                        let uid = get_q("uploadId").unwrap_or_default();
                        return self.list_parts(bucket, key, &uid, &res_path);
                    }
                    self.get_or_head_object(&req, bucket, key, false)
                }
                "HEAD" => self.get_or_head_object(&req, bucket, key, true),
                "PUT" => {
                    if has_q("partNumber") && has_q("uploadId") {
                        let pn: u32 = get_q("partNumber")
                            .and_then(|s| s.parse().ok())
                            .ok_or_else(|| {
                                S3Error::new(
                                    400,
                                    "InvalidArgument",
                                    "partNumber must be an integer in 1..=10000",
                                )
                            })?;
                        let uid = get_q("uploadId").unwrap_or_default();
                        return self.upload_part(&mut req, bucket, key, &uid, pn, &res_path);
                    }
                    if req.headers().get("x-amz-copy-source").is_some() {
                        return self.copy_object(&req, bucket, key, &res_path);
                    }
                    self.put_object(&mut req, bucket, key, &res_path)
                }
                "POST" => {
                    if has_q("uploads") {
                        return self.create_multipart_upload(&req, bucket, key, &res_path);
                    }
                    if has_q("uploadId") {
                        let uid = get_q("uploadId").unwrap_or_default();
                        return self
                            .complete_multipart_upload(&mut req, bucket, key, &uid, &res_path);
                    }
                    Err(
                        S3Error::new(400, "InvalidArgument", "Unsupported POST operation")
                            .with_res(res_path),
                    )
                }
                "DELETE" => {
                    if has_q("uploadId") {
                        let uid = get_q("uploadId").unwrap_or_default();
                        return self.abort_multipart_upload(bucket, key, &uid);
                    }
                    self.delete_object(bucket, key)
                }
                _ => Err(S3Error::new(
                    405,
                    "MethodNotAllowed",
                    "HTTP method not supported on object resource",
                )
                .with_res(res_path)),
            }
        } else {
            match method {
                "GET" => {
                    if has_q("uploads") {
                        self.list_multipart_uploads(bucket, &res_path)
                    } else {
                        self.list_objects(bucket, &req, &res_path)
                    }
                }
                "HEAD" => self.head_bucket(bucket, &res_path),
                "PUT" => self.create_bucket(bucket, &res_path),
                "DELETE" => self.delete_bucket(bucket),
                "POST" if has_q("delete") => self.delete_objects_batch(&mut req, bucket, &res_path),
                _ => Err(S3Error::new(
                    405,
                    "MethodNotAllowed",
                    "HTTP method not supported on bucket resource",
                )
                .with_res(res_path)),
            }
        }
    }

    fn ensure_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        if !self.bucket_dir(bucket).is_dir() {
            return Err(S3Error::no_bucket(bucket));
        }
        Ok(())
    }

    fn list_buckets(&self) -> Result<http::Response<Body>, S3Error> {
        let mut names = Vec::new();
        if let Ok(rd) = fs::read_dir(self.buckets_dir()) {
            for entry in rd.flatten() {
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        if let Some(n) = entry.file_name().to_str() {
                            names.push((
                                n.to_string(),
                                entry.metadata().and_then(|m| m.modified()).ok(),
                            ));
                        }
                    }
                }
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult xmlns=\"{S3_XMLNS}\">");
        xml.push_str("<Owner><ID>wws-local</ID><DisplayName>wws</DisplayName></Owner><Buckets>");
        for (name, mtime) in names {
            let ts = mtime
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or_else(unix_now);
            xml.push_str(&format!(
                "<Bucket>{}{}</Bucket>",
                xml_tag("Name", &name),
                xml_tag("CreationDate", &iso8601_from_unix(ts)),
            ));
        }
        xml.push_str("</Buckets></ListAllMyBucketsResult>");
        Ok(xml_response(200, xml))
    }

    fn create_bucket(&self, bucket: &str, res_path: &str) -> Result<http::Response<Body>, S3Error> {
        let dir = self.bucket_dir(bucket);
        if dir.is_dir() {
            return Err(S3Error::new(409, "BucketAlreadyExists", "The requested bucket name is not available. The bucket namespace is shared by all users of the system.").with_res(res_path.to_string()));
        }
        fs::create_dir_all(&dir).map_err(|e| map_fs_err(e, res_path))?;
        let _ = fs::create_dir_all(self.meta_bucket_dir(bucket));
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
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn bucket_is_empty(&self, bucket: &str) -> Result<bool, S3Error> {
        let dir = self.bucket_dir(bucket);
        Ok(walk_object_files(&dir, "")?.is_empty())
    }

    fn read_object_meta(&self, bucket: &str, key: &str) -> ObjectMeta {
        let p = self.meta_path(bucket, key);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(m) = serde_json::from_str::<ObjectMeta>(&raw) {
                return m;
            }
        }
        ObjectMeta {
            etag: String::new(),
            content_type: "application/octet-stream".to_string(),
            user_metadata: BTreeMap::new(),
            storage_class: "STANDARD".to_string(),
            key: key.to_string(),
        }
    }

    fn write_object_meta(&self, bucket: &str, meta: &ObjectMeta) -> Result<(), S3Error> {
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

    fn stream_into_temp(
        &self,
        bucket: &str,
        reader: &mut dyn Read,
        expected_sha256: Option<&str>,
        content_md5_b64: Option<&str>,
    ) -> Result<(PathBuf, String, u64), S3Error> {
        let bdir = self.bucket_dir(bucket);
        if !bdir.is_dir() {
            return Err(S3Error::no_bucket(bucket));
        }
        let tmp = bdir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| map_fs_err(e, bucket))?;
        let mut md5h = Md5::new();
        let mut shah = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let res: io::Result<()> = (|| {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > self.max_object_size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "object exceeds maximum size",
                    ));
                }
                md5h.update(&buf[..n]);
                shah.update(&buf[..n]);
                file.write_all(&buf[..n])?;
            }
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            if e.kind() == io::ErrorKind::InvalidData {
                return Err(S3Error::new(
                    400,
                    "EntityTooLarge",
                    "Your proposed upload exceeds the maximum allowed object size.",
                )
                .with_res(bucket.to_string()));
            }
            return Err(map_fs_err(e, bucket));
        }
        let actual_sha = hex::encode(shah.finalize());
        if let Some(exp) = expected_sha256 {
            if exp.len() == 64
                && exp.chars().all(|c| c.is_ascii_hexdigit())
                && !actual_sha.eq_ignore_ascii_case(exp)
            {
                let _ = fs::remove_file(&tmp);
                return Err(S3Error::new(
                    400,
                    "XAmzContentSHA256Mismatch",
                    "The provided 'x-amz-content-sha256' header does not match what was computed.",
                )
                .with_res(bucket.to_string()));
            }
        }
        let md5_raw = md5h.finalize();
        if let Some(exp_b64) = content_md5_b64 {
            let actual_b64 = base64::engine::general_purpose::STANDARD.encode(md5_raw);
            if !actual_b64.eq(exp_b64.trim()) {
                let _ = fs::remove_file(&tmp);
                return Err(S3Error::new(
                    400,
                    "BadDigest",
                    "The Content-MD5 you specified did not match what we received.",
                )
                .with_res(bucket.to_string()));
            }
        }
        let etag = hex::encode(md5_raw);
        Ok((tmp, etag, total))
    }

    fn put_object(
        &self,
        req: &mut web::Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let sha_hdr = req.header("x-amz-content-sha256").map(|s| s.to_string());
        let md5_hdr = req.header("content-md5").map(|s| s.to_string());
        let expected_sha = sha_hdr
            .as_deref()
            .filter(|s| *s != wasm_workers_rs::s3::UNSIGNED_PAYLOAD);
        let (tmp, etag_md5, _size) =
            self.stream_into_temp(bucket, req.body_mut(), expected_sha, md5_hdr.as_deref())?;

        let dest = self.object_path(bucket, key);
        if let Some(parent) = dest.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                let _ = fs::remove_file(&tmp);
                return Err(map_fs_err(e, res_path));
            }
        }
        if let Err(e) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(map_fs_err(e, res_path));
        }

        let content_type = req
            .header("content-type")
            .unwrap_or("application/octet-stream")
            .to_string();
        let mut user_metadata = BTreeMap::new();
        for (k, v) in req.headers().iter() {
            let name = k.as_str().to_ascii_lowercase();
            if let Some(suffix) = name.strip_prefix("x-amz-meta-") {
                if let Ok(vs) = v.to_str() {
                    user_metadata.insert(suffix.to_string(), vs.to_string());
                }
            }
        }
        let meta = ObjectMeta {
            etag: etag_md5.clone(),
            content_type,
            user_metadata,
            storage_class: "STANDARD".to_string(),
            key: key.to_string(),
        };
        if let Err(e) = self.write_object_meta(bucket, &meta) {
            return Err(e);
        }
        let quoted_etag = format!("\"{etag_md5}\"");
        Ok(http::Response::builder()
            .status(200)
            .header("etag", quoted_etag.as_str())
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn get_or_head_object(
        &self,
        req: &web::Request,
        bucket: &str,
        key: &str,
        head: bool,
    ) -> Result<http::Response<Body>, S3Error> {
        let res_path = format!("/{bucket}/{key}");
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.clone();
            e
        })?;
        let path = self.object_path(bucket, key);
        let md = fs::metadata(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                S3Error::no_key(bucket, key).with_res(res_path.clone())
            } else {
                map_fs_err(e, &res_path)
            }
        })?;
        if md.is_dir() {
            return Err(S3Error::no_key(bucket, key).with_res(res_path));
        }
        let size = md.len();
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(unix_now);
        let meta = self.read_object_meta(bucket, key);
        let etag = if meta.etag.is_empty() {
            compute_file_md5(&path).unwrap_or_default()
        } else {
            meta.etag.clone()
        };
        let quoted_etag = format!("\"{etag}\"");

        if let Some(inm) = req.header("if-none-match") {
            if inm
                .split(',')
                .any(|part| part.trim() == quoted_etag || part.trim() == "*")
            {
                return Ok(http::Response::builder()
                    .status(304)
                    .header("etag", quoted_etag.as_str())
                    .body(Body::empty())
                    .unwrap_or_else(|_| http::Response::new(Body::empty())));
            }
        }

        let (status, start, len) = match parse_range(req.header("range"), size) {
            Ok(Some((s, l))) => (206, s, l),
            Ok(None) => (200, 0, size),
            Err(()) => {
                return Ok(http::Response::builder()
                    .status(416)
                    .header("content-range", format!("bytes */{size}"))
                    .body(Body::empty())
                    .unwrap_or_else(|_| http::Response::new(Body::empty())));
            }
        };

        let mut builder = http::Response::builder()
            .status(status)
            .header("content-type", meta.content_type.as_str())
            .header("content-length", len.to_string())
            .header("etag", quoted_etag.as_str())
            .header("last-modified", http_date_from_unix(mtime))
            .header("accept-ranges", "bytes");
        if status == 206 {
            let end_incl = start + len.saturating_sub(1);
            builder = builder.header("content-range", format!("bytes {start}-{end_incl}/{size}"));
        }
        for (k, v) in &meta.user_metadata {
            builder = builder.header(format!("x-amz-meta-{k}"), v.as_str());
        }

        if head || len == 0 {
            return builder
                .body(Body::empty())
                .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()));
        }

        let mut file = File::open(&path).map_err(|e| map_fs_err(e, &res_path))?;
        if start > 0 {
            file.seek(SeekFrom::Start(start))
                .map_err(|e| map_fs_err(e, &res_path))?;
        }
        let limited = file.take(len);
        builder
            .body(Body::from_reader_with_len(limited, len))
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
    }

    fn delete_object(&self, bucket: &str, key: &str) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let path = self.object_path(bucket, key);
        if path.is_file() {
            fs::remove_file(&path).map_err(|e| map_fs_err(e, key))?;
            if let Some(p) = path.parent() {
                self.cleanup_empty_dirs(bucket, p);
            }
        }
        let mp = self.meta_path(bucket, key);
        let _ = fs::remove_file(mp);
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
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
        let bytes = read_small_body(req, 16 * 1024 * 1024)?;
        let xml = String::from_utf8_lossy(&bytes).to_string();
        let mut out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"{S3_XMLNS}\">"
        );
        for obj_block in extract_blocks(&xml, "Object") {
            if let Some(key) = extract_tag(obj_block, "Key") {
                if validate_object_key(&key).is_ok() {
                    let path = self.object_path(bucket, &key);
                    if path.is_file() {
                        let _ = fs::remove_file(&path);
                        if let Some(p) = path.parent() {
                            self.cleanup_empty_dirs(bucket, p);
                        }
                    }
                    let _ = fs::remove_file(self.meta_path(bucket, &key));
                    out.push_str(&format!("<Deleted>{}</Deleted>", xml_tag("Key", &key)));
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

    fn cleanup_empty_dirs(&self, bucket: &str, start_dir: &Path) {
        let bucket_root = self.bucket_dir(bucket);
        let mut cur = start_dir.to_path_buf();
        while cur != bucket_root && cur.starts_with(&bucket_root) {
            if fs::remove_dir(&cur).is_err() {
                break;
            }
            match cur.parent() {
                Some(p) => cur = p.to_path_buf(),
                None => break,
            }
        }
    }

    fn copy_object(
        &self,
        req: &web::Request,
        dst_bucket: &str,
        dst_key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(dst_bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let copy_source = req.header("x-amz-copy-source").unwrap_or("");
        let clean_src = copy_source.split('?').next().unwrap_or("");
        let decoded_src = percent_decode(clean_src.trim_start_matches('/'), false);
        let (src_bucket, src_key) = decoded_src.split_once('/').ok_or_else(|| {
            S3Error::new(400, "InvalidArgument", "Invalid x-amz-copy-source header")
                .with_res(res_path.to_string())
        })?;
        validate_bucket_name(src_bucket)?;
        validate_object_key(src_key)?;
        self.ensure_bucket(src_bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;

        let src_path = self.object_path(src_bucket, src_key);
        if !src_path.is_file() {
            return Err(S3Error::no_key(src_bucket, src_key).with_res(res_path.to_string()));
        }

        // Self-copy (modifying metadata only): use temp + rename to stay atomic.
        let src_meta = self.read_object_meta(src_bucket, src_key);
        let replace_meta = req
            .header("x-amz-metadata-directive")
            .map(|v| v.eq_ignore_ascii_case("REPLACE"))
            .unwrap_or(false);

        let mut f = File::open(&src_path).map_err(|e| map_fs_err(e, res_path))?;
        let (tmp, etag_md5, _) = self.stream_into_temp(dst_bucket, &mut f, None, None)?;
        let dest = self.object_path(dst_bucket, dst_key);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| map_fs_err(e, res_path))?;
        }
        fs::rename(&tmp, &dest).map_err(|e| map_fs_err(e, res_path))?;

        let content_type = if replace_meta {
            req.header("content-type")
                .unwrap_or(&src_meta.content_type)
                .to_string()
        } else {
            src_meta.content_type.clone()
        };
        let user_metadata = if replace_meta {
            let mut m = BTreeMap::new();
            for (k, v) in req.headers().iter() {
                if let Some(suffix) = k.as_str().to_ascii_lowercase().strip_prefix("x-amz-meta-") {
                    if let Ok(vs) = v.to_str() {
                        m.insert(suffix.to_string(), vs.to_string());
                    }
                }
            }
            m
        } else {
            src_meta.user_metadata.clone()
        };
        let meta = ObjectMeta {
            etag: etag_md5.clone(),
            content_type,
            user_metadata,
            storage_class: "STANDARD".to_string(),
            key: dst_key.to_string(),
        };
        self.write_object_meta(dst_bucket, &meta)?;
        let mtime = fs::metadata(&dest)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(unix_now);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyObjectResult xmlns=\"{S3_XMLNS}\">{}{}</CopyObjectResult>",
            xml_tag("LastModified", &iso8601_from_unix(mtime)),
            xml_tag("ETag", &format!("\"{etag_md5}\"")),
        );
        Ok(xml_response(200, xml))
    }

    fn list_objects(
        &self,
        bucket: &str,
        req: &web::Request,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let q = req.query_pairs();
        let get_q = |name: &str| q.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let prefix = get_q("prefix").unwrap_or("").to_string();
        let delimiter = get_q("delimiter").unwrap_or("").to_string();
        let max_keys: usize = get_q("max-keys")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1000)
            .min(1000);
        let encoding_url = get_q("encoding-type") == Some("url");
        let is_v2 = get_q("list-type") == Some("2");
        let token = if is_v2 {
            get_q("continuation-token").map(|s| s.to_string())
        } else {
            get_q("marker").map(|s| s.to_string())
        };
        let after_key = match &token {
            Some(t) if !t.is_empty() => decode_continuation_token(t).or_else(|| Some(t.clone())),
            _ => get_q("start-after").map(|s| s.to_string()),
        };

        let all_files = walk_object_files(&self.bucket_dir(bucket), "")?;
        enum Entry {
            Key(String, u64, i64, ObjectMeta),
            Common(String),
        }
        let mut merged: BTreeMap<String, Entry> = BTreeMap::new();
        let mut last_key_for_group: BTreeMap<String, String> = BTreeMap::new();

        for (key, _path, size, mtime) in all_files {
            if !key.starts_with(&prefix) {
                continue;
            }
            if let Some(ref ak) = after_key {
                if key.as_str() <= ak.as_str() {
                    continue;
                }
            }
            let rest = &key[prefix.len()..];
            if !delimiter.is_empty() {
                if let Some(pos) = rest.find(&delimiter) {
                    let cp = format!("{}{}", prefix, &rest[..pos + delimiter.len()]);
                    last_key_for_group.insert(cp.clone(), key.clone());
                    merged
                        .entry(cp.clone())
                        .or_insert_with(|| Entry::Common(cp));
                    continue;
                }
            }
            let meta = self.read_object_meta(bucket, &key);
            merged.insert(key.clone(), Entry::Key(key.clone(), size, mtime, meta));
            last_key_for_group.insert(key.clone(), key);
        }

        let is_truncated = merged.len() > max_keys;
        let mut out_entries: Vec<(String, Entry)> = merged.into_iter().take(max_keys).collect();

        let enc = |s: &str| -> String {
            if encoding_url {
                wasm_workers_rs::s3::uri_encode_bytes(s.as_bytes(), true)
            } else {
                xml_escape(s)
            }
        };
        let fmt_prefix = enc(&prefix);
        let fmt_delim = enc(&delimiter);

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"{S3_XMLNS}\">"
        );
        xml.push_str(&xml_tag("Name", bucket));
        xml.push_str(&format!("<Prefix>{fmt_prefix}</Prefix>"));
        if is_v2 {
            if let Some(ref t) = token {
                if !t.is_empty() {
                    xml.push_str(&xml_tag("ContinuationToken", t));
                }
            } else {
                xml.push_str("<ContinuationToken></ContinuationToken>");
            }
        } else {
            xml.push_str(&xml_tag("Marker", &token.clone().unwrap_or_default()));
        }
        xml.push_str(&xml_tag("MaxKeys", &max_keys.to_string()));
        if !delimiter.is_empty() {
            xml.push_str(&format!("<Delimiter>{fmt_delim}</Delimiter>"));
        }
        if encoding_url {
            xml.push_str("<EncodingType>url</EncodingType>");
        }
        xml.push_str(&xml_tag(
            "IsTruncated",
            if is_truncated { "true" } else { "false" },
        ));

        let mut last_seen_key = String::new();
        for (sort_key, entry) in out_entries.drain(..) {
            match entry {
                Entry::Key(k, size, mtime, meta) => {
                    xml.push_str(&format!(
                        "<Contents>{}{}{}{}{}</Contents>",
                        format!("<Key>{}</Key>", enc(&k)),
                        xml_tag("LastModified", &iso8601_from_unix(mtime)),
                        xml_tag("ETag", &format!("\"{}\"", meta.etag)),
                        xml_tag("Size", &size.to_string()),
                        xml_tag("StorageClass", &meta.storage_class),
                    ));
                    last_seen_key = k;
                }
                Entry::Common(cp) => {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        enc(&cp)
                    ));
                    last_seen_key = last_key_for_group.get(&sort_key).cloned().unwrap_or(cp);
                }
            }
        }

        if is_truncated {
            let next_token = encode_continuation_token(&last_seen_key);
            if is_v2 {
                xml.push_str(&xml_tag("NextContinuationToken", &next_token));
            } else {
                xml.push_str(&xml_tag("NextMarker", &last_seen_key));
            }
        }
        xml.push_str("</ListBucketResult>");
        Ok(xml_response(200, xml))
    }

    fn read_upload_info(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(PathBuf, UploadInfo), S3Error> {
        let udir = self.upload_dir(upload_id);
        let raw = fs::read_to_string(udir.join("info.json")).map_err(|_| S3Error::no_upload())?;
        let info: UploadInfo = serde_json::from_str(&raw).map_err(|_| S3Error::no_upload())?;
        if info.bucket != bucket || info.key != key {
            return Err(S3Error::no_upload());
        }
        Ok((udir, info))
    }

    fn create_multipart_upload(
        &self,
        req: &web::Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let uid = format!("{}{}", random_hex(24), random_hex(8));
        let udir = self.upload_dir(&uid);
        fs::create_dir_all(udir.join("parts")).map_err(|e| map_fs_err(e, res_path))?;
        let mut user_metadata = BTreeMap::new();
        for (k, v) in req.headers().iter() {
            if let Some(suffix) = k.as_str().to_ascii_lowercase().strip_prefix("x-amz-meta-") {
                if let Ok(vs) = v.to_str() {
                    user_metadata.insert(suffix.to_string(), vs.to_string());
                }
            }
        }
        let info = UploadInfo {
            upload_id: uid.clone(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            content_type: req
                .header("content-type")
                .unwrap_or("application/octet-stream")
                .to_string(),
            user_metadata,
            initiated: unix_now(),
        };
        let raw = serde_json::to_vec(&info)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(udir.join("info.json"), raw).map_err(|e| map_fs_err(e, res_path))?;
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"{S3_XMLNS}\">{}{}{}</InitiateMultipartUploadResult>",
            xml_tag("Bucket", bucket),
            xml_tag("Key", key),
            xml_tag("UploadId", &uid),
        );
        Ok(xml_response(200, xml))
    }

    fn upload_part(
        &self,
        req: &mut web::Request,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        if part_number == 0 || part_number > 10000 {
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Part number must be an integer between 1 and 10000, inclusive",
            )
            .with_res(res_path.to_string()));
        }
        let (udir, _) = self.read_upload_info(bucket, key, upload_id)?;
        let parts_dir = udir.join("parts");
        let sha_hdr = req.header("x-amz-content-sha256").map(|s| s.to_string());
        let expected_sha = sha_hdr
            .as_deref()
            .filter(|s| *s != wasm_workers_rs::s3::UNSIGNED_PAYLOAD);
        let (tmp, etag_md5, size) =
            self.stream_into_temp(bucket, req.body_mut(), expected_sha, None)?;
        let dest = parts_dir.join(format!("{part_number}.bin"));
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            map_fs_err(e, res_path)
        })?;
        let pmeta = PartMeta {
            etag: etag_md5.clone(),
            size,
            key: key.to_string(),
        };
        let praw = serde_json::to_vec(&pmeta)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(parts_dir.join(format!("{part_number}.json")), praw)
            .map_err(|e| map_fs_err(e, res_path))?;
        Ok(http::Response::builder()
            .status(200)
            .header("etag", format!("\"{etag_md5}\"").as_str())
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn complete_multipart_upload(
        &self,
        req: &mut web::Request,
        bucket: &str,
        key: &str,
        upload_id: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let (udir, info) = self.read_upload_info(bucket, key, upload_id)?;
        let body_bytes = read_small_body(req, 32 * 1024 * 1024)?;
        let xml = String::from_utf8_lossy(&body_bytes).to_string();
        let mut parts_req: Vec<(u32, String)> = Vec::new();
        for block in extract_blocks(&xml, "Part") {
            let pn: u32 = extract_tag(block, "PartNumber")
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| {
                    S3Error::new(
                        400,
                        "InvalidArgument",
                        "Missing or invalid PartNumber in CompleteMultipartUpload",
                    )
                    .with_res(res_path.to_string())
                })?;
            let etag = extract_tag(block, "ETag")
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            parts_req.push((pn, etag));
        }
        if parts_req.is_empty() {
            return Err(S3Error::new(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema").with_res(res_path.to_string()));
        }
        for w in parts_req.windows(2) {
            if w[0].0 >= w[1].0 {
                return Err(S3Error::new(400, "InvalidPartOrder", "The list of parts was not in ascending order. Parts must be ordered by part number.").with_res(res_path.to_string()));
            }
        }

        let parts_dir = udir.join("parts");
        let mut part_files: Vec<(u32, PathBuf, PartMeta, Vec<u8>)> = Vec::new();
        for (pn, etag) in &parts_req {
            let pbin = parts_dir.join(format!("{pn}.bin"));
            let pjson = parts_dir.join(format!("{pn}.json"));
            let pmeta: PartMeta = fs::read_to_string(&pjson)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .ok_or_else(|| {
                    S3Error::new(
                        400,
                        "InvalidPart",
                        "One or more of the specified parts could not be found.",
                    )
                    .with_res(res_path.to_string())
                })?;
            if !pbin.is_file() || !pmeta.etag.eq_ignore_ascii_case(etag) {
                return Err(S3Error::new(400, "InvalidPart", "One or more of the specified parts could not be found. The part may not have been uploaded, or the specified entity tag may not have matched the part's entity tag.").with_res(res_path.to_string()));
            }
            let raw_md5 = hex::decode(&pmeta.etag).unwrap_or_default();
            part_files.push((*pn, pbin, pmeta, raw_md5));
        }
        let last_idx = part_files.len() - 1;
        for (i, (_, _, pmeta, _)) in part_files.iter().enumerate() {
            if i != last_idx && pmeta.size < self.min_part_size {
                return Err(S3Error::new(
                    400,
                    "EntityTooSmall",
                    "Your proposed upload is smaller than the minimum allowed object size.",
                )
                .with_res(res_path.to_string()));
            }
        }

        // Concatenate all parts via streaming file reads into temp object file in target bucket dir.
        let bdir = self.bucket_dir(bucket);
        let tmp = bdir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| map_fs_err(e, res_path))?;
        let mut buf = vec![0u8; 64 * 1024];
        for (_, pbin, _, _) in &part_files {
            let mut f = File::open(pbin).map_err(|e| map_fs_err(e, res_path))?;
            loop {
                let n = f.read(&mut buf).map_err(|e| map_fs_err(e, res_path))?;
                if n == 0 {
                    break;
                }
                out_file
                    .write_all(&buf[..n])
                    .map_err(|e| map_fs_err(e, res_path))?;
            }
        }
        out_file
            .flush()
            .and_then(|_| out_file.sync_all())
            .map_err(|e| map_fs_err(e, res_path))?;
        drop(out_file);

        let concat_md5s: Vec<u8> = part_files
            .iter()
            .flat_map(|(_, _, _, m)| m.clone())
            .collect();
        let overall_md5 = hex::encode(Md5::digest(&concat_md5s));
        let final_etag = format!("{}-{}", overall_md5, part_files.len());

        let dest = self.object_path(bucket, key);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| map_fs_err(e, res_path))?;
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            map_fs_err(e, res_path)
        })?;
        let meta = ObjectMeta {
            etag: final_etag.clone(),
            content_type: info.content_type,
            user_metadata: info.user_metadata,
            storage_class: "STANDARD".to_string(),
            key: key.to_string(),
        };
        self.write_object_meta(bucket, &meta)?;
        let _ = fs::remove_dir_all(&udir);

        let location = format!("/{bucket}/{}", uri_encode_key(key));
        let xml_out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult xmlns=\"{S3_XMLNS}\">{}{}{}{}</CompleteMultipartUploadResult>",
            xml_tag("Location", &location),
            xml_tag("Bucket", bucket),
            xml_tag("Key", key),
            xml_tag("ETag", &format!("\"{final_etag}\"")),
        );
        Ok(xml_response(200, xml_out))
    }

    fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let (udir, _) = self.read_upload_info(bucket, key, upload_id)?;
        fs::remove_dir_all(&udir).map_err(|e| map_fs_err(e, key))?;
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    fn list_parts(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let (udir, _) = self.read_upload_info(bucket, key, upload_id)?;
        let parts_dir = udir.join("parts");
        let mut parts: Vec<(u32, PartMeta)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&parts_dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(num) = name.strip_suffix(".json") {
                    if let Ok(pn) = num.parse::<u32>() {
                        if let Ok(raw) = fs::read_to_string(entry.path()) {
                            if let Ok(pm) = serde_json::from_str::<PartMeta>(&raw) {
                                parts.push((pn, pm));
                            }
                        }
                    }
                }
            }
        }
        parts.sort_by_key(|(pn, _)| *pn);
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListPartsResult xmlns=\"{S3_XMLNS}\">"
        );
        xml.push_str(&xml_tag("Bucket", bucket));
        xml.push_str(&xml_tag("Key", key));
        xml.push_str(&xml_tag("UploadId", upload_id));
        xml.push_str("<PartNumberMarker>0</PartNumberMarker><MaxParts>1000</MaxParts><IsTruncated>false</IsTruncated>");
        for (pn, pm) in parts {
            xml.push_str(&format!(
                "<Part>{}{}{}{}</Part>",
                xml_tag("PartNumber", &pn.to_string()),
                xml_tag("ETag", &format!("\"{}\"", pm.etag)),
                xml_tag("Size", &pm.size.to_string()),
                xml_tag("LastModified", &iso8601_from_unix(unix_now())),
            ));
        }
        xml.push_str("</ListPartsResult>");
        Ok(xml_response(200, xml))
    }

    fn list_multipart_uploads(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let mut uploads = Vec::new();
        if let Ok(rd) = fs::read_dir(self.multipart_root()) {
            for entry in rd.flatten() {
                if let Ok(raw) = fs::read_to_string(entry.path().join("info.json")) {
                    if let Ok(info) = serde_json::from_str::<UploadInfo>(&raw) {
                        if info.bucket == bucket {
                            uploads.push(info);
                        }
                    }
                }
            }
        }
        uploads.sort_by(|a, b| a.key.cmp(&b.key));
        let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListMultipartUploadsResult xmlns=\"{S3_XMLNS}\">");
        xml.push_str(&xml_tag("Bucket", bucket));
        xml.push_str("<KeyMarker></KeyMarker><UploadIdMarker></UploadIdMarker><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>");
        for u in uploads {
            xml.push_str(&format!(
                "<Upload>{}{}{}{}<StorageClass>STANDARD</StorageClass></Upload>",
                xml_tag("Key", &u.key),
                xml_tag("UploadId", &u.upload_id),
                xml_tag("Initiated", &iso8601_from_unix(u.initiated)),
                "<Owner><ID>wws-local</ID><DisplayName>wws</DisplayName></Owner>",
            ));
        }
        xml.push_str("</ListMultipartUploadsResult>");
        Ok(xml_response(200, xml))
    }
}

fn with_cors(
    mut resp: http::Response<Body>,
    req_origin: Option<&str>,
    cors_origin: &str,
) -> http::Response<Body> {
    let origin = cors_origin.trim();
    if origin.is_empty() {
        return resp;
    }
    let origin_val = if origin == "*" {
        "*".to_string()
    } else {
        req_origin.unwrap_or(origin).to_string()
    };
    if let Ok(hv) = http::HeaderValue::from_str(&origin_val) {
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("access-control-allow-origin"),
            hv,
        );
    }
    resp.headers_mut().insert(http::header::HeaderName::from_static("access-control-expose-headers"), http::HeaderValue::from_static("etag, content-type, content-length, content-range, last-modified, x-amz-request-id, x-amz-error-code"));
    resp
}

fn preflight_response(req: &web::Request, request_id: &str) -> http::Response<Body> {
    let req_headers = req
        .header("access-control-request-headers")
        .unwrap_or("authorization,content-type,x-amz-content-sha256,x-amz-date,x-amz-meta-*");
    http::Response::builder()
        .status(204)
        .header("access-control-allow-origin", "*")
        .header(
            "access-control-allow-methods",
            "GET, HEAD, PUT, POST, DELETE, OPTIONS",
        )
        .header("access-control-allow-headers", req_headers)
        .header(
            "access-control-expose-headers",
            "etag, content-type, content-length, content-range, x-amz-request-id",
        )
        .header("access-control-max-age", "86400")
        .header("x-amz-request-id", request_id)
        .body(Body::empty())
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

fn normalize_prefix(raw: &str) -> String {
    let t = raw.trim().trim_matches('/');
    if t.is_empty() {
        String::new()
    } else {
        format!("/{t}")
    }
}

fn add_common_headers(mut resp: http::Response<Body>, request_id: &str) -> http::Response<Body> {
    if let Ok(hv) = http::HeaderValue::from_str(request_id) {
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("x-amz-request-id"),
            hv,
        );
    }
    if !resp.headers().contains_key("x-amz-request-id") {
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("x-amz-request-id"),
            http::HeaderValue::from_static("wws"),
        );
    }
    resp
}

fn xml_response(status: u16, xml: String) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(Body::from(xml))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

fn map_fs_err(e: io::Error, res: &str) -> S3Error {
    let (status, code) = match e.kind() {
        io::ErrorKind::NotFound => (404, "NoSuchKey"),
        io::ErrorKind::AlreadyExists => (409, "BucketAlreadyExists"),
        io::ErrorKind::PermissionDenied => (403, "AccessDenied"),
        _ => (500, "InternalError"),
    };
    S3Error::new(status, code, &format!("{e}")).with_res(res.to_string())
}

fn read_small_body(req: &mut web::Request, max: u64) -> Result<Vec<u8>, S3Error> {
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

fn compute_file_md5(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Md5::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

fn parse_range(header: Option<&str>, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(h) = header else { return Ok(None) };
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return Err(());
    };
    if spec.contains(',') {
        return Err(()); // multi-range not supported in minimal subset
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    if size == 0 {
        return Err(());
    }
    if a.trim().is_empty() {
        let suffix: u64 = b.trim().parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = size.saturating_sub(suffix);
        return Ok(Some((start, size - start)));
    }
    let start: u64 = a.trim().parse().map_err(|_| ())?;
    if start >= size {
        return Err(());
    }
    let end_incl = if b.trim().is_empty() {
        size - 1
    } else {
        b.trim().parse::<u64>().map_err(|_| ())?.min(size - 1)
    };
    if end_incl < start {
        return Err(());
    }
    Ok(Some((start, end_incl - start + 1)))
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
    // Disallow IPv4-looking names (S3 rule).
    let ip_parts: Vec<&str> = name.split('.').collect();
    if ip_parts.len() == 4 && ip_parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return Err(bad());
    }
    Ok(())
}

pub fn validate_object_key(key: &str) -> Result<(), S3Error> {
    let bad = || {
        S3Error::new(400, "InvalidArgument", "Object key is invalid (must be 1..=1024 bytes UTF-8, without NUL, control characters, backslash, or '.', '..' and empty path segments)")
    };
    if key.is_empty() || key.len() > 1024 || key.contains('\\') {
        return Err(bad());
    }
    for ch in key.chars() {
        if ch.is_control() {
            return Err(bad());
        }
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with(TMP_PREFIX) {
            return Err(bad());
        }
    }
    Ok(())
}

fn walk_object_files(
    dir: &Path,
    rel_prefix: &str,
) -> Result<Vec<(String, PathBuf, u64, i64)>, S3Error> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let rd = fs::read_dir(dir).map_err(|e| map_fs_err(e, rel_prefix))?;
    for entry in rd {
        let entry = entry.map_err(|e| map_fs_err(e, rel_prefix))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(TMP_PREFIX) {
            continue;
        }
        let ft = entry.file_type().map_err(|e| map_fs_err(e, rel_prefix))?;
        if ft.is_symlink() {
            continue;
        }
        let key = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        if ft.is_dir() {
            out.extend(walk_object_files(&entry.path(), &key)?);
        } else if ft.is_file() {
            let md = entry.metadata().map_err(|e| map_fs_err(e, &key))?;
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or_else(unix_now);
            out.push((key, entry.path(), md.len(), mtime));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn encode_continuation_token(last_key: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(last_key.as_bytes())
}

fn decode_continuation_token(token: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(token.as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}
