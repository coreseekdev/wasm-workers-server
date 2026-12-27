use crate::{header_string, random_hex, ObjectMeta, S3Error, S3Server, TMP_PREFIX};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, UNIX_EPOCH};
use wasm_workers_rs::s3::sha256_hex;
use wasm_workers_rs::web::Request;

#[derive(Debug, Clone)]
pub struct LimitsConfig {
    pub max_bucket_bytes: u64,
    pub max_bucket_objects: u64,
    pub max_total_bytes: u64,
    pub max_active_multipart_uploads: u64,
    pub max_parts_per_upload: u32,
    pub key_locks: bool,
    pub key_lock_timeout_ms: u64,
    pub key_lock_stale_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_bucket_bytes: 0,
            max_bucket_objects: 0,
            max_total_bytes: 0,
            max_active_multipart_uploads: 0,
            max_parts_per_upload: 10000,
            key_locks: true,
            key_lock_timeout_ms: 10_000,
            key_lock_stale_ms: 60_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FaultRule {
    pub status: u16,
    pub code: String,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FaultConfig {
    pub enabled: bool,
    pub rules: BTreeMap<String, FaultRule>,
}

impl FaultConfig {
    pub fn from_env_str(enabled: bool, raw_rules: Option<&str>) -> Self {
        let mut rules = BTreeMap::new();
        if let Some(raw) = raw_rules {
            for item in raw.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = item.split(':').collect();
                if parts.len() < 2 {
                    continue;
                }
                let point = parts[0].trim().to_ascii_lowercase();
                let status: u16 = parts[1].trim().parse().unwrap_or(500);
                let code = parts
                    .get(2)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        if status == 507 {
                            "InsufficientStorage".to_string()
                        } else {
                            "InternalError".to_string()
                        }
                    });
                let delay_ms = parts
                    .get(3)
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                rules.insert(
                    point,
                    FaultRule {
                        status,
                        code,
                        delay_ms,
                    },
                );
            }
        }
        Self { enabled, rules }
    }
}

#[derive(Debug)]
pub struct KeyLock {
    path: PathBuf,
    held: bool,
}

impl Drop for KeyLock {
    fn drop(&mut self) {
        if self.held {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ObjectTxn {
    pub meta: ObjectMeta,
    pub size: u64,
    pub mtime_ns: u64,
    pub tmp_name: String,
}

pub(crate) fn file_mtime_ns(md: &fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub(crate) fn fault_error(rule: &FaultRule) -> S3Error {
    if rule.delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(rule.delay_ms));
    }
    S3Error::new(
        rule.status,
        &rule.code,
        "The request could not be processed (fault injection)",
    )
}

impl S3Server {
    pub(crate) fn fault_rule_for(&self, req: Option<&Request>, point: &str) -> Option<FaultRule> {
        if !self.fault.enabled {
            return None;
        }
        let point_l = point.to_ascii_lowercase();
        if let Some(req) = req {
            if let Some(hp) = header_string(req, "x-wws-fault-point") {
                if hp
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case(&point_l))
                {
                    let enospc = header_string(req, "x-wws-fault-enospc")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    if enospc {
                        let status = header_string(req, "x-wws-fault-status")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(507);
                        let code = header_string(req, "x-wws-fault-code")
                            .unwrap_or_else(|| "InsufficientStorage".to_string());
                        return Some(FaultRule {
                            status,
                            code,
                            delay_ms: header_string(req, "x-wws-fault-delay-ms")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0),
                        });
                    }
                    let status = header_string(req, "x-wws-fault-status")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(500);
                    let code = header_string(req, "x-wws-fault-code")
                        .unwrap_or_else(|| "InternalError".to_string());
                    return Some(FaultRule {
                        status,
                        code,
                        delay_ms: header_string(req, "x-wws-fault-delay-ms")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0),
                    });
                }
            }
            if let Some(dp) = header_string(req, "x-wws-delay-point") {
                if dp.eq_ignore_ascii_case(&point_l) {
                    let ms = header_string(req, "x-wws-delay-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(50);
                    return Some(FaultRule {
                        status: 200,
                        code: String::new(),
                        delay_ms: ms,
                    });
                }
            }
        }
        self.fault.rules.get(&point_l).cloned()
    }

    /// Applies a fault at `point`; returns `Err(S3Error)` when the fault is an error injection,
    /// or sleeps for pure delay faults (which never error).
    pub(crate) fn apply_fault(&self, req: Option<&Request>, point: &str) -> Result<(), S3Error> {
        if let Some(rule) = self.fault_rule_for(req, point) {
            if rule.status == 200 && rule.code.is_empty() {
                if rule.delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(rule.delay_ms));
                }
                return Ok(());
            }
            return Err(fault_error(&rule));
        }
        Ok(())
    }

    pub(crate) fn quota_exceeded(res: &str, msg: &str) -> S3Error {
        S3Error::new(403, "QuotaExceeded", msg).with_res(res.to_string())
    }

    pub fn lock_key(&self, bucket: &str, key: &str) -> Result<KeyLock, S3Error> {
        if !self.limits.key_locks {
            return Ok(KeyLock {
                path: PathBuf::new(),
                held: false,
            });
        }
        let dir = self.root.join("locks").join(bucket);
        fs::create_dir_all(&dir).map_err(|e| crate::map_fs_err(e, bucket))?;
        let path = dir.join(format!("{}.lock", sha256_hex(key.as_bytes())));
        let start = Instant::now();
        let timeout = Duration::from_millis(self.limits.key_lock_timeout_ms);
        let stale = Duration::from_millis(self.limits.key_lock_stale_ms);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = f.write_all(random_hex(8).as_bytes());
                    return Ok(KeyLock {
                        path: path.clone(),
                        held: true,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(md) = fs::metadata(&path) {
                        if let Some(age) = md.modified().ok().and_then(|m| m.elapsed().ok()) {
                            if age > stale {
                                let _ = fs::remove_file(&path);
                                continue;
                            }
                        }
                    }
                    if start.elapsed() >= timeout {
                        return Err(S3Error::new(
                            409,
                            "OperationAborted",
                            "A conflicting operation is currently in progress against this resource",
                        )
                        .with_res(format!("/{bucket}/{key}")));
                    }
                    std::thread::sleep(Duration::from_millis(3));
                }
                Err(e) => return Err(crate::map_fs_err(e, bucket)),
            }
        }
    }

    pub(crate) fn bucket_usage(&self, bucket: &str) -> (u64, u64) {
        let mut bytes = 0u64;
        let mut count = 0u64;
        if let Ok(rd) = fs::read_dir(self.bucket_dir(bucket)) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(TMP_PREFIX) || name.starts_with('.') {
                    continue;
                }
                if let Ok(md) = entry.metadata() {
                    if md.is_file() {
                        bytes = bytes.saturating_add(md.len());
                        count += 1;
                    }
                }
            }
        }
        (bytes, count)
    }

    pub(crate) fn check_storage_quota(
        &self,
        bucket: &str,
        key: &str,
        new_size: u64,
    ) -> Result<(), S3Error> {
        let l = &self.limits;
        if l.max_bucket_bytes == 0 && l.max_bucket_objects == 0 && l.max_total_bytes == 0 {
            return Ok(());
        }
        let existing_size = fs::metadata(self.object_data_path(bucket, key))
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len());
        let replacing = existing_size.is_some();
        let existing_bytes = existing_size.unwrap_or(0);

        if l.max_bucket_bytes > 0 || l.max_bucket_objects > 0 {
            let (cur_bytes, cur_objs) = self.bucket_usage(bucket);
            let proj_bytes = cur_bytes
                .saturating_sub(existing_bytes)
                .saturating_add(new_size);
            if l.max_bucket_bytes > 0 && proj_bytes > l.max_bucket_bytes {
                return Err(Self::quota_exceeded(
                    &format!("/{bucket}/{key}"),
                    "The proposed upload exceeds the bucket storage quota",
                ));
            }
            let proj_objs = if replacing { cur_objs } else { cur_objs + 1 };
            if l.max_bucket_objects > 0 && proj_objs > l.max_bucket_objects {
                return Err(Self::quota_exceeded(
                    &format!("/{bucket}/{key}"),
                    "The proposed upload exceeds the maximum number of objects allowed in this bucket",
                ));
            }
        }

        if l.max_total_bytes > 0 {
            let mut total = 0u64;
            if let Ok(rd) = fs::read_dir(self.buckets_dir()) {
                for entry in rd.flatten() {
                    if let Ok(ft) = entry.file_type() {
                        if ft.is_dir() {
                            let b = entry.file_name().to_string_lossy().to_string();
                            total = total.saturating_add(self.bucket_usage(&b).0);
                        }
                    }
                }
            }
            let proj_total = total
                .saturating_sub(if self.bucket_dir(bucket).is_dir() {
                    existing_bytes
                } else {
                    0
                })
                .saturating_add(new_size);
            if proj_total > l.max_total_bytes {
                return Err(Self::quota_exceeded(
                    &format!("/{bucket}/{key}"),
                    "The proposed upload exceeds the total storage quota",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn check_mpu_quota(&self, bucket: &str, res_path: &str) -> Result<(), S3Error> {
        let max = self.limits.max_active_multipart_uploads;
        if max == 0 {
            return Ok(());
        }
        let mut count = 0u64;
        if let Ok(rd) = fs::read_dir(self.multipart_root()) {
            for entry in rd.flatten() {
                if let Ok(raw) = fs::read_to_string(entry.path().join("info.json")) {
                    if let Ok(info) = serde_json::from_str::<crate::UploadInfo>(&raw) {
                        if info.bucket == bucket {
                            count += 1;
                        }
                    }
                }
            }
        }
        if count >= max {
            return Err(Self::quota_exceeded(
                res_path,
                "Too many concurrent multipart uploads",
            ));
        }
        Ok(())
    }

    pub(crate) fn txn_path(&self, bucket: &str, key: &str) -> PathBuf {
        let h = sha256_hex(format!("{bucket}\0{key}").as_bytes());
        self.root.join("txn").join(format!("{h}.json"))
    }

    pub(crate) fn write_txn(
        &self,
        bucket: &str,
        key: &str,
        txn: &ObjectTxn,
    ) -> Result<(), S3Error> {
        let dir = self.root.join("txn");
        fs::create_dir_all(&dir).map_err(|e| crate::map_fs_err(e, bucket))?;
        let dst = self.txn_path(bucket, key);
        let tmp = dir.join(format!("{TMP_PREFIX}{}", random_hex(6)));
        let bytes = serde_json::to_vec(txn)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(&tmp, bytes).map_err(|e| crate::map_fs_err(e, bucket))?;
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            crate::map_fs_err(e, bucket)
        })?;
        Ok(())
    }

    pub(crate) fn recover_object_txn(&self, bucket: &str, key: &str) {
        let p = self.txn_path(bucket, key);
        if !p.is_file() {
            return;
        }
        let mut roll_forward_done = false;
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(txn) = serde_json::from_str::<ObjectTxn>(&raw) {
                let dest = self.object_data_path(bucket, key);
                let matches_data = fs::metadata(&dest)
                    .ok()
                    .map(|md| {
                        md.is_file() && md.len() == txn.size && file_mtime_ns(&md) == txn.mtime_ns
                    })
                    .unwrap_or(false);
                if matches_data {
                    if self.write_meta_direct(bucket, &txn.meta).is_ok() {
                        roll_forward_done = true;
                    }
                } else if txn.tmp_name.starts_with(TMP_PREFIX) {
                    let orphan_tmp = self.bucket_dir(bucket).join(&txn.tmp_name);
                    if orphan_tmp
                        .file_name()
                        .map(|n| n.to_string_lossy().starts_with(TMP_PREFIX))
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_file(orphan_tmp);
                    }
                }
            }
        }
        if roll_forward_done {
            let _ = fs::remove_file(&p);
        } else if let Ok(raw) = fs::read_to_string(&p) {
            // If the journal could not be applied (e.g. data replaced by a newer commit), retire it
            // only when it does not describe the current data file.
            if serde_json::from_str::<ObjectTxn>(&raw)
                .ok()
                .map(|txn| {
                    let dest = self.object_data_path(bucket, key);
                    !fs::metadata(&dest)
                        .ok()
                        .map(|md| md.len() == txn.size && file_mtime_ns(&md) == txn.mtime_ns)
                        .unwrap_or(false)
                })
                .unwrap_or(true)
            {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

pub(crate) struct FaultReader<'a, R: Read> {
    inner: &'a mut R,
    fail_after: Option<u64>,
    read_so_far: u64,
}

impl<'a, R: Read> FaultReader<'a, R> {
    pub(crate) fn new(inner: &'a mut R, fail_after: Option<u64>) -> Self {
        Self {
            inner,
            fail_after,
            read_so_far: 0,
        }
    }
}

impl<R: Read> Read for FaultReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(limit) = self.fail_after {
            if self.read_so_far >= limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "__wws_fault_stream__",
                ));
            }
            let cap = limit.saturating_sub(self.read_so_far).min(buf.len() as u64) as usize;
            let n = self.inner.read(&mut buf[..cap])?;
            self.read_so_far += n as u64;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl S3Server {
    pub(crate) fn stream_fault_after_bytes(&self, req: Option<&Request>) -> Option<u64> {
        if !self.fault.enabled {
            return None;
        }
        if let Some(r) = req {
            if let Some(fp) = header_string(r, "x-wws-fault-point") {
                if fp
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("stream_read"))
                {
                    return Some(
                        header_string(r, "x-wws-fault-after-bytes")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(4096),
                    );
                }
            }
        }
        if self.fault.rules.contains_key("stream_read") {
            return Some(4096);
        }
        None
    }
}
