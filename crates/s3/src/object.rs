use crate::{
    checksum, header_string, map_fs_err, normalize_content_encoding, user_metadata_from_headers,
    xml_response, ObjectMeta, S3Error, S3Server, TMP_PREFIX,
};
use base64::Engine as _;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{
    http_date_from_unix, iso8601_from_unix, percent_decode, unix_now, xml_tag, S3_XMLNS,
};
use wasm_workers_rs::web::{Body, Request};

pub(crate) struct TempObjectData {
    pub tmp_path: PathBuf,
    pub md5_hex: String,
    pub checksum_raw_b64: Option<String>,
    pub crc64ecma: u64,
}

impl S3Server {
    pub(crate) fn put_object(
        &self,
        req: &mut Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let feats = self.features_for(req);
        if !feats.put_if_headers {
            for h in [
                "if-modified-since",
                "if-unmodified-since",
                "if-match",
                "if-none-match",
            ] {
                if header_string(req, h).is_some() {
                    let disp = match h {
                        "if-modified-since" => "If-Modified-Since",
                        "if-unmodified-since" => "If-Unmodified-Since",
                        "if-match" => "If-Match",
                        _ => "If-None-Match",
                    };
                    return Err(S3Error::new(
                        400,
                        "NotImplemented",
                        "A header you provided implies functionality that is not implemented.",
                    )
                    .with_header_name(disp)
                    .with_res(res_path.to_string()));
                }
            }
        }

        // Validate Content-Length header if present.
        if let Some(cl) = req.headers().get("content-length") {
            let s = String::from_utf8_lossy(cl.as_bytes());
            if !s.trim().is_empty() && s.trim().parse::<u64>().is_err() {
                return Err(S3Error::new(
                    400,
                    "InvalidArgument",
                    "Invalid Content-Length header",
                ));
            }
        }

        // Validate Content-MD5 format early -> InvalidDigest vs BadDigest after hashing.
        let content_md5_raw: Option<[u8; 16]> = match req.headers().get("content-md5") {
            Some(hv) => {
                let s = String::from_utf8_lossy(hv.as_bytes());
                let decoded = base64::engine::general_purpose::STANDARD.decode(s.trim().as_bytes());
                match decoded {
                    Ok(v) if v.len() == 16 => Some(v.try_into().unwrap()),
                    _ => {
                        return Err(S3Error::new(
                            400,
                            "InvalidDigest",
                            "The Content-MD5 you specified is not valid.",
                        )
                        .with_res(res_path.to_string()))
                    }
                }
            }
            None => None,
        };

        // Destination preconditions (If-Match / If-None-Match).
        let existing_path = self.object_data_path(bucket, key);
        let existing_meta = if existing_path.is_file() {
            Some(self.read_object_meta(bucket, key))
        } else {
            None
        };
        if feats.forbid_overwrite_oss
            && header_string(req, "x-oss-forbid-overwrite")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            && existing_path.is_file()
        {
            return Err(S3Error::new(
                409,
                "FileAlreadyExists",
                "The object you specified already exists and cannot be overwritten",
            )
            .with_res(res_path.to_string()));
        }
        eval_put_preconditions(req, existing_meta.as_ref())?;

        let put_tags = header_string(req, "x-amz-tagging")
            .map(|raw| crate::tagging::parse_tagging_header(&raw))
            .transpose()?
            .unwrap_or_default();

        let sha_hdr = header_string(req, "x-amz-content-sha256");
        let expected_sha = sha_hdr
            .as_deref()
            .filter(|s| *s != wasm_workers_rs::s3::UNSIGNED_PAYLOAD);
        let cksum_algo = checksum::find_checksum_header(req.headers())
            .map(|(a, _)| a)
            .or_else(|| checksum::requested_checksum_algorithm(req.headers()));
        let expected_cksum = checksum::find_checksum_header(req.headers()).map(|(_, v)| v);

        let fail_after = self.stream_fault_after_bytes(Some(req));
        let tmp_data = {
            let body_reader = req.body_mut();
            let mut wrapped_reader = crate::guard::FaultReader::new(body_reader, fail_after);
            self.stream_into_bucket_temp(
                bucket,
                &mut wrapped_reader,
                expected_sha,
                cksum_algo.as_deref(),
            )?
        };

        if let Some(exp_md5) = content_md5_raw {
            let mut hasher = Md5::new();
            let mut f = File::open(&tmp_data.tmp_path).map_err(|e| map_fs_err(e, res_path))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf).map_err(|e| map_fs_err(e, res_path))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let got = hasher.finalize();
            if got.as_slice() != exp_md5.as_slice() {
                let _ = fs::remove_file(&tmp_data.tmp_path);
                return Err(S3Error::new(
                    400,
                    "BadDigest",
                    "The Content-MD5 you specified did not match what we received.",
                )
                .with_res(res_path.to_string()));
            }
        }

        if let Some(algo) = &cksum_algo {
            let raw_b64 = tmp_data
                .checksum_raw_b64
                .clone()
                .unwrap_or_else(|| base64::engine::general_purpose::STANDARD.encode(Vec::new()));
            // Decode raw bytes for exact comparison.
            let raw_bytes = base64::engine::general_purpose::STANDARD
                .decode(raw_b64.as_bytes())
                .unwrap_or_default();
            match checksum::validate_and_compute(algo, expected_cksum.as_deref(), &raw_bytes) {
                Ok(computed_b64) => {
                    let resp_cksum_header = (checksum::header_name(algo), computed_b64.clone());
                    let meta = ObjectMeta {
                        etag: tmp_data.md5_hex.clone(),
                        content_type: header_string(req, "content-type")
                            .unwrap_or_else(|| "application/octet-stream".to_string()),
                        user_metadata: user_metadata_from_headers(req),
                        storage_class: "STANDARD".to_string(),
                        key: key.to_string(),
                        cache_control: header_string(req, "cache-control"),
                        expires: header_string(req, "expires"),
                        content_encoding: header_string(req, "content-encoding")
                            .and_then(|v| normalize_content_encoding(&v)),
                        content_disposition: header_string(req, "content-disposition"),
                        content_language: header_string(req, "content-language"),
                        part_sizes: Vec::new(),
                        part_checksums: Vec::new(),
                        checksum: Some((algo.clone(), computed_b64)),
                        checksum_type: header_string(req, "x-amz-checksum-type"),
                        tags: put_tags.clone(),
                        crc64ecma: Some(tmp_data.crc64ecma),
                    };
                    if let Err(e) = self.commit_with_prechecks(
                        bucket,
                        key,
                        &tmp_data.tmp_path,
                        &meta,
                        req,
                        res_path,
                    ) {
                        return Err(e);
                    }
                    return self.put_response(bucket, &meta, Some(&resp_cksum_header), &feats);
                }
                Err(_) => {
                    let _ = fs::remove_file(&tmp_data.tmp_path);
                    return Err(S3Error::new(
                        400,
                        "BadDigest",
                        "The checksum value does not match what we received.",
                    )
                    .with_res(res_path.to_string()));
                }
            }
        }

        let meta = ObjectMeta {
            etag: tmp_data.md5_hex.clone(),
            content_type: header_string(req, "content-type")
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            user_metadata: user_metadata_from_headers(req),
            storage_class: "STANDARD".to_string(),
            key: key.to_string(),
            cache_control: header_string(req, "cache-control"),
            expires: header_string(req, "expires"),
            content_encoding: header_string(req, "content-encoding")
                .and_then(|v| normalize_content_encoding(&v)),
            content_disposition: header_string(req, "content-disposition"),
            content_language: header_string(req, "content-language"),
            part_sizes: Vec::new(),
            part_checksums: Vec::new(),
            checksum: None,
            checksum_type: None,
            tags: put_tags,
            crc64ecma: Some(tmp_data.crc64ecma),
        };
        self.commit_with_prechecks(bucket, key, &tmp_data.tmp_path, &meta, req, res_path)?;
        self.put_response(bucket, &meta, None, &feats)
    }

    fn put_response(
        &self,
        bucket: &str,
        meta: &ObjectMeta,
        cksum: Option<&(String, String)>,
        feats: &crate::FeatureFlags,
    ) -> Result<http::Response<Body>, S3Error> {
        let mtime = fs::metadata(self.object_data_path(bucket, &meta.key))
            .ok()
            .map(|md| mtime_secs(&md))
            .unwrap_or_else(unix_now);
        let mut builder = http::Response::builder()
            .status(200)
            .header("etag", format!("\"{}\"", meta.etag).as_str());
        if let Some(exp) = self.lifecycle_expiration_header(bucket, &meta.key, mtime, &meta.tags) {
            builder = builder.header("x-amz-expiration", exp.as_str());
        }
        if feats.crc64ecma_header {
            if let Some(crc) = meta.crc64ecma {
                builder = builder.header("x-oss-hash-crc64ecma", crc.to_string());
            }
        }
        if let Some((h, v)) = cksum {
            builder = builder.header(h.as_str(), v.as_str());
        }
        if let Some(ct) = &meta.checksum_type {
            if cksum.is_some() {
                builder = builder.header("x-amz-checksum-type", ct.as_str());
            }
        }
        builder
            .body(Body::empty())
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
    }

    pub(crate) fn stream_into_bucket_temp<R: Read + ?Sized>(
        &self,
        bucket: &str,
        reader: &mut R,
        expected_sha256: Option<&str>,
        checksum_algo: Option<&str>,
    ) -> Result<TempObjectData, S3Error> {
        let bdir = self.bucket_dir(bucket);
        if !bdir.is_dir() {
            return Err(S3Error::no_bucket(bucket));
        }
        let tmp = bdir.join(format!("{TMP_PREFIX}{}", crate::random_hex(12)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| map_fs_err(e, bucket))?;
        let mut md5h = Md5::new();
        let mut shah = Sha256::new();
        let mut ckh = checksum_algo.and_then(checksum::AlgoHasher::new);
        let mut crc64h = checksum::Crc64Ecma::new();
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
                if let Some(h) = &mut ckh {
                    h.update(&buf[..n]);
                }
                crc64h.update(&buf[..n]);
                file.write_all(&buf[..n])?;
            }
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            if e.kind() == io::ErrorKind::UnexpectedEof
                && e.to_string().contains("__wws_fault_stream__")
            {
                return Err(S3Error::new(
                    400,
                    "IncompleteBody",
                    "The stream upload ended before the complete body was received.",
                )
                .with_res(bucket.to_string()));
            }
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
        let cksum_b64 = ckh.map(|h| base64::engine::general_purpose::STANDARD.encode(h.finalize()));
        Ok(TempObjectData {
            tmp_path: tmp,
            md5_hex: hex::encode(md5h.finalize()),
            checksum_raw_b64: cksum_b64,
            crc64ecma: crc64h.finalize(),
        })
    }

    pub(crate) fn commit_temp_object(
        &self,
        bucket: &str,
        key: &str,
        tmp: &PathBuf,
        meta: &ObjectMeta,
        req: Option<&Request>,
    ) -> Result<(), S3Error> {
        let tmp_md = fs::metadata(tmp).map_err(|e| map_fs_err(e, key))?;
        let size = tmp_md.len();
        for point in ["after_tmp_write", "before_commit"] {
            if let Err(e) = self.apply_fault(req, point) {
                let _ = fs::remove_file(tmp);
                return Err(e.with_res(format!("/{bucket}/{key}")));
            }
        }
        if let Err(e) = self.check_storage_quota(bucket, key, size) {
            let _ = fs::remove_file(tmp);
            return Err(e.with_res(format!("/{bucket}/{key}")));
        }

        let txn = crate::guard::ObjectTxn {
            meta: meta.clone(),
            size,
            mtime_ns: crate::guard::file_mtime_ns(&tmp_md),
            tmp_name: tmp
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
        };
        self.write_txn(bucket, key, &txn)?;

        let dest = self.object_data_path(bucket, key);
        fs::rename(tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(tmp);
            let _ = fs::remove_file(self.txn_path(bucket, key));
            map_fs_err(e, key)
        })?;

        if let Err(e) = self.apply_fault(req, "after_data_rename") {
            // Leave the journal in place: next object access rolls metadata forward
            // to match the committed data bytes.
            return Err(e.with_res(format!("/{bucket}/{key}")));
        }
        if let Err(e) = self.apply_fault(req, "meta_write") {
            return Err(e.with_res(format!("/{bucket}/{key}")));
        }
        self.write_meta_direct(bucket, meta)?;
        let _ = fs::remove_file(self.txn_path(bucket, key));
        Ok(())
    }

    pub(crate) fn commit_with_prechecks(
        &self,
        bucket: &str,
        key: &str,
        tmp: &PathBuf,
        meta: &ObjectMeta,
        req: &Request,
        res_path: &str,
    ) -> Result<(), S3Error> {
        let res: Result<(), S3Error> = (|| {
            let _lk = self.lock_key(bucket, key)?;
            let cur_meta = if self.object_data_path(bucket, key).is_file() {
                Some(self.read_object_meta(bucket, key))
            } else {
                None
            };
            let feats = self.features_for(req);
            if feats.forbid_overwrite_oss
                && header_string(req, "x-oss-forbid-overwrite")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
                && cur_meta.is_some()
            {
                return Err(S3Error::new(
                    409,
                    "FileAlreadyExists",
                    "The object you specified already exists and cannot be overwritten",
                ));
            }
            eval_put_preconditions(req, cur_meta.as_ref())?;
            self.commit_temp_object(bucket, key, tmp, meta, Some(req))
        })();
        if res.is_err() {
            let _ = fs::remove_file(tmp);
        }
        res.map_err(|mut e| {
            if e.resource.is_empty() {
                e.resource = res_path.to_string();
            }
            e
        })
    }

    pub(crate) fn get_or_head_object(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        head: bool,
        identity: crate::policy::Identity,
    ) -> Result<http::Response<Body>, S3Error> {
        let res_path = format!("/{bucket}/{key}");
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.clone();
            e
        })?;
        let path = self.object_data_path(bucket, key);
        let md = fs::metadata(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                S3Error::no_key(bucket, key).with_res(res_path.clone())
            } else {
                map_fs_err(e, &res_path)
            }
        })?;
        let meta = self.read_object_meta(bucket, key);
        self.serve_object_range(
            req,
            bucket,
            key,
            &path,
            md.len(),
            mtime_secs(&md),
            &meta,
            head,
            None,
            None,
            None,
            identity,
        )
    }

    pub(crate) fn get_or_head_part(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        part_number: u32,
        head: bool,
        identity: crate::policy::Identity,
    ) -> Result<http::Response<Body>, S3Error> {
        let res_path = format!("/{bucket}/{key}");
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.clone();
            e
        })?;
        let path = self.object_data_path(bucket, key);
        let md = fs::metadata(&path)
            .map_err(|_| S3Error::no_key(bucket, key).with_res(res_path.clone()))?;
        let meta = self.read_object_meta(bucket, key);
        if part_number == 0 {
            return Err(S3Error::new(
                400,
                "InvalidPart",
                "Part number must be an integer between 1 and 10000, inclusive",
            ));
        }
        if meta.part_sizes.is_empty() {
            if part_number != 1 {
                return Err(S3Error::new(
                    400,
                    "InvalidPart",
                    "The requested part was not found in the completed object",
                ));
            }
            return self.serve_object_range(
                req,
                bucket,
                key,
                &path,
                md.len(),
                mtime_secs(&md),
                &meta,
                head,
                None,
                None,
                None,
                identity,
            );
        }
        let pc = meta.part_sizes.len() as u32;
        if part_number > pc {
            return Err(S3Error::new(
                400,
                "InvalidPart",
                "The requested part was not found in the completed object",
            ));
        }
        let idx = (part_number - 1) as usize;
        let offset: u64 = meta.part_sizes[..idx].iter().sum();
        let plen = meta.part_sizes[idx];
        self.serve_object_range(
            req,
            bucket,
            key,
            &path,
            md.len(),
            mtime_secs(&md),
            &meta,
            head,
            Some((offset, plen)),
            Some(pc),
            meta.part_checksums.get(idx).cloned(),
            identity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_object_range(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        path: &PathBuf,
        size: u64,
        mtime: i64,
        meta: &ObjectMeta,
        head: bool,
        part_slice: Option<(u64, u64)>,
        parts_count: Option<u32>,
        part_cksum: Option<String>,
        identity: crate::policy::Identity,
    ) -> Result<http::Response<Body>, S3Error> {
        let feats = self.features_for(req);
        let etag = if meta.etag.is_empty() {
            "d41d8cd98f00b204e9800998ecf8427e".to_string()
        } else {
            meta.etag.clone()
        };
        let quoted_etag = format!("\"{etag}\"");

        let precondition_resp = || {
            let mut r = S3Error::precondition_failed(
                "At least one of the pre-conditions you specified did not hold",
            )
            .to_response(head, "req");
            insert_h(&mut r, "etag", &quoted_etag);
            r
        };
        let ims_resp = || {
            let mut r = http::Response::builder()
                .status(304)
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty()));
            insert_h(&mut r, "etag", &quoted_etag);
            insert_h(&mut r, "last-modified", &http_date_from_unix(mtime));
            r
        };

        if feats.conditional_oss_combine {
            if let Some(im) = header_string(req, "if-match") {
                if !etag_list_matches(&im, &quoted_etag) {
                    return Ok(precondition_resp());
                }
            }
            if let Some(ius) = header_string(req, "if-unmodified-since") {
                if let Some(ts) = crate::parse_http_date_unix(&ius) {
                    if mtime > ts {
                        return Ok(precondition_resp());
                    }
                }
            }
            if let Some(inm) = header_string(req, "if-none-match") {
                if etag_list_matches(&inm, &quoted_etag) {
                    return Ok(ims_resp());
                }
            }
            if let Some(ims) = header_string(req, "if-modified-since") {
                if let Some(ts) = crate::parse_http_date_unix(&ims) {
                    if mtime <= ts {
                        return Ok(ims_resp());
                    }
                }
            }
        } else {
            if let Some(im) = header_string(req, "if-match") {
                if !etag_list_matches(&im, &quoted_etag) {
                    return Ok(precondition_resp());
                }
            } else if let Some(ius) = header_string(req, "if-unmodified-since") {
                if let Some(ts) = crate::parse_http_date_unix(&ius) {
                    if mtime > ts {
                        return Ok(precondition_resp());
                    }
                }
            }
            let mut not_modified = false;
            if let Some(inm) = header_string(req, "if-none-match") {
                if etag_list_matches(&inm, &quoted_etag) {
                    not_modified = true;
                }
            } else if let Some(ims) = header_string(req, "if-modified-since") {
                if let Some(ts) = crate::parse_http_date_unix(&ims) {
                    if mtime <= ts {
                        not_modified = true;
                    }
                }
            }
            if not_modified {
                return Ok(ims_resp());
            }
        }

        // Range applies on full object (when not slicing a specific part).
        let mut range_hdr = header_string(req, "range");
        if let (Some(_), Some(ir)) = (&range_hdr, header_string(req, "if-range")) {
            let ir_t = ir.trim();
            let ir_ok = if ir_t.starts_with('"') || ir_t.starts_with("W/") || ir_t == "*" {
                ir_t == "*" || etag_list_matches(ir_t, &quoted_etag)
            } else {
                crate::parse_http_date_unix(ir_t)
                    .map(|ts| mtime <= ts)
                    .unwrap_or(false)
            };
            if !ir_ok {
                range_hdr = None;
            }
        }

        if part_slice.is_none() && feats.multi_range && range_hdr.is_some() {
            let oss_multi = header_string(req, "x-oss-multi-range-behavior")
                .map(|v| v.eq_ignore_ascii_case("multi-range"))
                .unwrap_or(false);
            if let Some(rh) = &range_hdr {
                if rh.contains(',') {
                    if feats.multi_range_header_gate && !oss_multi {
                        range_hdr = None;
                    } else {
                        let ranges = match parse_multi_ranges(Some(rh.as_str()), size) {
                            Ok(Some(rs)) if !rs.is_empty() => rs,
                            _ => {
                                range_hdr = None;
                                Vec::new()
                            }
                        };
                        if !ranges.is_empty() {
                            if ranges.len() > 50 {
                                return Err(S3Error::new(
                                    400,
                                    "InvalidRange",
                                    "Multi-range requests support at most 50 ranges",
                                ));
                            }
                            let mut mr = self.serve_multi_range(
                                path,
                                content_type_for_range(req, meta),
                                &quoted_etag,
                                mtime,
                                size,
                                &ranges,
                                head,
                            )?;
                            if feats.crc64ecma_header {
                                if let Some(crc) = meta.crc64ecma {
                                    insert_h(&mut mr, "x-oss-hash-crc64ecma", &crc.to_string());
                                }
                            }
                            return Ok(mr);
                        }
                    }
                }
            }
        }

        let (status, start, len) = if let Some((off, plen)) = part_slice {
            (200u16, off, plen)
        } else {
            match parse_range(range_hdr.as_deref(), size) {
                Ok(Some((s, l))) => (206, s, l),
                Ok(None) => (200, 0, size),
                Err(()) if feats.unsatisfiable_range_416 => {
                    let e = S3Error::new(
                        416,
                        "InvalidRange",
                        "The requested range is not satisfiable",
                    )
                    .with_res(String::new());
                    let mut r = e.to_response(head, "req");
                    insert_h(&mut r, "content-range", &format!("bytes */{size}"));
                    return Ok(r);
                }
                Err(()) => (200, 0, size),
            }
        };

        let allow_overrides = !(feats.response_overrides_200_only
            && (status != 200 || identity == crate::policy::Identity::Anonymous));
        let ct_override = if allow_overrides {
            req.query_param("response-content-type")
                .map(|s| s.to_string())
        } else {
            None
        };
        let cc_override = if allow_overrides {
            req.query_param("response-cache-control")
                .map(|s| s.to_string())
        } else {
            None
        };
        let cd_override = if allow_overrides {
            req.query_param("response-content-disposition")
                .map(|s| s.to_string())
        } else {
            None
        };
        let cl_override = if allow_overrides {
            req.query_param("response-content-language")
                .map(|s| s.to_string())
        } else {
            None
        };
        let exp_override = if allow_overrides {
            req.query_param("response-expires").map(|s| s.to_string())
        } else {
            None
        };
        let ce_override = if allow_overrides {
            req.query_param("response-content-encoding")
                .map(|s| s.to_string())
        } else {
            None
        };

        let content_type = ct_override.unwrap_or_else(|| meta.content_type.clone());
        let mut resp = http::Response::builder()
            .status(status)
            .body(Body::empty())
            .unwrap();
        insert_h(&mut resp, "content-type", &content_type);
        insert_h(&mut resp, "content-length", &len.to_string());
        insert_h(&mut resp, "etag", &quoted_etag);
        insert_h(&mut resp, "last-modified", &http_date_from_unix(mtime));
        insert_h(&mut resp, "accept-ranges", "bytes");
        if head && !meta.tags.is_empty() {
            insert_h(
                &mut resp,
                "x-amz-tagging-count",
                &meta.tags.len().to_string(),
            );
        }
        if let Some(exp) = self.lifecycle_expiration_header(bucket, key, mtime, &meta.tags) {
            insert_h(&mut resp, "x-amz-expiration", &exp);
        }
        if feats.crc64ecma_header {
            if let Some(crc) = meta.crc64ecma {
                insert_h(&mut resp, "x-oss-hash-crc64ecma", &crc.to_string());
            }
        }
        if status == 206 && part_slice.is_none() {
            insert_h(
                &mut resp,
                "content-range",
                &format!("bytes {start}-{}/{size}", start + len.saturating_sub(1)),
            );
        }
        if let Some(pc) = parts_count {
            insert_h(&mut resp, "x-amz-mp-parts-count", &pc.to_string());
        }
        let cc = cc_override.or_else(|| meta.cache_control.clone());
        if let Some(v) = cc {
            insert_h(&mut resp, "cache-control", &v);
        }
        let exp = exp_override.or_else(|| meta.expires.clone());
        if let Some(v) = exp {
            insert_h(&mut resp, "expires", &v);
        }
        let ce = ce_override.or_else(|| meta.content_encoding.clone());
        if let Some(v) = ce {
            insert_h(&mut resp, "content-encoding", &v);
        }
        let cd = cd_override.or_else(|| meta.content_disposition.clone());
        if let Some(v) = cd {
            insert_h(&mut resp, "content-disposition", &v);
        }
        let cl = cl_override.or_else(|| meta.content_language.clone());
        if let Some(v) = cl {
            insert_h(&mut resp, "content-language", &v);
        }
        let meta_prefix = if feats.oss_vendor_headers {
            "x-oss-meta-"
        } else {
            "x-amz-meta-"
        };
        for (k, v) in &meta.user_metadata {
            insert_h(&mut resp, &format!("{meta_prefix}{k}"), v);
        }

        if let Some(pc_val) = &part_cksum {
            if let Some((algo, _)) = &meta.checksum {
                insert_h(&mut resp, &checksum::header_name(algo), &pc_val);
            }
            if let Some(ct) = &meta.checksum_type {
                insert_h(&mut resp, "x-amz-checksum-type", ct);
            }
        }
        let checksum_mode = header_string(req, "x-amz-checksum-mode")
            .map(|s| s.eq_ignore_ascii_case("ENABLED"))
            .unwrap_or(false);
        if checksum_mode && part_cksum.is_none() && status != 206 {
            if let Some((algo, val)) = &meta.checksum {
                insert_h(&mut resp, &checksum::header_name(algo), val);
            }
            if let Some(ct) = &meta.checksum_type {
                if meta.checksum.is_some() {
                    insert_h(&mut resp, "x-amz-checksum-type", ct);
                }
            }
        }

        if head || len == 0 {
            return Ok(resp);
        }

        let mut file = File::open(path).map_err(|e| map_fs_err(e, "open"))?;
        if start > 0 {
            file.seek(SeekFrom::Start(start))
                .map_err(|e| map_fs_err(e, "seek"))?;
        }
        let limited = file.take(len);
        let (parts, _) = resp.into_parts();
        let body = Body::from_reader_with_len(limited, len);
        Ok(http::Response::from_parts(parts, body))
    }

    pub(crate) fn delete_object(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket)?;
        let _key_lock = self.lock_key(bucket, key)?;
        let path = self.object_data_path(bucket, key);
        if path.is_file() {
            if let Some(im) = header_string(req, "if-match") {
                let meta = self.read_object_meta(bucket, key);
                let qe = format!("\"{}\"", meta.etag);
                if !etag_list_matches(&im, &qe) {
                    return Err(S3Error::precondition_failed(
                        "At least one of the pre-conditions you specified did not hold",
                    ));
                }
            }
            self.remove_object_files(bucket, key);
        }
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn copy_object(
        &self,
        req: &Request,
        dst_bucket: &str,
        dst_key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(dst_bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let feats = self.features_for(req);
        let copy_source = header_string(req, "x-amz-copy-source")
            .or_else(|| {
                if feats.oss_copy_headers {
                    header_string(req, "x-oss-copy-source")
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let clean_src = copy_source.split('?').next().unwrap_or("");
        let decoded_src = percent_decode(clean_src.trim_start_matches('/'), false);
        let (src_bucket, src_key) = decoded_src.split_once('/').ok_or_else(|| {
            S3Error::new(400, "InvalidArgument", "Invalid x-amz-copy-source header")
                .with_res(res_path.to_string())
        })?;
        crate::validate_bucket_name(src_bucket)?;
        if !crate::is_valid_object_key(src_key) {
            return Err(S3Error::new(400, "InvalidArgument", "Invalid source key")
                .with_res(res_path.to_string()));
        }
        self.ensure_bucket(src_bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let src_path = self.object_data_path(src_bucket, src_key);
        if !src_path.is_file() {
            return Err(S3Error::no_key(src_bucket, src_key).with_res(res_path.to_string()));
        }
        let src_meta = self.read_object_meta(src_bucket, src_key);
        let src_quoted = format!("\"{}\"", src_meta.etag);
        let src_md = fs::metadata(&src_path).map_err(|e| map_fs_err(e, res_path))?;
        let src_mtime = mtime_secs(&src_md);

        let copy_hdr = |suffix: &str| -> Option<String> {
            header_string(req, &format!("x-amz-copy-source-{suffix}")).or_else(|| {
                if feats.oss_copy_headers {
                    header_string(req, &format!("x-oss-copy-source-{suffix}"))
                } else {
                    None
                }
            })
        };
        if let Some(cim) = copy_hdr("if-match") {
            if !etag_list_matches(&cim, &src_quoted) {
                return Err(S3Error::precondition_failed("Source precondition failed")
                    .with_res(res_path.to_string()));
            }
        }
        if let Some(cinm) = copy_hdr("if-none-match") {
            if etag_list_matches(&cinm, &src_quoted) {
                return Err(S3Error::precondition_failed("Source precondition failed")
                    .with_res(res_path.to_string()));
            }
        }
        if let Some(cims) = copy_hdr("if-modified-since") {
            if let Some(ts) = crate::parse_http_date_unix(&cims) {
                if src_mtime <= ts {
                    return Err(S3Error::precondition_failed("Source precondition failed")
                        .with_res(res_path.to_string()));
                }
            }
        }
        if let Some(cius) = copy_hdr("if-unmodified-since") {
            if let Some(ts) = crate::parse_http_date_unix(&cius) {
                if src_mtime > ts {
                    return Err(S3Error::precondition_failed("Source precondition failed")
                        .with_res(res_path.to_string()));
                }
            }
        }

        let dir_hdr = |name: &str, oss_name: &str| -> Option<String> {
            header_string(req, name).or_else(|| {
                if feats.oss_copy_headers {
                    header_string(req, oss_name)
                } else {
                    None
                }
            })
        };
        let replace_meta = dir_hdr("x-amz-metadata-directive", "x-oss-metadata-directive")
            .map(|v| v.eq_ignore_ascii_case("REPLACE"))
            .unwrap_or(false);
        let tag_directive_replace = dir_hdr("x-amz-tagging-directive", "x-oss-tagging-directive")
            .map(|v| v.eq_ignore_ascii_case("REPLACE"))
            .unwrap_or(false);
        let copy_tags = if tag_directive_replace {
            header_string(req, "x-amz-tagging")
                .map(|raw| crate::tagging::parse_tagging_header(&raw))
                .transpose()?
                .unwrap_or_default()
        } else {
            src_meta.tags.clone()
        };

        if src_bucket == dst_bucket && src_key == dst_key && !replace_meta {
            return Err(S3Error::new(400, "InvalidRequest", "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.").with_res(res_path.to_string()));
        }

        let mut f = File::open(&src_path).map_err(|e| map_fs_err(e, res_path))?;
        let tmp_data = self.stream_into_bucket_temp(dst_bucket, &mut f, None, None)?;
        let meta = if replace_meta {
            ObjectMeta {
                etag: tmp_data.md5_hex.clone(),
                content_type: header_string(req, "content-type")
                    .unwrap_or_else(|| src_meta.content_type.clone()),
                user_metadata: user_metadata_from_headers(req),
                storage_class: "STANDARD".to_string(),
                key: dst_key.to_string(),
                cache_control: header_string(req, "cache-control").or(src_meta.cache_control),
                expires: header_string(req, "expires").or(src_meta.expires),
                content_encoding: header_string(req, "content-encoding")
                    .and_then(|v| normalize_content_encoding(&v))
                    .or(src_meta.content_encoding),
                content_disposition: header_string(req, "content-disposition")
                    .or(src_meta.content_disposition),
                content_language: header_string(req, "content-language")
                    .or(src_meta.content_language),
                part_sizes: Vec::new(),
                part_checksums: Vec::new(),
                checksum: None,
                checksum_type: None,
                tags: copy_tags.clone(),
                crc64ecma: None,
            }
        } else {
            let mut m = src_meta.clone();
            m.key = dst_key.to_string();
            m.etag = tmp_data.md5_hex.clone();
            m.part_sizes = Vec::new();
            m.tags = copy_tags;
            m.crc64ecma = None;
            m
        };
        {
            let _lk = self.lock_key(dst_bucket, dst_key)?;
            if let Err(e) =
                self.commit_temp_object(dst_bucket, dst_key, &tmp_data.tmp_path, &meta, Some(req))
            {
                let _ = fs::remove_file(&tmp_data.tmp_path);
                return Err(e);
            }
        }

        let mtime = unix_now();
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyObjectResult xmlns=\"{S3_XMLNS}\">{}{}</CopyObjectResult>",
            xml_tag("LastModified", &iso8601_from_unix(mtime)),
            xml_tag("ETag", &format!("\"{}\"", meta.etag)),
        );
        Ok(xml_response(200, xml))
    }
}

pub(crate) fn mtime_secs(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(unix_now)
}

pub(crate) fn insert_h(resp: &mut http::Response<Body>, name: &str, value: &str) {
    if let (Ok(hn), Ok(hv)) = (
        http::header::HeaderName::from_bytes(name.as_bytes()),
        http::HeaderValue::from_bytes(value.as_bytes()),
    ) {
        resp.headers_mut().insert(hn, hv);
    }
}

pub(crate) fn etag_list_matches(list: &str, quoted_etag: &str) -> bool {
    let unquoted = quoted_etag.trim_matches('"');
    for part in list.split(',') {
        let p_raw = part.trim();
        if p_raw == "*" {
            return true;
        }
        let p = p_raw.strip_prefix("W/").unwrap_or(p_raw);
        if p == quoted_etag || p.trim_matches('"') == unquoted {
            return true;
        }
    }
    false
}

pub(crate) fn eval_put_preconditions(
    req: &Request,
    existing: Option<&ObjectMeta>,
) -> Result<(), S3Error> {
    if let Some(im) = header_string(req, "if-match") {
        match existing {
            None => {
                return Err(S3Error::new(
                    404,
                    "NoSuchKey",
                    "The specified key does not exist",
                ))
            }
            Some(m) => {
                let qe = format!("\"{}\"", m.etag);
                if !etag_list_matches(&im, &qe) {
                    return Err(S3Error::precondition_failed(
                        "At least one of the pre-conditions you specified did not hold",
                    ));
                }
            }
        }
    }
    if let Some(inm) = header_string(req, "if-none-match") {
        if let Some(m) = existing {
            let qe = format!("\"{}\"", m.etag);
            if etag_list_matches(&inm, &qe) {
                return Err(S3Error::precondition_failed(
                    "At least one of the pre-conditions you specified did not hold",
                ));
            }
        }
    }
    Ok(())
}

enum ParsedRange {
    Slice(u64, u64),
    Unsatisfiable,
    Malformed,
}

fn parse_single_range_spec(spec: &str, size: u64) -> ParsedRange {
    if size == 0 {
        return ParsedRange::Unsatisfiable;
    }
    let Some((a_raw, b_raw)) = spec.split_once('-') else {
        return ParsedRange::Malformed;
    };
    let a = a_raw.trim();
    let b = b_raw.trim();
    if a.is_empty() && b.is_empty() {
        return ParsedRange::Malformed;
    }
    if !a.bytes().all(|c| c.is_ascii_digit()) || !b.bytes().all(|c| c.is_ascii_digit()) {
        return ParsedRange::Malformed;
    }
    if a.is_empty() {
        let Ok(suffix) = b.parse::<u64>() else {
            return ParsedRange::Malformed;
        };
        if suffix == 0 {
            return ParsedRange::Unsatisfiable;
        }
        let start = size.saturating_sub(suffix);
        return ParsedRange::Slice(start, size - start);
    }
    let Ok(start) = a.parse::<u64>() else {
        return ParsedRange::Malformed;
    };
    if start >= size {
        return ParsedRange::Unsatisfiable;
    }
    let end_incl = if b.is_empty() {
        size - 1
    } else {
        match b.parse::<u64>() {
            Ok(v) => v.min(size - 1),
            Err(_) => return ParsedRange::Malformed,
        }
    };
    if end_incl < start {
        return ParsedRange::Malformed;
    }
    ParsedRange::Slice(start, end_incl - start + 1)
}

pub(crate) fn parse_range(header: Option<&str>, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(h) = header else { return Ok(None) };
    let ht = h.trim();
    let Some(spec) = ht
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bytes="))
        .map(|_| &ht[6..])
    else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    match parse_single_range_spec(spec, size) {
        ParsedRange::Slice(s, l) => Ok(Some((s, l))),
        ParsedRange::Unsatisfiable => Err(()),
        ParsedRange::Malformed => Ok(None),
    }
}

pub(crate) fn parse_multi_ranges(
    header: Option<&str>,
    size: u64,
) -> Result<Option<Vec<(u64, u64)>>, ()> {
    let Some(h) = header else { return Ok(None) };
    let ht = h.trim();
    let Some(spec) = ht
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bytes="))
        .map(|_| &ht[6..])
    else {
        return Ok(None);
    };
    if !spec.contains(',') || size == 0 {
        return Ok(None);
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Ok(None);
        }
        match parse_single_range_spec(p, size) {
            ParsedRange::Slice(s, l) => out.push((s, l)),
            _ => return Ok(None),
        }
    }
    Ok(Some(out))
}

fn content_type_for_range(req: &Request, meta: &ObjectMeta) -> String {
    req.query_param("response-content-type")
        .map(|s| s.to_string())
        .unwrap_or_else(|| meta.content_type.clone())
}

struct MultiRangeBody {
    file: File,
    parts: Vec<(u64, u64, Vec<u8>, Vec<u8>)>,
    closing: Vec<u8>,
    idx: usize,
    phase: u8,
    seg_pos: u64,
    total_len: u64,
}

impl MultiRangeBody {
    fn new(file: File, ranges: &[(u64, u64)], total_size: u64, ct: &str, boundary: &str) -> Self {
        let mut parts = Vec::new();
        let mut total_len = 0u64;
        for &(s, l) in ranges {
            let end_incl = s + l - 1;
            let hdr = format!(
                "--{boundary}\r\nContent-Type: {ct}\r\nContent-Range: bytes {s}-{end_incl}/{total_size}\r\n\r\n"
            )
            .into_bytes();
            let tail = b"\r\n".to_vec();
            total_len = total_len
                .saturating_add(hdr.len() as u64)
                .saturating_add(l)
                .saturating_add(tail.len() as u64);
            parts.push((s, l, hdr, tail));
        }
        let closing = format!("--{boundary}--\r\n").into_bytes();
        total_len = total_len.saturating_add(closing.len() as u64);
        Self {
            file,
            parts,
            closing,
            idx: 0,
            phase: 0,
            seg_pos: 0,
            total_len,
        }
    }
}

impl Read for MultiRangeBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.idx >= self.parts.len() {
                if self.phase == 0 {
                    self.phase = 1;
                    self.seg_pos = 0;
                }
                if self.phase == 1 && (self.seg_pos as usize) < self.closing.len() {
                    let n = (self.closing.len() - self.seg_pos as usize).min(buf.len());
                    buf[..n].copy_from_slice(
                        &self.closing[self.seg_pos as usize..self.seg_pos as usize + n],
                    );
                    self.seg_pos += n as u64;
                    return Ok(n);
                }
                return Ok(0);
            }
            let (start, len, hdr, tail) = &self.parts[self.idx];
            match self.phase {
                0 => {
                    if (self.seg_pos as usize) < hdr.len() {
                        let n = (hdr.len() - self.seg_pos as usize).min(buf.len());
                        buf[..n].copy_from_slice(
                            &hdr[self.seg_pos as usize..self.seg_pos as usize + n],
                        );
                        self.seg_pos += n as u64;
                        return Ok(n);
                    }
                    self.phase = 1;
                    self.seg_pos = 0;
                }
                1 => {
                    if self.seg_pos < *len {
                        if self.seg_pos == 0 {
                            self.file
                                .seek(SeekFrom::Start(*start))
                                .map_err(io::Error::other)?;
                        }
                        let want = (*len - self.seg_pos).min(buf.len() as u64) as usize;
                        let n = self.file.read(&mut buf[..want])?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "object truncated during range read",
                            ));
                        }
                        self.seg_pos += n as u64;
                        return Ok(n);
                    }
                    self.phase = 2;
                    self.seg_pos = 0;
                }
                _ => {
                    if (self.seg_pos as usize) < tail.len() {
                        let n = (tail.len() - self.seg_pos as usize).min(buf.len());
                        buf[..n].copy_from_slice(
                            &tail[self.seg_pos as usize..self.seg_pos as usize + n],
                        );
                        self.seg_pos += n as u64;
                        return Ok(n);
                    }
                    self.idx += 1;
                    self.phase = 0;
                    self.seg_pos = 0;
                }
            }
        }
    }
}

impl S3Server {
    fn serve_multi_range(
        &self,
        path: &PathBuf,
        content_type: String,
        quoted_etag: &str,
        mtime: i64,
        total_size: u64,
        ranges: &[(u64, u64)],
        head: bool,
    ) -> Result<http::Response<Body>, S3Error> {
        let boundary = format!("wws-s3-range-{}", crate::random_hex(12));
        let file = File::open(path).map_err(|e| map_fs_err(e, "open"))?;
        let body_reader = MultiRangeBody::new(file, ranges, total_size, &content_type, &boundary);
        let content_len = body_reader.total_len;
        let parts = http::Response::builder()
            .status(206)
            .header("etag", quoted_etag)
            .header("last-modified", http_date_from_unix(mtime))
            .header("accept-ranges", "bytes")
            .header(
                "content-type",
                format!("multipart/byteranges; boundary={boundary}"),
            )
            .header("content-length", content_len.to_string())
            .body(())
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?
            .into_parts()
            .0;
        if head {
            return Ok(http::Response::from_parts(parts, Body::empty()));
        }
        Ok(http::Response::from_parts(
            parts,
            Body::from_reader_with_len(body_reader, content_len),
        ))
    }
}

impl S3Server {
    pub(crate) fn get_object_attributes(
        &self,
        _req: &Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let path = self.object_data_path(bucket, key);
        let md = std::fs::metadata(&path)
            .map_err(|_| S3Error::no_key(bucket, key).with_res(res_path.to_string()))?;
        let meta = self.read_object_meta(bucket, key);
        let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><GetObjectAttributesOutput xmlns=\"{S3_XMLNS}\">");
        xml.push_str(&xml_tag("ETag", &format!("\"{}\"", meta.etag)));
        if let Some((algo, val)) = &meta.checksum {
            xml.push_str("<Checksum>");
            xml.push_str(&xml_tag(&checksum::field_name(algo), val));
            if let Some(ct) = &meta.checksum_type {
                xml.push_str(&xml_tag("ChecksumType", ct));
            }
            xml.push_str("</Checksum>");
        }
        xml.push_str(&xml_tag("ObjectSize", &md.len().to_string()));
        xml.push_str(&xml_tag("StorageClass", &meta.storage_class));
        xml.push_str(&xml_tag(
            "LastModified",
            &http_date_from_unix(mtime_secs(&md)),
        ));
        xml.push_str("</GetObjectAttributesOutput>");
        Ok(xml_response(200, xml))
    }
}
