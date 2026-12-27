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
        eval_put_preconditions(req, existing_meta.as_ref())?;

        let sha_hdr = header_string(req, "x-amz-content-sha256");
        let expected_sha = sha_hdr
            .as_deref()
            .filter(|s| *s != wasm_workers_rs::s3::UNSIGNED_PAYLOAD);
        let cksum_algo = checksum::find_checksum_header(req.headers())
            .map(|(a, _)| a)
            .or_else(|| checksum::requested_checksum_algorithm(req.headers()));
        let expected_cksum = checksum::find_checksum_header(req.headers()).map(|(_, v)| v);

        let tmp_data = self.stream_into_bucket_temp(
            bucket,
            req.body_mut(),
            expected_sha,
            cksum_algo.as_deref(),
        )?;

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
                    };
                    if let Err(e) = self.commit_temp_object(bucket, key, &tmp_data.tmp_path, &meta)
                    {
                        return Err(e);
                    }
                    return self.put_response(&meta, Some(&resp_cksum_header));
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
        };
        self.commit_temp_object(bucket, key, &tmp_data.tmp_path, &meta)?;
        self.put_response(&meta, None)
    }

    fn put_response(
        &self,
        meta: &ObjectMeta,
        cksum: Option<&(String, String)>,
    ) -> Result<http::Response<Body>, S3Error> {
        let mut builder = http::Response::builder()
            .status(200)
            .header("etag", format!("\"{}\"", meta.etag).as_str());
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
        let cksum_b64 = ckh.map(|h| base64::engine::general_purpose::STANDARD.encode(h.finalize()));
        Ok(TempObjectData {
            tmp_path: tmp,
            md5_hex: hex::encode(md5h.finalize()),
            checksum_raw_b64: cksum_b64,
        })
    }

    pub(crate) fn commit_temp_object(
        &self,
        bucket: &str,
        key: &str,
        tmp: &PathBuf,
        meta: &ObjectMeta,
    ) -> Result<(), S3Error> {
        let dest = self.object_data_path(bucket, key);
        fs::rename(tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(tmp);
            map_fs_err(e, key)
        })?;
        self.write_object_meta(bucket, meta)
    }

    pub(crate) fn get_or_head_object(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        head: bool,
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
        )
    }

    pub(crate) fn get_or_head_part(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        part_number: u32,
        head: bool,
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
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_object_range(
        &self,
        req: &Request,
        _bucket: &str,
        _key: &str,
        path: &PathBuf,
        size: u64,
        mtime: i64,
        meta: &ObjectMeta,
        head: bool,
        part_slice: Option<(u64, u64)>,
        parts_count: Option<u32>,
        part_cksum: Option<String>,
    ) -> Result<http::Response<Body>, S3Error> {
        let etag = if meta.etag.is_empty() {
            "d41d8cd98f00b204e9800998ecf8427e".to_string()
        } else {
            meta.etag.clone()
        };
        let quoted_etag = format!("\"{etag}\"");

        // Conditional headers per RFC 7232 precedence.
        if let Some(im) = header_string(req, "if-match") {
            if !etag_list_matches(&im, &quoted_etag) {
                let mut r = S3Error::precondition_failed(
                    "At least one of the pre-conditions you specified did not hold",
                )
                .to_response(head, "req");
                insert_h(&mut r, "etag", &quoted_etag);
                return Ok(r);
            }
        } else if let Some(ius) = header_string(req, "if-unmodified-since") {
            if let Some(ts) = crate::parse_http_date_unix(&ius) {
                if mtime > ts {
                    let mut r = S3Error::precondition_failed(
                        "At least one of the pre-conditions you specified did not hold",
                    )
                    .to_response(head, "req");
                    insert_h(&mut r, "etag", &quoted_etag);
                    return Ok(r);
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
            let mut r = http::Response::builder()
                .status(304)
                .body(Body::empty())
                .unwrap_or_else(|_| http::Response::new(Body::empty()));
            insert_h(&mut r, "etag", &quoted_etag);
            insert_h(&mut r, "last-modified", &http_date_from_unix(mtime));
            return Ok(r);
        }

        // Range applies on full object (when not slicing a specific part).
        let (status, start, len) = if let Some((off, plen)) = part_slice {
            (200u16, off, plen)
        } else {
            match parse_range(header_string(req, "range").as_deref(), size) {
                Ok(Some((s, l))) => (206, s, l),
                Ok(None) => (200, 0, size),
                Err(()) => {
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
            }
        };

        let ct_override = req
            .query_param("response-content-type")
            .map(|s| s.to_string());
        let cc_override = req
            .query_param("response-cache-control")
            .map(|s| s.to_string());
        let cd_override = req
            .query_param("response-content-disposition")
            .map(|s| s.to_string());
        let cl_override = req
            .query_param("response-content-language")
            .map(|s| s.to_string());
        let exp_override = req.query_param("response-expires").map(|s| s.to_string());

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
        let ce = meta.content_encoding.clone();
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
        for (k, v) in &meta.user_metadata {
            insert_h(&mut resp, &format!("x-amz-meta-{k}"), v);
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
        let copy_source = header_string(req, "x-amz-copy-source").unwrap_or_default();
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

        if let Some(cim) = header_string(req, "x-amz-copy-source-if-match") {
            if !etag_list_matches(&cim, &src_quoted) {
                return Err(S3Error::precondition_failed("Source precondition failed")
                    .with_res(res_path.to_string()));
            }
        }
        if let Some(cinm) = header_string(req, "x-amz-copy-source-if-none-match") {
            if etag_list_matches(&cinm, &src_quoted) {
                return Err(S3Error::precondition_failed("Source precondition failed")
                    .with_res(res_path.to_string()));
            }
        }
        if let Some(cims) = header_string(req, "x-amz-copy-source-if-modified-since") {
            if let Some(ts) = crate::parse_http_date_unix(&cims) {
                if src_mtime <= ts {
                    return Err(S3Error::precondition_failed("Source precondition failed")
                        .with_res(res_path.to_string()));
                }
            }
        }
        if let Some(cius) = header_string(req, "x-amz-copy-source-if-unmodified-since") {
            if let Some(ts) = crate::parse_http_date_unix(&cius) {
                if src_mtime > ts {
                    return Err(S3Error::precondition_failed("Source precondition failed")
                        .with_res(res_path.to_string()));
                }
            }
        }

        let replace_meta = header_string(req, "x-amz-metadata-directive")
            .map(|v| v.eq_ignore_ascii_case("REPLACE"))
            .unwrap_or(false);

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
            }
        } else {
            let mut m = src_meta.clone();
            m.key = dst_key.to_string();
            m.etag = tmp_data.md5_hex.clone();
            m.part_sizes = Vec::new();
            m
        };
        self.commit_temp_object(dst_bucket, dst_key, &tmp_data.tmp_path, &meta)?;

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
        let p = part.trim();
        if p == "*" || p == quoted_etag || p.trim_matches('"') == unquoted {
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

pub(crate) fn parse_range(header: Option<&str>, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(h) = header else { return Ok(None) };
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return Err(());
    };
    if spec.contains(',') {
        return Err(());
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
