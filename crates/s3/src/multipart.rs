use crate::checksum::AlgoHasher;
use crate::object::eval_put_preconditions;
use crate::{
    checksum, header_string, map_fs_err, normalize_content_encoding, random_hex, read_small_body,
    user_metadata_from_headers, xml_response, CompletedUploadRecord, ObjectMeta, PartMeta, S3Error,
    S3Server, UploadInfo, TMP_PREFIX,
};
use base64::Engine as _;
use md5::Md5;
use sha2::Digest;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{
    extract_blocks, extract_tag, iso8601_from_unix, percent_decode, unix_now, uri_encode_key,
    xml_tag, S3_XMLNS,
};
use wasm_workers_rs::web::{Body, Request};

impl S3Server {
    pub(crate) fn read_upload_info(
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

    pub(crate) fn create_multipart_upload(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        self.check_mpu_quota(bucket, res_path)?;
        let uid = format!("{}{}", random_hex(24), random_hex(8));
        let udir = self.upload_dir(&uid);
        fs::create_dir_all(udir.join("parts")).map_err(|e| map_fs_err(e, res_path))?;

        let cksum_algo = header_string(req, "x-amz-checksum-algorithm")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| checksum::is_valid_algorithm(s))
            .or_else(|| checksum::find_checksum_header(req.headers()).map(|(a, _)| a));
        let cksum_type = header_string(req, "x-amz-checksum-type");

        let info = UploadInfo {
            upload_id: uid.clone(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            content_type: header_string(req, "content-type")
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            user_metadata: user_metadata_from_headers(req),
            initiated: unix_now(),
            cache_control: header_string(req, "cache-control"),
            expires: header_string(req, "expires"),
            content_encoding: header_string(req, "content-encoding")
                .and_then(|v| normalize_content_encoding(&v)),
            content_disposition: header_string(req, "content-disposition"),
            content_language: header_string(req, "content-language"),
            checksum_algorithm: cksum_algo.clone(),
            checksum_type: cksum_type.clone(),
            tags: header_string(req, "x-amz-tagging")
                .map(|raw| crate::tagging::parse_tagging_header(&raw))
                .transpose()?
                .unwrap_or_default(),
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
        let mut builder = http::Response::builder()
            .status(200)
            .header("content-type", "application/xml");
        if let Some(a) = &cksum_algo {
            builder = builder.header("x-amz-checksum-algorithm", a.as_str());
        }
        if let Some(t) = &cksum_type {
            builder = builder.header("x-amz-checksum-type", t.as_str());
        }
        builder
            .body(Body::from(xml))
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
    }

    pub(crate) fn upload_part(
        &self,
        req: &mut Request,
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
        let max_pn = self.limits.max_parts_per_upload.clamp(1, 10_000);
        if part_number == 0 || part_number > max_pn {
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Part number must be an integer between 1 and 10000, inclusive",
            )
            .with_res(res_path.to_string()));
        }
        let (udir, info) = self.read_upload_info(bucket, key, upload_id)?;
        let parts_dir = udir.join("parts");

        let algo = checksum::find_checksum_header(req.headers())
            .map(|(a, _)| a)
            .or_else(|| info.checksum_algorithm.clone());
        let expected_ck = checksum::find_checksum_header(req.headers()).map(|(_, v)| v);

        let parts_dir_clone = parts_dir.clone();
        let tmp_path = parts_dir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| map_fs_err(e, res_path))?;
        let mut md5h = Md5::new();
        let mut ckh = algo.as_deref().and_then(AlgoHasher::new);
        let mut crc64h = crate::checksum::Crc64Ecma::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let stream_res: io::Result<()> = (|| {
            loop {
                let n = req.body_mut().read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                md5h.update(&buf[..n]);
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
        if let Err(e) = stream_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(map_fs_err(e, res_path));
        }

        let md5_hex = hex::encode(md5h.finalize());
        let mut part_ck_b64: Option<String> = None;
        if let Some(algo_name) = &algo {
            let ckh_val = ckh.map(|h| h.finalize()).unwrap_or_default();
            match checksum::validate_and_compute(algo_name, expected_ck.as_deref(), &ckh_val) {
                Ok(v) => part_ck_b64 = Some(v),
                Err(_) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(S3Error::new(
                        400,
                        "BadDigest",
                        "The checksum value does not match what we received.",
                    )
                    .with_res(res_path.to_string()));
                }
            }
        }

        let dest = parts_dir.join(format!("{part_number}.bin"));
        fs::rename(&tmp_path, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            map_fs_err(e, res_path)
        })?;
        let part_crc = crc64h.finalize();
        let pmeta = PartMeta {
            etag: md5_hex.clone(),
            size: total,
            key: key.to_string(),
            checksum_value: part_ck_b64.clone(),
            crc64ecma: Some(part_crc),
        };
        let praw = serde_json::to_vec(&pmeta)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(parts_dir.join(format!("{part_number}.json")), praw)
            .map_err(|e| map_fs_err(e, res_path))?;
        let _ = parts_dir_clone;

        let mut builder = http::Response::builder()
            .status(200)
            .header("etag", format!("\"{md5_hex}\"").as_str());
        if let (Some(algo_name), Some(ck_val)) = (&algo, &part_ck_b64) {
            builder = builder.header(checksum::header_name(algo_name), ck_val.as_str());
        }
        if self.features_for(req).crc64ecma_header {
            builder = builder.header("x-oss-hash-crc64ecma", part_crc.to_string());
        }
        builder
            .body(Body::empty())
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
    }

    pub(crate) fn upload_part_copy(
        &self,
        req: &Request,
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
                "Part number must be between 1 and 10000",
            )
            .with_res(res_path.to_string()));
        }
        let (udir, info) = self.read_upload_info(bucket, key, upload_id)?;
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
        if !self.bucket_dir(src_bucket).is_dir() {
            return Err(S3Error::no_bucket(src_bucket).with_res(res_path.to_string()));
        }
        let src_path = self.object_data_path(src_bucket, src_key);
        if !src_path.is_file() {
            return Err(S3Error::no_key(src_bucket, src_key).with_res(res_path.to_string()));
        }
        let src_md = fs::metadata(&src_path).map_err(|e| map_fs_err(e, res_path))?;
        let src_size = src_md.len();

        let range_hdr = header_string(req, "x-amz-copy-source-range").or_else(|| {
            if feats.oss_copy_headers {
                header_string(req, "x-oss-copy-source-range")
            } else {
                None
            }
        });
        let (start, len): (u64, u64) = if let Some(rh) = range_hdr {
            let Some(spec) = rh.trim().strip_prefix("bytes=") else {
                return Err(
                    S3Error::new(400, "InvalidArgument", "Invalid CopySourceRange")
                        .with_res(res_path.to_string()),
                );
            };
            if spec.contains(',') {
                return Err(S3Error::new(
                    400,
                    "InvalidArgument",
                    "Multiple copy source ranges are not supported",
                )
                .with_res(res_path.to_string()));
            }
            let Some((a, b)) = spec.split_once('-') else {
                return Err(S3Error::new(400, "InvalidArgument", "Malformed range")
                    .with_res(res_path.to_string()));
            };
            if a.trim().is_empty() {
                return Err(S3Error::new(400, "InvalidArgument", "Malformed range")
                    .with_res(res_path.to_string()));
            }
            let Ok(st) = a.trim().parse::<u64>() else {
                return Err(S3Error::new(400, "InvalidArgument", "Malformed range")
                    .with_res(res_path.to_string()));
            };
            if b.trim().is_empty() {
                if st >= src_size {
                    return Err(S3Error::new(
                        416,
                        "InvalidRange",
                        "The requested range is not satisfiable",
                    )
                    .with_res(res_path.to_string()));
                }
                (st, src_size - st)
            } else {
                let Ok(en) = b.trim().parse::<u64>() else {
                    return Err(S3Error::new(400, "InvalidArgument", "Malformed range")
                        .with_res(res_path.to_string()));
                };
                if st >= src_size || en < st || en >= src_size {
                    return Err(S3Error::new(
                        416,
                        "InvalidRange",
                        "The requested range is not satisfiable",
                    )
                    .with_res(res_path.to_string()));
                }
                (st, en.min(src_size - 1) - st + 1)
            }
        } else {
            (0, src_size)
        };

        let parts_dir = udir.join("parts");
        let tmp_path = parts_dir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| map_fs_err(e, res_path))?;
        let mut src_f = File::open(&src_path).map_err(|e| map_fs_err(e, res_path))?;
        src_f
            .seek(SeekFrom::Start(start))
            .map_err(|e| map_fs_err(e, res_path))?;
        let mut limited = src_f.take(len);
        let mut md5h = Md5::new();
        let mut ckh = info.checksum_algorithm.as_deref().and_then(AlgoHasher::new);
        let mut copied = 0u64;
        let mut buf = [0u8; 64 * 1024];
        let res: io::Result<()> = (|| {
            loop {
                let n = limited.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                copied += n as u64;
                md5h.update(&buf[..n]);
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
            let _ = fs::remove_file(&tmp_path);
            return Err(map_fs_err(e, res_path));
        }
        let md5_hex = hex::encode(md5h.finalize());
        let cksum_val = ckh.map(|h| base64::engine::general_purpose::STANDARD.encode(h.finalize()));

        let dest = parts_dir.join(format!("{part_number}.bin"));
        fs::rename(&tmp_path, &dest).map_err(|e| map_fs_err(e, res_path))?;
        let pmeta = PartMeta {
            etag: md5_hex.clone(),
            size: copied,
            key: key.to_string(),
            checksum_value: cksum_val.clone(),
            crc64ecma: None,
        };
        let praw = serde_json::to_vec(&pmeta)
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))?;
        fs::write(parts_dir.join(format!("{part_number}.json")), praw)
            .map_err(|e| map_fs_err(e, res_path))?;

        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyPartResult xmlns=\"{S3_XMLNS}\">{}{}</CopyPartResult>",
            xml_tag("LastModified", &iso8601_from_unix(unix_now())),
            xml_tag("ETag", &format!("\"{md5_hex}\"")),
        );
        Ok(xml_response(200, xml))
    }

    pub(crate) fn complete_multipart_upload(
        &self,
        req: &mut Request,
        bucket: &str,
        key: &str,
        upload_id: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let done_path = self.done_upload_path(upload_id);
        let udir_check = self.upload_dir(upload_id);
        if !udir_check.is_dir() {
            if let Ok(raw) = fs::read_to_string(&done_path) {
                if let Ok(rec) = serde_json::from_str::<CompletedUploadRecord>(&raw) {
                    return Ok(xml_response(200, rec.xml));
                }
            }
            return Err(S3Error::no_upload().with_res(res_path.to_string()));
        }
        let (udir, info) = self.read_upload_info(bucket, key, upload_id)?;
        let body_bytes = read_small_body(req, 32 * 1024 * 1024)?;
        let xml = String::from_utf8_lossy(&body_bytes).to_string();

        let mut raw_parts: Vec<(u32, String, Option<String>)> = Vec::new();
        for block in extract_blocks(&xml, "Part") {
            let pn: u32 = extract_tag(block, "PartNumber")
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| S3Error::new(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema").with_res(res_path.to_string()))?;
            let etag = extract_tag(block, "ETag")
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string();
            let ck_val = if let Some(algo) = &info.checksum_algorithm {
                extract_tag(block, &checksum::field_name(algo))
            } else {
                None
            };
            raw_parts.push((pn, etag, ck_val));
        }
        if raw_parts.is_empty() {
            return Err(S3Error::new(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema").with_res(res_path.to_string()));
        }

        // Deduplicate by PartNumber keeping the last entry in document order.
        let mut seen: HashSet<u32> = HashSet::new();
        let mut rev_parts: Vec<(u32, String, Option<String>)> = Vec::new();
        for item in raw_parts.into_iter().rev() {
            if seen.insert(item.0) {
                rev_parts.push(item);
            }
        }
        rev_parts.reverse();
        for w in rev_parts.windows(2) {
            if w[0].0 >= w[1].0 {
                return Err(S3Error::new(400, "InvalidPartOrder", "The list of parts was not in ascending order. Parts must be ordered by part number.").with_res(res_path.to_string()));
            }
        }

        let parts_dir = udir.join("parts");
        let mut part_files: Vec<(u32, PathBuf, PartMeta)> = Vec::new();
        for (pn, etag, xml_ck) in &rev_parts {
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
            if let Some(algo_name) = &info.checksum_algorithm {
                let expected_part_ck = match &pmeta.checksum_value {
                    Some(v) => v,
                    None => {
                        return Err(S3Error::new(
                            400,
                            "BadDigest",
                            "Part checksum missing for checksum-enabled upload",
                        )
                        .with_res(res_path.to_string()))
                    }
                };
                match xml_ck {
                    Some(got_ck) if got_ck.trim() == expected_part_ck => {}
                    _ => {
                        return Err(S3Error::new(400, "BadDigest", "The checksum you specified does not match the part checksum or is missing.").with_res(res_path.to_string()));
                    }
                }
                let _ = algo_name;
            }
            part_files.push((*pn, pbin, pmeta));
        }
        let last_idx = part_files.len() - 1;
        for (i, (_, _, pmeta)) in part_files.iter().enumerate() {
            if i != last_idx && pmeta.size < self.min_part_size {
                return Err(S3Error::new(
                    400,
                    "EntityTooSmall",
                    "Your proposed upload is smaller than the minimum allowed object size.",
                )
                .with_res(res_path.to_string()));
            }
        }

        // Precondition check against current object before committing.
        let existing_path = self.object_data_path(bucket, key);
        let existing_meta = if existing_path.is_file() {
            Some(self.read_object_meta(bucket, key))
        } else {
            None
        };
        eval_put_preconditions(req, existing_meta.as_ref())?;

        // Concatenate parts streaming into temp object file and compute full-object checksum.
        let bdir = self.bucket_dir(bucket);
        let tmp = bdir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| map_fs_err(e, res_path))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut full_ckh = info.checksum_algorithm.as_deref().and_then(AlgoHasher::new);
        let mut full_crc64h = crate::checksum::Crc64Ecma::new();
        let mut part_md5s_raw: Vec<u8> = Vec::new();
        let mut part_sizes: Vec<u64> = Vec::new();
        let mut part_cksums_b64: Vec<String> = Vec::new();

        for (_, pbin, pmeta) in &part_files {
            if let Ok(raw_md5) = hex::decode(&pmeta.etag) {
                part_md5s_raw.extend_from_slice(&raw_md5);
            }
            part_sizes.push(pmeta.size);
            if let Some(cv) = &pmeta.checksum_value {
                part_cksums_b64.push(cv.clone());
            }
            let mut f = File::open(pbin).map_err(|e| map_fs_err(e, res_path))?;
            loop {
                let n = f.read(&mut buf).map_err(|e| map_fs_err(e, res_path))?;
                if n == 0 {
                    break;
                }
                if let Some(h) = &mut full_ckh {
                    h.update(&buf[..n]);
                }
                full_crc64h.update(&buf[..n]);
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

        let overall_md5 = hex::encode(Md5::digest(&part_md5s_raw));
        let final_etag = format!("{}-{}", overall_md5, part_files.len());

        let mut final_ck: Option<(String, String)> = None;
        let mut final_ck_type: Option<String> = None;
        if let Some(algo_name) = &info.checksum_algorithm {
            let full_b64 = base64::engine::general_purpose::STANDARD
                .encode(full_ckh.map(|h| h.finalize()).unwrap_or_default());
            let (val, ct) = checksum::multipart_checksum_value(
                algo_name,
                info.checksum_type.as_deref(),
                &part_cksums_b64,
                &full_b64,
            );
            // Client-supplied Complete checksum header must match computed value if provided.
            let hdr_ck = header_string(req, &checksum::header_name(algo_name)).or_else(|| {
                req.query_param(&format!("checksum-{}", algo_name.to_ascii_lowercase()))
                    .map(|s| s.to_string())
            });
            if let Some(supplied) = hdr_ck {
                if supplied.trim() != val {
                    let _ = fs::remove_file(&tmp);
                    return Err(S3Error::new(
                        400,
                        "BadDigest",
                        "The checksum value you provided does not match what we computed.",
                    )
                    .with_res(res_path.to_string()));
                }
            }
            final_ck_type = Some(ct);
            final_ck = Some((algo_name.clone(), val));
        }

        let all_parts_have_crc = part_files.iter().all(|(_, _, pm)| pm.crc64ecma.is_some());
        let complete_crc = if all_parts_have_crc {
            Some(full_crc64h.finalize())
        } else {
            None
        };
        let meta = ObjectMeta {
            etag: final_etag.clone(),
            content_type: info.content_type.clone(),
            user_metadata: info.user_metadata.clone(),
            storage_class: "STANDARD".to_string(),
            key: key.to_string(),
            cache_control: info.cache_control.clone(),
            expires: info.expires.clone(),
            content_encoding: info.content_encoding.clone(),
            content_disposition: info.content_disposition.clone(),
            content_language: info.content_language.clone(),
            part_sizes,
            part_checksums: part_cksums_b64.clone(),
            checksum: final_ck.clone(),
            checksum_type: final_ck_type.clone(),
            tags: info.tags.clone(),
            crc64ecma: complete_crc,
        };
        self.commit_with_prechecks(bucket, key, &tmp, &meta, req, res_path)?;
        let _ = fs::remove_dir_all(&udir);

        let location = format!("/{bucket}/{}", uri_encode_key(key));
        let mut xml_out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult xmlns=\"{S3_XMLNS}\">{}{}{}",
            xml_tag("Location", &location),
            xml_tag("Bucket", bucket),
            xml_tag("Key", key),
        );
        if let Some((algo_name, val)) = &final_ck {
            xml_out.push_str(&xml_tag(&checksum::field_name(algo_name), val));
            if let Some(ct) = &final_ck_type {
                xml_out.push_str(&xml_tag("ChecksumType", ct));
            }
        }
        xml_out.push_str(&xml_tag("ETag", &format!("\"{final_etag}\"")));
        xml_out.push_str("</CompleteMultipartUploadResult>");

        let rec = CompletedUploadRecord {
            etag: final_etag,
            xml: xml_out.clone(),
            checksum_header: final_ck.map(|(a, v)| (checksum::header_name(&a), v)),
        };
        if let Ok(raw_rec) = serde_json::to_vec(&rec) {
            if let Some(p) = done_path.parent().map(|p| p.to_path_buf()) {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::write(&done_path, raw_rec);
        }

        let mut resp = xml_response(200, xml_out);
        if self.features_for(req).crc64ecma_header {
            if let Some(crc) = complete_crc {
                crate::object::insert_h(&mut resp, "x-oss-hash-crc64ecma", &crc.to_string());
            }
        }
        Ok(resp)
    }

    pub(crate) fn abort_multipart_upload(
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
}
