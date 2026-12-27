use crate::{
    checksum, is_valid_object_key, map_fs_err, normalize_content_encoding, random_hex, ObjectMeta,
    S3Error, S3Server, TMP_PREFIX,
};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::Sha1;
use sha2::Digest as _;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use wasm_workers_rs::http;
use wasm_workers_rs::multipart::{boundary_from_content_type, Multipart};
use wasm_workers_rs::s3::{parse_amz_datetime, unix_now, uri_encode_bytes, xml_tag};
use wasm_workers_rs::web::{Body, Request};

fn hmac_sha1_b64(secret: &str, msg: &[u8]) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn hmac256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn is_valid_policy_expiration(s: &str) -> Option<i64> {
    // Require strict ISO8601 UTC: YYYY-MM-DDTHH:MM:SSZ (20 chars).
    if s.len() != 20 || !s.ends_with('Z') {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    for (i, &ch) in b.iter().enumerate() {
        if [4, 7, 10, 13, 16, 19].contains(&i) {
            continue;
        }
        if !ch.is_ascii_digit() {
            return None;
        }
    }
    let compact: String = s.chars().filter(|c| *c != '-' && *c != ':').collect();
    parse_amz_datetime(&compact).map(|(ts, _)| ts)
}

pub(crate) fn handle_post_object(
    srv: &S3Server,
    req: &mut Request,
    bucket: &str,
    res_path: &str,
) -> Result<http::Response<Body>, S3Error> {
    srv.ensure_bucket(bucket).map_err(|mut e| {
        e.resource = res_path.to_string();
        e
    })?;

    let ct = req.content_type().unwrap_or("").to_string();
    let boundary = boundary_from_content_type(&ct).ok_or_else(|| {
        S3Error::new(
            400,
            "MalformedPOSTRequest",
            "Content-Type header must be multipart/form-data with boundary",
        )
    })?;

    let bdir = srv.bucket_dir(bucket);
    let tmp_file = bdir.join(format!("{TMP_PREFIX}{}", random_hex(12)));
    let mut fields: Vec<(String, String)> = Vec::new(); // (lowercase name, value)
    let mut file_content_type: Option<String> = None;
    let mut file_filename: Option<String> = None;
    let mut file_size = 0u64;
    let mut file_md5_hex = String::new();
    let mut got_file = false;

    {
        let mp_res = Multipart::new(req.body_mut(), &boundary);
        let mut mp = mp_res.map_err(|e| {
            S3Error::new(
                400,
                "MalformedPOSTRequest",
                &format!("Invalid multipart form: {e}"),
            )
        })?;
        loop {
            let next = mp.next_field();
            let mut field = match next {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(
                        400,
                        "MalformedPOSTRequest",
                        &format!("Multipart parse failed: {e}"),
                    ));
                }
            };
            let orig_name = field.name().to_string();
            let lname = orig_name.to_ascii_lowercase();
            let is_payload = lname == "file";
            if is_payload && !got_file {
                got_file = true;
                file_content_type = field.content_type().map(|s| s.to_string());
                file_filename = field.filename().map(|s| s.to_string());
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_file)
                    .map_err(|e| map_fs_err(e, bucket))?;
                let mut md5h = md5::Md5::new();
                let mut buf = [0u8; 64 * 1024];
                let copy_res: io::Result<u64> = (|| {
                    let mut total = 0u64;
                    loop {
                        let n = field.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total += n as u64;
                        md5h.update(&buf[..n]);
                        out.write_all(&buf[..n])?;
                    }
                    out.flush()?;
                    Ok(total)
                })();
                drop(out);
                match copy_res {
                    Ok(sz) => {
                        file_size = sz;
                        file_md5_hex = hex::encode(md5h.finalize());
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidRequest",
                            &format!("Failed reading file upload: {e}"),
                        ));
                    }
                }
            } else if lname == "file" && got_file {
                // Ignore duplicate extra file field (keep first) or skip body via drop drain.
                drop(field);
            } else {
                match field.bytes_limited(8 * 1024 * 1024) {
                    Ok(b) => fields.push((lname, String::from_utf8_lossy(&b).into_owned())),
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            &format!("Invalid form field: {e}"),
                        ));
                    }
                }
            }
        }
    }

    if !got_file {
        // Create empty payload file if no file part supplied.
        if let Err(e) = fs::write(&tmp_file, b"") {
            return Err(map_fs_err(e, bucket));
        }
        file_md5_hex = hex::encode(md5::Md5::digest(b""));
    }

    let mut fmap: HashMap<String, String> = HashMap::new();
    for (k, v) in &fields {
        fmap.entry(k.clone()).or_insert_with(|| v.clone());
    }

    // Signed POST requires policy + matching form signature; unsigned POST requires allow_anonymous.
    let policy_field = fmap.get("policy").cloned();
    let sig_v2 = fmap.get("signature").cloned();
    let sig_v4 = fmap.get("x-amz-signature").cloned();

    if policy_field.is_some() || sig_v2.is_some() || sig_v4.is_some() {
        let Some(policy_b64) = policy_field.as_deref() else {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "MalformedPOSTRequest",
                "Missing policy form field",
            ));
        };
        if sig_v2.is_none() && sig_v4.is_none() {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "MalformedPOSTRequest",
                "Missing signature form field",
            ));
        }
        if let Some(ak) = fmap.get("awsaccesskeyid") {
            if ak != &srv.auth.access_key {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    403,
                    "InvalidAccessKeyId",
                    "The AWS Access Key Id you provided does not exist in our records.",
                ));
            }
        }
        if let Some(v4) = &sig_v4 {
            if let Some(cred) = fmap.get("x-amz-credential") {
                if let Some(ak) = cred.split('/').next() {
                    if ak != srv.auth.access_key {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            403,
                            "InvalidAccessKeyId",
                            "Invalid access key in credential",
                        ));
                    }
                }
            }
            // SigV4 POST signature over base64 policy string.
            let cred = fmap.get("x-amz-credential").cloned().unwrap_or_default();
            let parts: Vec<&str> = cred.split('/').collect();
            let region = parts.get(1).copied().unwrap_or("us-east-1");
            let date = parts.get(0).copied().unwrap_or("").to_string();
            let k_date = hmac256(
                format!("AWS4{}", srv.auth.secret_key).as_bytes(),
                date.as_bytes(),
            );
            let k_reg = hmac256(&k_date, region.as_bytes());
            let k_srv = hmac256(&k_reg, b"s3");
            let k_sign = hmac256(&k_srv, b"aws4_request");
            let expected_hex = hex::encode(hmac256(&k_sign, policy_b64.as_bytes()));
            if !expected_hex.eq_ignore_ascii_case(v4.trim()) {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    403,
                    "SignatureDoesNotMatch",
                    "The request signature we calculated does not match the signature you provided",
                ));
            }
        } else if let Some(sv) = &sig_v2 {
            let expected = hmac_sha1_b64(&srv.auth.secret_key, policy_b64.as_bytes());
            if expected != sv.trim() {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    403,
                    "SignatureDoesNotMatch",
                    "The request signature we calculated does not match the signature you provided",
                ));
            }
        }

        // Validate policy JSON structure (400 class).
        let policy_bytes = base64::engine::general_purpose::STANDARD
            .decode(policy_b64.trim().as_bytes())
            .map_err(|_| {
                let _ = fs::remove_file(&tmp_file);
                S3Error::new(400, "InvalidArgument", "Policy must be valid base64")
            });
        let policy_bytes = match policy_bytes {
            Ok(b) => b,
            Err(e) => return Err(e),
        };
        let pv: Value = match serde_json::from_slice(&policy_bytes) {
            Ok(v) => v,
            Err(_) => {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    400,
                    "InvalidArgument",
                    "Policy is not valid JSON",
                ));
            }
        };
        let Some(obj) = pv.as_object() else {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Policy must be a JSON object",
            ));
        };
        let Some(exp_str) = obj.get("expiration").and_then(|x| x.as_str()) else {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Policy is missing expiration",
            ));
        };
        let Some(exp_ts) = is_valid_policy_expiration(exp_str) else {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Policy expiration must be ISO8601 format YYYY-MM-DDTHH:MM:SSZ",
            ));
        };
        if exp_ts <= unix_now() {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(403, "AccessDenied", "Policy expired"));
        }
        let Some(conds) = obj.get("conditions").and_then(|c| c.as_array()) else {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Policy is missing conditions list",
            ));
        };
        if conds.is_empty()
            || conds
                .iter()
                .any(|c| c.as_object().map(|o| o.is_empty()).unwrap_or(false))
        {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Policy conditions must not be empty",
            ));
        }

        // Validate condition syntax first (400 class), then evaluate conditions (403 class).
        for c in conds {
            if let Some(arr) = c.as_array() {
                if arr.len() != 3 {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "Malformed condition array",
                    ));
                }
                let Some(op) = arr[0].as_str() else {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "Condition operator must be string",
                    ));
                };
                let op_l = op.to_ascii_lowercase();
                if op_l == "content-length-range" {
                    if arr[1].as_i64().is_none() || arr[2].as_i64().is_none() {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            "content-length-range requires numeric bounds",
                        ));
                    }
                } else if op_l == "eq" || op_l == "starts-with" {
                    if arr[1].as_str().is_none() || arr[2].as_str().is_none() {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            "Condition field/value must be strings",
                        ));
                    }
                } else {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "Unknown condition operator",
                    ));
                }
            } else if let Some(o) = c.as_object() {
                if o.is_empty() {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "Empty condition object",
                    ));
                }
            } else {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    400,
                    "InvalidArgument",
                    "Malformed condition entry",
                ));
            }
        }

        // Pre-parse content-length-range bounds for 400 InvalidArgument / range check 400.
        for c in conds {
            if let Some(arr) = c.as_array() {
                if arr[0]
                    .as_str()
                    .map(|s| s.eq_ignore_ascii_case("content-length-range"))
                    .unwrap_or(false)
                {
                    let (Some(mn), Some(mx)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            "content-length-range requires integer bounds",
                        ));
                    };
                    if mn < 0 || mx < mn {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            "content-length-range bounds invalid",
                        ));
                    }
                }
            }
        }

        // Structural condition `bucket` presence is required by S3 POST policy.
        let has_bucket_cond = conds.iter().any(|c| {
            if let Some(arr) = c.as_array() {
                arr.get(1)
                    .and_then(|s| s.as_str())
                    .map(|s| s.trim_start_matches('$').eq_ignore_ascii_case("bucket"))
                    .unwrap_or(false)
            } else if let Some(o) = c.as_object() {
                o.keys().any(|k| k.eq_ignore_ascii_case("bucket"))
            } else {
                false
            }
        });
        if !has_bucket_cond {
            let _ = fs::remove_file(&tmp_file);
            return Err(S3Error::new(
                403,
                "AccessDenied",
                "Policy conditions must include bucket condition",
            ));
        }

        // Resolve ${filename} before policy checks so key conditions match the final key.
        let raw_key_pre = fmap.get("key").cloned().unwrap_or_default();
        let resolved_key_pre = if let Some(fname) = &file_filename {
            raw_key_pre.replace("${filename}", fname)
        } else {
            raw_key_pre
        };

        // Evaluate conditions.
        for c in conds {
            if let Some(arr) = c.as_array() {
                let op = arr[0].as_str().unwrap_or("");
                if op.eq_ignore_ascii_case("content-length-range") {
                    let mn = arr[1].as_i64().unwrap_or(0) as u64;
                    let mx = arr[2].as_i64().unwrap_or(0) as u64;
                    if file_size < mn || file_size > mx {
                        let _ = fs::remove_file(&tmp_file);
                        let code = if file_size > mx {
                            "EntityTooLarge"
                        } else {
                            "EntityTooSmall"
                        };
                        return Err(S3Error::new(
                            400,
                            code,
                            "Your proposed upload does not meet content-length-range constraints",
                        )
                        .with_res(res_path.to_string()));
                    }
                    continue;
                }
                let field_var = arr[1].as_str().unwrap_or("");
                let pattern = arr[2].as_str().unwrap_or("");
                let field_name = field_var.trim_start_matches('$');
                let actual = if field_name.eq_ignore_ascii_case("bucket") {
                    Some(bucket.to_string())
                } else if field_name.eq_ignore_ascii_case("key") {
                    Some(resolved_key_pre.clone())
                } else {
                    fmap.get(&field_name.to_ascii_lowercase()).cloned()
                };
                let ok = match &actual {
                    None => false,
                    Some(val) => {
                        if op.eq_ignore_ascii_case("eq") {
                            val.as_str() == pattern
                        } else {
                            val.starts_with(pattern)
                        }
                    }
                };
                if !ok {
                    let _ = fs::remove_file(&tmp_file);
                    return Err(S3Error::new(403, "AccessDenied", "Policy condition failed")
                        .with_res(res_path.to_string()));
                }
            } else if let Some(o) = c.as_object() {
                for (k, v) in o {
                    let want = v.as_str().unwrap_or("");
                    let actual = if k.eq_ignore_ascii_case("bucket") {
                        Some(bucket.to_string())
                    } else if k.eq_ignore_ascii_case("key") {
                        Some(resolved_key_pre.clone())
                    } else {
                        fmap.get(&k.to_ascii_lowercase()).cloned()
                    };
                    if actual.as_deref() != Some(want) {
                        let _ = fs::remove_file(&tmp_file);
                        return Err(S3Error::new(403, "AccessDenied", "Policy condition failed")
                            .with_res(res_path.to_string()));
                    }
                }
            }
        }
    } else if !srv.auth.allow_anonymous {
        let _ = fs::remove_file(&tmp_file);
        return Err(S3Error::new(
            403,
            "AccessDenied",
            "Anonymous POST upload requires policy or public ACL",
        ));
    }

    // Resolve key with ${filename} substitution.
    let raw_key = fmap.get("key").cloned().unwrap_or_default();
    let key = if let Some(fname) = &file_filename {
        raw_key.replace("${filename}", fname)
    } else {
        raw_key.clone()
    };
    if key.is_empty() || !is_valid_object_key(&key) {
        let _ = fs::remove_file(&tmp_file);
        return Err(S3Error::new(
            400,
            "InvalidArgument",
            "Invalid or missing object key in POST form",
        )
        .with_res(res_path.to_string()));
    }

    // Form checksum validation (`x-amz-checksum-<algo>`).
    let mut meta_cksum: Option<(String, String)> = None;
    for algo in checksum::ALGORITHMS {
        let fname = format!("x-amz-checksum-{}", algo.to_ascii_lowercase());
        if let Some(expected) = fmap.get(&fname) {
            let computed = compute_file_cksum_b64(&tmp_file, algo)?;
            if computed != expected.trim() {
                let _ = fs::remove_file(&tmp_file);
                return Err(S3Error::new(
                    400,
                    "BadDigest",
                    "The checksum value provided in form does not match uploaded data",
                ));
            }
            meta_cksum = Some((algo.to_string(), computed));
            break;
        }
    }

    // Commit temp file into flat object namespace.
    let mut user_meta = BTreeMap::new();
    for (k, v) in &fmap {
        if let Some(suffix) = k.strip_prefix("x-amz-meta-") {
            user_meta.insert(suffix.to_string(), v.clone());
        }
    }
    let content_type = fmap
        .get("content-type")
        .cloned()
        .filter(|s| !s.is_empty())
        .or_else(|| file_content_type.clone())
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let meta = ObjectMeta {
        etag: file_md5_hex.clone(),
        content_type,
        user_metadata: user_meta,
        storage_class: "STANDARD".to_string(),
        key: key.clone(),
        cache_control: fmap.get("cache-control").cloned(),
        expires: fmap.get("expires").cloned(),
        content_encoding: fmap
            .get("content-encoding")
            .and_then(|v| normalize_content_encoding(v)),
        content_disposition: fmap.get("content-disposition").cloned(),
        content_language: fmap.get("content-language").cloned(),
        part_sizes: Vec::new(),
        part_checksums: Vec::new(),
        checksum: meta_cksum.clone(),
        checksum_type: None,
        tags: parse_post_tags(&fmap)?,
        crc64ecma: if srv.features_for(req).crc64ecma_header {
            compute_file_crc64ecma(&tmp_file).ok()
        } else {
            None
        },
    };
    let _commit_lock = srv.lock_key(bucket, &key)?;
    if let Err(e) = srv.commit_temp_object(bucket, &key, &tmp_file, &meta, Some(req)) {
        let _ = fs::remove_file(&tmp_file);
        return Err(e);
    }

    let redirect = fmap
        .get("success_action_redirect")
        .or_else(|| fmap.get("redirect"))
        .filter(|s| !s.is_empty());
    if let Some(rurl) = redirect {
        let sep = if rurl.contains('?') { '&' } else { '?' };
        let loc = format!(
            "{rurl}{sep}bucket={}&key={}&etag=%22{}%22",
            uri_encode_bytes(bucket.as_bytes(), true),
            uri_encode_bytes(key.as_bytes(), true),
            meta.etag
        );
        return http::Response::builder()
            .status(303)
            .header("location", loc.as_str())
            .body(Body::empty())
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()));
    }

    let status_code = match fmap.get("success_action_status").map(|s| s.trim()) {
        Some("200") => 200,
        Some("201") => 201,
        _ => 204,
    };
    if status_code == 204 {
        return Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())));
    }
    let xml = format!(
        "<PostResponse>{}{}{}{}</PostResponse>",
        xml_tag("Location", &format!("/{bucket}/{key}")),
        xml_tag("Bucket", bucket),
        xml_tag("Key", &key),
        xml_tag("ETag", &format!("\"{}\"", meta.etag)),
    );
    http::Response::builder()
        .status(status_code)
        .header("content-type", "application/xml")
        .body(Body::from(xml))
        .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
}

fn compute_file_cksum_b64(path: &std::path::Path, algo: &str) -> Result<String, S3Error> {
    let mut f = fs::File::open(path).map_err(|e| map_fs_err(e, "checksum"))?;
    let mut h = checksum::AlgoHasher::new(algo)
        .ok_or_else(|| S3Error::new(400, "InvalidArgument", "Unsupported checksum algorithm"))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| map_fs_err(e, "checksum"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(h.finalize()))
}

fn parse_post_tags(
    fmap: &std::collections::HashMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>, S3Error> {
    match fmap.get("tagging") {
        None => Ok(std::collections::BTreeMap::new()),
        Some(raw) => {
            let wrapped = if raw.contains("<Tagging") {
                raw.clone()
            } else {
                format!("<Tagging>{raw}</Tagging>")
            };
            crate::tagging::parse_tagset_xml(&wrapped)
        }
    }
}

fn compute_file_crc64ecma(path: &std::path::Path) -> io::Result<u64> {
    let mut f = fs::File::open(path)?;
    let mut h = checksum::Crc64Ecma::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}
