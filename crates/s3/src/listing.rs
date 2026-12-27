use crate::{xml_response, ObjectMeta, S3Error, S3Server, OWNER_ID, OWNER_NAME};
use base64::Engine as _;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{iso8601_from_unix, uri_encode_bytes, xml_tag, S3_XMLNS};
use wasm_workers_rs::web::{self, Body};

enum ListItem {
    Key(String, u64, i64, ObjectMeta),
    Common(String),
}

fn enc_xml(s: &str, encoding_url: bool) -> String {
    if encoding_url {
        // S3 url encoding preserves '/' path separators in keys/prefixes.
        uri_encode_bytes(s.as_bytes(), false)
    } else {
        crate::xml_tag_text(s)
    }
}

fn b64_token(s: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes())
}

fn un_b64_token(tok: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(tok.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(tok.as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn build_list_entries(
    files: Vec<(String, std::path::PathBuf, u64, i64)>,
    srv: &S3Server,
    bucket: &str,
    prefix: &str,
    delimiter: &str,
) -> Vec<(String, ListItem)> {
    let mut out: Vec<(String, ListItem)> = Vec::new();
    for (key, _p, size, mtime) in files {
        if !key.starts_with(prefix) {
            continue;
        }
        let rest = &key[prefix.len()..];
        if !delimiter.is_empty() {
            if let Some(pos) = rest.find(delimiter) {
                let cp = format!("{}{}", prefix, &rest[..pos + delimiter.len()]);
                if let Some(last) = out.last_mut() {
                    if last.0 == cp {
                        if let ListItem::Common(_) = last.1 {
                            continue;
                        }
                    }
                }
                out.push((cp.clone(), ListItem::Common(cp)));
                continue;
            }
        }
        let meta = srv.read_object_meta(bucket, &key);
        out.push((key.clone(), ListItem::Key(key, size, mtime, meta)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

impl S3Server {
    pub(crate) fn list_objects(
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
        let has_q = |name: &str| q.iter().any(|(k, _)| k == name);

        let prefix = get_q("prefix").unwrap_or("").to_string();
        let delimiter = get_q("delimiter").unwrap_or("").to_string();
        let max_keys: usize = if has_q("max-keys") {
            match get_q("max-keys").unwrap_or("").trim().parse::<i64>() {
                Ok(v) if v >= 0 => v as usize,
                _ => {
                    return Err(S3Error::new(
                        400,
                        "InvalidArgument",
                        "Argument max-keys must be an integer between 0 and 2147483647",
                    )
                    .with_res(res_path.to_string()));
                }
            }
        } else {
            1000
        }
        .min(1000);
        let encoding_url = get_q("encoding-type") == Some("url");
        let is_v2 = get_q("list-type") == Some("2");

        let after_str: Option<String> = if is_v2 {
            if let Some(tok) = get_q("continuation-token") {
                if tok.is_empty() {
                    get_q("start-after").map(|s| s.to_string())
                } else {
                    Some(un_b64_token(tok).unwrap_or_else(|| tok.to_string()))
                }
            } else {
                get_q("start-after").map(|s| s.to_string())
            }
        } else {
            get_q("marker")
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
        };

        let all_files = self.list_bucket_keys(bucket)?;
        let entries = build_list_entries(all_files, self, bucket, &prefix, &delimiter);
        let filtered: Vec<(String, ListItem)> = entries
            .into_iter()
            .filter(|(sort_key, _)| {
                if let Some(a) = &after_str {
                    sort_key.as_str() > a.as_str()
                } else {
                    true
                }
            })
            .collect();

        let is_truncated = max_keys > 0 && filtered.len() > max_keys;
        let page: Vec<(String, ListItem)> = if max_keys == 0 {
            Vec::new()
        } else {
            filtered.into_iter().take(max_keys).collect()
        };
        let key_count = page.len();

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"{S3_XMLNS}\">"
        );
        xml.push_str(&xml_tag("Name", bucket));
        xml.push_str(&format!(
            "<Prefix>{}</Prefix>",
            if is_v2 {
                enc_xml(&prefix, encoding_url)
            } else {
                crate::xml_tag_text(&prefix)
            }
        ));
        if is_v2 {
            let ct_val = get_q("continuation-token").unwrap_or("");
            xml.push_str(&xml_tag("ContinuationToken", ct_val));
            if has_q("start-after") {
                xml.push_str(&xml_tag("StartAfter", get_q("start-after").unwrap_or("")));
            }
            xml.push_str(&xml_tag("KeyCount", &key_count.to_string()));
        } else {
            xml.push_str(&xml_tag("Marker", get_q("marker").unwrap_or("")));
        }
        xml.push_str(&xml_tag("MaxKeys", &max_keys.to_string()));
        if !delimiter.is_empty() {
            // Delimiter is echoed unencoded (e.g. '/').
            xml.push_str(&xml_tag("Delimiter", &delimiter));
        }
        if encoding_url {
            xml.push_str("<EncodingType>url</EncodingType>");
        }
        xml.push_str(&xml_tag(
            "IsTruncated",
            if is_truncated { "true" } else { "false" },
        ));

        let mut last_sort = String::new();
        for (sort_key, entry) in &page {
            last_sort = sort_key.clone();
            match entry {
                ListItem::Key(k, size, mtime, meta) => {
                    let owner_xml = if is_v2 && get_q("fetch-owner") == Some("true") {
                        format!("<Owner><ID>{OWNER_ID}</ID><DisplayName>{OWNER_NAME}</DisplayName></Owner>")
                    } else {
                        String::new()
                    };
                    xml.push_str(&format!(
                        "<Contents>{}{}{}{}{}{}</Contents>",
                        format!("<Key>{}</Key>", enc_xml(k, encoding_url)),
                        xml_tag("LastModified", &iso8601_from_unix(*mtime)),
                        xml_tag("ETag", &format!("\"{}\"", meta.etag)),
                        xml_tag("Size", &size.to_string()),
                        xml_tag("StorageClass", &meta.storage_class),
                        owner_xml,
                    ));
                }
                ListItem::Common(cp) => {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        enc_xml(cp, encoding_url)
                    ));
                }
            }
        }

        if is_truncated {
            if is_v2 {
                xml.push_str(&xml_tag("NextContinuationToken", &b64_token(&last_sort)));
            } else {
                xml.push_str(&xml_tag("NextMarker", &last_sort));
            }
        }
        xml.push_str("</ListBucketResult>");
        Ok(xml_response(200, xml))
    }

    pub(crate) fn list_object_versions(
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
        let has_q = |name: &str| q.iter().any(|(k, _)| k == name);
        let prefix = get_q("prefix").unwrap_or("").to_string();
        let delimiter = get_q("delimiter").unwrap_or("").to_string();
        let max_keys: usize = if has_q("max-keys") {
            get_q("max-keys")
                .unwrap_or("")
                .trim()
                .parse::<usize>()
                .map_err(|_| S3Error::new(400, "InvalidArgument", "Invalid max-keys"))?
                .min(1000)
        } else {
            1000
        };
        let encoding_url = get_q("encoding-type") == Some("url");
        let marker = get_q("key-marker").unwrap_or("").to_string();

        let all_files = self.list_bucket_keys(bucket)?;
        let entries = build_list_entries(all_files, self, bucket, &prefix, &delimiter);
        let filtered: Vec<(String, ListItem)> = entries
            .into_iter()
            .filter(|(sort_key, _)| sort_key.as_str() > marker.as_str())
            .collect();
        let is_truncated = max_keys > 0 && filtered.len() > max_keys;
        let page: Vec<(String, ListItem)> = if max_keys == 0 {
            Vec::new()
        } else {
            filtered.into_iter().take(max_keys).collect()
        };

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListVersionsResult xmlns=\"{S3_XMLNS}\">"
        );
        xml.push_str(&xml_tag("Name", bucket));
        xml.push_str(&format!(
            "<Prefix>{}</Prefix>",
            enc_xml(&prefix, encoding_url)
        ));
        xml.push_str(&xml_tag("KeyMarker", &marker));
        xml.push_str("<VersionIdMarker></VersionIdMarker>");
        xml.push_str(&xml_tag("MaxKeys", &max_keys.to_string()));
        if !delimiter.is_empty() {
            xml.push_str(&xml_tag("Delimiter", &delimiter));
        }
        if encoding_url {
            xml.push_str("<EncodingType>url</EncodingType>");
        }
        xml.push_str(&xml_tag(
            "IsTruncated",
            if is_truncated { "true" } else { "false" },
        ));

        let mut last_sort = String::new();
        for (sort_key, entry) in &page {
            last_sort = sort_key.clone();
            match entry {
                ListItem::Key(k, size, mtime, meta) => {
                    xml.push_str(&format!(
                        "<Version><Key>{}</Key><VersionId>null</VersionId><IsLatest>true</IsLatest>{}{}{}{}</Version>",
                        enc_xml(k, encoding_url),
                        xml_tag("LastModified", &iso8601_from_unix(*mtime)),
                        xml_tag("ETag", &format!("\"{}\"", meta.etag)),
                        xml_tag("Size", &size.to_string()),
                        format!("<StorageClass>{}</StorageClass>", meta.storage_class),
                    ));
                }
                ListItem::Common(cp) => {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        enc_xml(cp, encoding_url)
                    ));
                }
            }
        }
        if is_truncated {
            xml.push_str(&xml_tag("NextKeyMarker", &last_sort));
            xml.push_str("<NextVersionIdMarker>null</NextVersionIdMarker>");
        }
        xml.push_str("</ListVersionsResult>");
        Ok(xml_response(200, xml))
    }

    pub(crate) fn list_buckets(&self, req: &web::Request) -> Result<http::Response<Body>, S3Error> {
        let q = req.query_pairs();
        let get_q = |name: &str| q.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let has_q = |name: &str| q.iter().any(|(k, _)| k == name);
        let max_buckets: Option<usize> = if has_q("max-buckets") {
            match get_q("max-buckets").unwrap_or("").parse::<usize>() {
                Ok(v) => Some(v),
                Err(_) => return Err(S3Error::new(400, "InvalidArgument", "Invalid max-buckets")),
            }
        } else {
            None
        };
        let after_bucket: Option<String> = get_q("continuation-token").and_then(|t| {
            if t.is_empty() {
                None
            } else {
                un_b64_token(t).or_else(|| Some(t.to_string()))
            }
        });

        let mut names = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.buckets_dir()) {
            for entry in rd.flatten() {
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        if let Some(n) = entry.file_name().to_str() {
                            names.push(n.to_string());
                        }
                    }
                }
            }
        }
        names.sort();

        let filtered: Vec<String> = names
            .into_iter()
            .filter(|n| {
                if let Some(a) = &after_bucket {
                    n.as_str() > a.as_str()
                } else {
                    true
                }
            })
            .collect();

        let (page, truncated, next_tok): (Vec<String>, bool, Option<String>) = match max_buckets {
            Some(mb) if mb > 0 => {
                let tr = filtered.len() > mb;
                let pg: Vec<String> = filtered.into_iter().take(mb).collect();
                let tok = if tr {
                    pg.last().map(|s| b64_token(s))
                } else {
                    None
                };
                (pg, tr, tok)
            }
            Some(_) => (Vec::new(), false, None),
            None => (filtered, false, None),
        };

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult xmlns=\"{S3_XMLNS}\"><Owner><ID>{OWNER_ID}</ID><DisplayName>{OWNER_NAME}</DisplayName></Owner><Buckets>"
        );
        for name in &page {
            let ts = self
                .location_path(name)
                .metadata()
                .or_else(|_| std::fs::metadata(self.bucket_dir(name)))
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or_else(wasm_workers_rs::s3::unix_now);
            xml.push_str(&format!(
                "<Bucket>{}{}</Bucket>",
                xml_tag("Name", name),
                xml_tag("CreationDate", &iso8601_from_unix(ts)),
            ));
        }
        xml.push_str("</Buckets>");
        if truncated {
            if let Some(t) = next_tok {
                xml.push_str(&xml_tag("ContinuationToken", &t));
            }
        }
        xml.push_str("</ListAllMyBucketsResult>");
        Ok(xml_response(200, xml))
    }

    pub(crate) fn list_multipart_uploads(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let mut uploads = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.multipart_root()) {
            for entry in rd.flatten() {
                if let Ok(raw) = std::fs::read_to_string(entry.path().join("info.json")) {
                    if let Ok(info) = serde_json::from_str::<crate::UploadInfo>(&raw) {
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
                "<Upload>{}{}{}<StorageClass>STANDARD</StorageClass></Upload>",
                xml_tag("Key", &u.key),
                xml_tag("UploadId", &u.upload_id),
                xml_tag("Initiated", &iso8601_from_unix(u.initiated)),
            ));
        }
        xml.push_str("</ListMultipartUploadsResult>");
        Ok(xml_response(200, xml))
    }

    pub(crate) fn list_parts(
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
        let mut parts: Vec<(u32, crate::PartMeta)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&parts_dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(num) = name.strip_suffix(".json") {
                    if let Ok(pn) = num.parse::<u32>() {
                        if let Ok(raw) = std::fs::read_to_string(entry.path()) {
                            if let Ok(pm) = serde_json::from_str::<crate::PartMeta>(&raw) {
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
                xml_tag(
                    "LastModified",
                    &iso8601_from_unix(wasm_workers_rs::s3::unix_now())
                ),
            ));
        }
        xml.push_str("</ListPartsResult>");
        Ok(xml_response(200, xml))
    }
}
