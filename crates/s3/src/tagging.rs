use crate::{map_fs_err, read_small_body, xml_response, S3Error, S3Server};
use std::collections::BTreeMap;
use std::fs;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{percent_decode, xml_tag, S3_XMLNS};
use wasm_workers_rs::web::{Body, Request};

fn tag_delim(b: u8) -> bool {
    b == b'>' || b == b'/' || b.is_ascii_whitespace()
}

pub(crate) fn xml_blocks<'a>(s: &'a str, tag: &str) -> Vec<&'a str> {
    let needle = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = s[pos..].find(&needle) {
        let start = pos + rel;
        let after_name = start + needle.len();
        if after_name >= s.len() || !tag_delim(s.as_bytes()[after_name]) {
            pos = after_name;
            continue;
        }
        let Some(open_end_rel) = s[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + open_end_rel;
        if s.as_bytes().get(open_end.wrapping_sub(1)) == Some(&b'/') {
            out.push("");
            pos = open_end + 1;
            continue;
        }
        let content_start = open_end + 1;
        if let Some(close_rel) = s[content_start..].find(&close) {
            out.push(&s[content_start..content_start + close_rel]);
            pos = content_start + close_rel + close.len();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn xml_tag_opt(s: &str, tag: &str) -> Option<String> {
    xml_blocks(s, tag)
        .into_iter()
        .next()
        .map(wasm_workers_rs::s3::xml_unescape)
}

fn validate_tag_pairs(pairs: Vec<(String, String)>) -> Result<BTreeMap<String, String>, S3Error> {
    if pairs.len() > 10 {
        return Err(S3Error::new(
            400,
            "InvalidTag",
            "Object tags cannot be greater than 10",
        ));
    }
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        let kl = k.chars().count();
        let vl = v.chars().count();
        if kl == 0
            || kl > 128
            || vl > 256
            || k.chars().any(char::is_control)
            || v.chars().any(char::is_control)
        {
            return Err(S3Error::new(
                400,
                "InvalidTag",
                "The tag key or value length or character set is invalid",
            ));
        }
        if map.insert(k, v).is_some() {
            return Err(S3Error::new(
                400,
                "InvalidTag",
                "Duplicate tag key is not allowed",
            ));
        }
    }
    Ok(map)
}

pub(crate) fn parse_tagset_xml(xml: &str) -> Result<BTreeMap<String, String>, S3Error> {
    if !xml.contains("<Tagging") {
        return Err(S3Error::new(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed or did not validate against our published schema",
        ));
    }
    let tagset_inner = xml_blocks(xml, "TagSet").into_iter().next().unwrap_or("");
    let mut pairs = Vec::new();
    for t in xml_blocks(tagset_inner, "Tag") {
        let key = xml_tag_opt(t, "Key").ok_or_else(|| {
            S3Error::new(400, "InvalidTag", "Each Tag must contain a Key element")
        })?;
        let value = xml_tag_opt(t, "Value").unwrap_or_default();
        pairs.push((key, value));
    }
    validate_tag_pairs(pairs)
}

pub(crate) fn parse_tagging_header(raw: &str) -> Result<BTreeMap<String, String>, S3Error> {
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut pairs = Vec::new();
    for seg in raw.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (k, v) = seg.split_once('=').unwrap_or((seg, ""));
        pairs.push((percent_decode(k, true), percent_decode(v, true)));
    }
    validate_tag_pairs(pairs)
}

pub(crate) fn tagset_xml(tags: &BTreeMap<String, String>) -> String {
    let mut s = String::from("<TagSet>");
    for (k, v) in tags {
        s.push_str("<Tag>");
        s.push_str(&xml_tag("Key", k));
        s.push_str(&xml_tag("Value", v));
        s.push_str("</Tag>");
    }
    s.push_str("</TagSet>");
    s
}

impl S3Server {
    pub(crate) fn bucket_tagging_path(&self, bucket: &str) -> std::path::PathBuf {
        self.root.join("tagging").join(format!("{bucket}.xml"))
    }

    fn object_tags_meta(
        &self,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<crate::ObjectMeta, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        if !self.object_data_path(bucket, key).is_file() {
            return Err(S3Error::no_key(bucket, key).with_res(res_path.to_string()));
        }
        Ok(self.read_object_meta(bucket, key))
    }

    pub(crate) fn put_object_tagging(
        &self,
        req: &mut Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let _lock = self.lock_key(bucket, key)?;
        let mut meta = self.object_tags_meta(bucket, key, res_path)?;
        let body = read_small_body(req, 1024 * 1024).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let text = String::from_utf8_lossy(&body).to_string();
        let tags = parse_tagset_xml(&text).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        meta.tags = tags;
        self.write_meta_direct(bucket, &meta)?;
        Ok(http::Response::builder()
            .status(200)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_object_tagging(
        &self,
        req: &Request,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let meta = self.object_tags_meta(bucket, key, res_path)?;
        let ns = if self.features_for(req).oss_vendor_headers {
            String::new()
        } else {
            format!(" xmlns=\"{S3_XMLNS}\"")
        };
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Tagging{ns}>{}</Tagging>",
            tagset_xml(&meta.tags)
        );
        Ok(xml_response(200, xml))
    }

    pub(crate) fn delete_object_tagging(
        &self,
        bucket: &str,
        key: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let _lock = self.lock_key(bucket, key)?;
        let mut meta = self.object_tags_meta(bucket, key, res_path)?;
        meta.tags = BTreeMap::new();
        self.write_meta_direct(bucket, &meta)?;
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn put_bucket_tagging(
        &self,
        req: &mut Request,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let body = read_small_body(req, 1024 * 1024).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let text = String::from_utf8_lossy(&body).to_string();
        let tags = parse_tagset_xml(&text).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let canonical = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Tagging xmlns=\"{S3_XMLNS}\">{}</Tagging>",
            tagset_xml(&tags)
        );
        let p = self.bucket_tagging_path(bucket);
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir).map_err(|e| map_fs_err(e, bucket))?;
        }
        crate::write_file_atomic(&p, canonical.as_bytes(), bucket)?;
        Ok(http::Response::builder()
            .status(200)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_bucket_tagging(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let raw = fs::read_to_string(self.bucket_tagging_path(bucket)).map_err(|_| {
            S3Error::new(404, "NoSuchTagSet", "The TagSet does not exist")
                .with_res(res_path.to_string())
        })?;
        Ok(xml_response(200, raw))
    }

    pub(crate) fn delete_bucket_tagging(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let _ = fs::remove_file(self.bucket_tagging_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }
}
