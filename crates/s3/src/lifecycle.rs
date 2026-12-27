use crate::tagging::xml_tag_opt;
use crate::{days_from_civil, map_fs_err, read_small_body, write_file_atomic, S3Error, S3Server};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{iso8601_from_unix, unix_now, xml_tag, S3_XMLNS};
use wasm_workers_rs::web::{Body, Request};

#[derive(Debug, Clone)]
pub(crate) struct LifecycleRule {
    pub id: String,
    pub status: String,
    pub prefix: String,
    pub tags: Vec<(String, String)>,
    pub exp_days: Option<i64>,
    pub exp_date: Option<i64>,
    pub abort_days: Option<i64>,
    pub canonical_xml: String,
}

impl LifecycleRule {
    pub fn matches(&self, key: &str, tags: &BTreeMap<String, String>) -> bool {
        if !key.starts_with(&self.prefix) {
            return false;
        }
        self.tags
            .iter()
            .all(|(k, v)| tags.get(k).map(|tv| tv == v).unwrap_or(false))
    }

    pub fn object_expiry_ts(&self, mtime: i64) -> Option<i64> {
        if let Some(d) = self.exp_date {
            return Some(d);
        }
        self.exp_days
            .map(|days| (mtime.div_euclid(86_400) + 1 + days) * 86_400)
    }

    pub fn abort_expiry_ts(&self, initiated: i64) -> Option<i64> {
        self.abort_days
            .map(|days| (initiated.div_euclid(86_400) + 1 + days) * 86_400)
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

pub(crate) fn parse_lifecycle_date(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if b.len() == 10 {
        return Some(days_from_civil(year, month, day) * 86_400);
    }
    if b.len() < 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if s.get(11..19)? != "00:00:00" {
        return None;
    }
    if s.ends_with('Z') {
        let frac = &s[19..s.len() - 1];
        if !frac.is_empty() && !(frac.starts_with('.') && frac[1..].bytes().all(|c| c == b'0')) {
            return None;
        }
        Some(days_from_civil(year, month, day) * 86_400)
    } else {
        None
    }
}

fn remove_first_block(s: &str, tag: &str) -> String {
    for blk in xml_blocks_raw_range(s, tag) {
        return format!("{}{}", &s[..blk.0], &s[blk.1..]);
    }
    s.to_string()
}

fn xml_blocks_raw_range<'a>(s: &'a str, tag: &str) -> Vec<(usize, usize, &'a str)> {
    let needle = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = s[pos..].find(&needle) {
        let start = pos + rel;
        let after_name = start + needle.len();
        if after_name >= s.len() {
            break;
        }
        let cb = s.as_bytes()[after_name];
        if !(cb == b'>' || cb == b'/' || cb.is_ascii_whitespace()) {
            pos = after_name;
            continue;
        }
        let Some(end_rel) = s[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + end_rel;
        if s.as_bytes()[open_end - 1] == b'/' {
            out.push((start, open_end + 1, ""));
            pos = open_end + 1;
            continue;
        }
        let content_start = open_end + 1;
        if let Some(close_rel) = s[content_start..].find(&close) {
            out.push((
                start,
                content_start + close_rel + close.len(),
                &s[content_start..content_start + close_rel],
            ));
            pos = content_start + close_rel + close.len();
        } else {
            break;
        }
    }
    out
}

fn raw_inner_of(s: &str, tag: &str) -> Option<String> {
    xml_blocks_raw_range(s, tag)
        .into_iter()
        .next()
        .map(|(_, _, inner)| inner.to_string())
}

fn parse_rule(rule_inner: &str, idx: usize) -> Result<LifecycleRule, S3Error> {
    let invalid = |code: &str, msg: &str| S3Error::new(400, code, msg);
    let id_raw = xml_tag_opt(rule_inner, "ID");
    if let Some(ref id) = id_raw {
        if id.chars().count() > 255 {
            return Err(invalid(
                "InvalidArgument",
                "The lifecycle rule ID cannot exceed 255 characters",
            ));
        }
    }
    let id = id_raw.unwrap_or_else(|| format!("rule-{}", idx + 1));
    let status = xml_tag_opt(rule_inner, "Status")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if status != "Enabled" && status != "Disabled" {
        return Err(invalid(
            "MalformedXML",
            "Status must be either Enabled or Disabled",
        ));
    }

    let filter_inner = raw_inner_of(rule_inner, "Filter");
    if filter_inner.is_some() {
        let top_prefix_check = remove_first_block(rule_inner, "Filter");
        if xml_tag_opt(&top_prefix_check, "Prefix").is_some() {
            return Err(invalid(
                "InvalidArgument",
                "A rule cannot have both Prefix and Filter",
            ));
        }
    }

    let (prefix, filter_tags, filter_xml, prefix_xml) = if let Some(ref f) = filter_inner {
        let and_inner = raw_inner_of(f, "And");
        let f_no_and = remove_first_block(f, "And");
        let mut tags = Vec::new();
        let mut prefix_val = String::new();
        if let Some(ref and) = and_inner {
            if let Some(p) = xml_tag_opt(and, "Prefix") {
                prefix_val = p;
            }
            for t in xml_blocks_raw_range(and, "Tag") {
                let k = xml_tag_opt(t.2, "Key").unwrap_or_default();
                let v = xml_tag_opt(t.2, "Value").unwrap_or_default();
                tags.push((k, v));
            }
            for t in xml_blocks_raw_range(and, "Tags") {
                for tt in xml_blocks_raw_range(t.2, "Tag") {
                    let k = xml_tag_opt(tt.2, "Key").unwrap_or_default();
                    let v = xml_tag_opt(tt.2, "Value").unwrap_or_default();
                    tags.push((k, v));
                }
            }
        } else {
            if let Some(p) = xml_tag_opt(&f_no_and, "Prefix") {
                prefix_val = p;
            }
            for t in xml_blocks_raw_range(&f_no_and, "Tag") {
                let k = xml_tag_opt(t.2, "Key").unwrap_or_default();
                let v = xml_tag_opt(t.2, "Value").unwrap_or_default();
                tags.push((k, v));
            }
        }
        (
            prefix_val,
            tags,
            format!("<Filter>{f}</Filter>"),
            String::new(),
        )
    } else {
        let p = xml_tag_opt(rule_inner, "Prefix").unwrap_or_default();
        let px = format!("<Prefix>{}</Prefix>", crate::xml_tag_text(&p));
        (p, Vec::new(), String::new(), px)
    };

    let mut exp_days = None;
    let mut exp_date = None;
    let mut exp_xml = String::new();
    if let Some(exp_inner) = raw_inner_of(rule_inner, "Expiration") {
        let days_raw = xml_tag_opt(&exp_inner, "Days");
        let date_raw = xml_tag_opt(&exp_inner, "Date");
        let edm_raw = xml_tag_opt(&exp_inner, "ExpiredObjectDeleteMarker");
        if let Some(d) = &days_raw {
            let parsed: i64 = d
                .trim()
                .parse()
                .map_err(|_| invalid("InvalidArgument", "Expiration Days must be an integer"))?;
            if parsed <= 0 {
                return Err(invalid(
                    "InvalidArgument",
                    "Expiration Days must be greater than 0",
                ));
            }
            exp_days = Some(parsed);
        }
        if let Some(d) = &date_raw {
            let ts = parse_lifecycle_date(d).ok_or_else(|| {
                invalid(
                    "InvalidArgument",
                    "Expiration Date must be an ISO8601 UTC midnight date",
                )
            })?;
            exp_date = Some(ts);
        }
        if exp_days.is_none() && exp_date.is_none() {
            if let Some(edm) = &edm_raw {
                if edm.trim() != "true" && edm.trim() != "false" {
                    return Err(invalid(
                        "MalformedXML",
                        "ExpiredObjectDeleteMarker must be boolean",
                    ));
                }
            } else {
                return Err(invalid(
                    "MalformedXML",
                    "Expiration rule must specify Days or Date",
                ));
            }
        }
        let mut inner = String::new();
        if let Some(d) = exp_days {
            inner.push_str(&xml_tag("Days", &d.to_string()));
        }
        if let Some(ts) = exp_date {
            inner.push_str(&xml_tag("Date", &iso8601_from_unix(ts)));
        }
        if let Some(edm) = &edm_raw {
            inner.push_str(&xml_tag("ExpiredObjectDeleteMarker", edm.trim()));
        }
        exp_xml = format!("<Expiration>{inner}</Expiration>");
    }

    let mut abort_days = None;
    let mut abort_xml = String::new();
    if let Some(ab_inner) = raw_inner_of(rule_inner, "AbortIncompleteMultipartUpload") {
        let d_raw = xml_tag_opt(&ab_inner, "DaysAfterInitiation").ok_or_else(|| {
            invalid(
                "InvalidArgument",
                "AbortIncompleteMultipartUpload requires DaysAfterInitiation",
            )
        })?;
        let d: i64 = d_raw.trim().parse().map_err(|_| {
            invalid(
                "InvalidArgument",
                "DaysAfterInitiation must be a positive integer",
            )
        })?;
        if d <= 0 {
            return Err(invalid(
                "InvalidArgument",
                "DaysAfterInitiation must be greater than 0",
            ));
        }
        abort_days = Some(d);
        abort_xml = format!(
            "<AbortIncompleteMultipartUpload>{}</AbortIncompleteMultipartUpload>",
            xml_tag("DaysAfterInitiation", &d.to_string())
        );
    }

    let mut extra_xml = String::new();
    for tag_name in [
        "NoncurrentVersionExpiration",
        "NoncurrentVersionTransition",
        "Transition",
    ] {
        if let Some(inner) = raw_inner_of(rule_inner, tag_name) {
            extra_xml.push_str(&format!("<{tag_name}>{inner}</{tag_name}>"));
        }
    }

    if exp_xml.is_empty() && abort_xml.is_empty() && extra_xml.is_empty() {
        return Err(invalid(
            "MalformedXML",
            "Lifecycle rule must specify at least one action",
        ));
    }

    let canonical_xml = format!(
        "<Rule>{}{}{}{}{}{}{}</Rule>",
        xml_tag("ID", &id),
        prefix_xml,
        filter_xml,
        xml_tag("Status", &status),
        exp_xml,
        extra_xml,
        abort_xml
    );

    Ok(LifecycleRule {
        id,
        status,
        prefix,
        tags: filter_tags,
        exp_days,
        exp_date,
        abort_days,
        canonical_xml,
    })
}

pub(crate) fn parse_lifecycle_config(xml: &str) -> Result<Vec<LifecycleRule>, S3Error> {
    if !xml.contains("<LifecycleConfiguration") {
        return Err(S3Error::new(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed or did not validate against our published schema",
        ));
    }
    let mut rules = Vec::new();
    for (i, (_, _, inner)) in xml_blocks_raw_range(xml, "Rule").into_iter().enumerate() {
        rules.push(parse_rule(inner, i)?);
    }
    if rules.is_empty() {
        return Err(S3Error::new(
            400,
            "MalformedXML",
            "LifecycleConfiguration must contain at least one Rule",
        ));
    }
    let mut seen_ids = HashSet::new();
    for r in &rules {
        if !seen_ids.insert(r.id.clone()) {
            return Err(S3Error::new(
                400,
                "InvalidArgument",
                "Found identical rule IDs in the Lifecycle configuration",
            ));
        }
    }
    Ok(rules)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LifecycleRunStats {
    pub expired_objects: u64,
    pub aborted_uploads: u64,
}

impl S3Server {
    pub(crate) fn lifecycle_path(&self, bucket: &str) -> PathBuf {
        self.root.join("lifecycle").join(format!("{bucket}.xml"))
    }

    pub(crate) fn lifecycle_state_path(&self, bucket: &str) -> PathBuf {
        self.root.join("lifecycle").join(format!("{bucket}.state"))
    }

    pub(crate) fn load_lifecycle_rules(&self, bucket: &str) -> Vec<LifecycleRule> {
        let Ok(raw) = fs::read_to_string(self.lifecycle_path(bucket)) else {
            return Vec::new();
        };
        parse_lifecycle_config(&raw).unwrap_or_default()
    }

    pub(crate) fn lifecycle_expiration_header(
        &self,
        bucket: &str,
        key: &str,
        mtime: i64,
        tags: &BTreeMap<String, String>,
    ) -> Option<String> {
        if !self.lifecycle_path(bucket).is_file() {
            return None;
        }
        for rule in self.load_lifecycle_rules(bucket) {
            if rule.status != "Enabled" || (rule.exp_days.is_none() && rule.exp_date.is_none()) {
                continue;
            }
            if rule.matches(key, tags) {
                if let Some(ts) = rule.object_expiry_ts(mtime) {
                    return Some(format!(
                        "expiry-date=\"{}\", rule-id=\"{}\"",
                        iso8601_from_unix(ts),
                        rule.id
                    ));
                }
            }
        }
        None
    }

    pub(crate) fn maybe_auto_run_lifecycle(&self, bucket: &str) {
        if !self.lifecycle_auto_run || !self.lifecycle_path(bucket).is_file() {
            return;
        }
        if let Ok(md) = fs::metadata(self.lifecycle_state_path(bucket)) {
            if let Ok(t) = md.modified() {
                if let Ok(age) = t.elapsed() {
                    if age.as_secs() < self.lifecycle_interval_secs {
                        return;
                    }
                }
            }
        }
        let _ = self.run_lifecycle(bucket, unix_now(), false);
    }

    pub fn run_lifecycle_at(
        &self,
        bucket: &str,
        now_ts: i64,
    ) -> Result<LifecycleRunStats, S3Error> {
        self.run_lifecycle(bucket, now_ts, true)
    }

    pub(crate) fn run_lifecycle(
        &self,
        bucket: &str,
        now_ts: i64,
        force: bool,
    ) -> Result<LifecycleRunStats, S3Error> {
        self.ensure_bucket(bucket)?;
        let xml = match fs::read_to_string(self.lifecycle_path(bucket)) {
            Ok(s) => s,
            Err(_) => return Ok(LifecycleRunStats::default()),
        };
        let rules: Vec<LifecycleRule> = parse_lifecycle_config(&xml)?
            .into_iter()
            .filter(|r| r.status == "Enabled")
            .collect();

        if !force {
            if let Ok(s) = fs::read_to_string(self.lifecycle_state_path(bucket)) {
                if let Ok(last) = s.trim().parse::<i64>() {
                    if now_ts - last < self.lifecycle_interval_secs as i64 {
                        return Ok(LifecycleRunStats::default());
                    }
                }
            }
        }

        let mut stats = LifecycleRunStats::default();
        let exp_rules: Vec<&LifecycleRule> = rules
            .iter()
            .filter(|r| r.exp_days.is_some() || r.exp_date.is_some())
            .collect();
        if !exp_rules.is_empty() {
            let entries = self.list_bucket_keys(bucket)?;
            let empty_tags = BTreeMap::new();
            for (key, _path, _size, mtime) in entries {
                let mut tags_cache: Option<BTreeMap<String, String>> = None;
                for rule in &exp_rules {
                    if !key.starts_with(&rule.prefix) {
                        continue;
                    }
                    let tags_ref = if rule.tags.is_empty() {
                        &empty_tags
                    } else {
                        if tags_cache.is_none() {
                            tags_cache = Some(self.read_object_meta(bucket, &key).tags);
                        }
                        tags_cache.as_ref().unwrap()
                    };
                    if !rule.matches(&key, tags_ref) {
                        continue;
                    }
                    if let Some(ts) = rule.object_expiry_ts(mtime) {
                        if now_ts >= ts {
                            let _lk = self.lock_key(bucket, &key).ok();
                            let still_current = fs::metadata(self.object_data_path(bucket, &key))
                                .ok()
                                .and_then(|md| {
                                    md.modified()
                                        .ok()
                                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                })
                                .map(|d| d.as_secs() as i64)
                                .map(|cur_mtime| cur_mtime == mtime)
                                .unwrap_or(false);
                            if still_current {
                                self.remove_object_files(bucket, &key);
                                stats.expired_objects += 1;
                            }
                            break;
                        }
                    }
                }
            }
        }

        let abort_rules: Vec<&LifecycleRule> =
            rules.iter().filter(|r| r.abort_days.is_some()).collect();
        if !abort_rules.is_empty() {
            let mut to_abort = Vec::new();
            if let Ok(rd) = fs::read_dir(self.multipart_root()) {
                for entry in rd.flatten() {
                    let udir = entry.path();
                    let Ok(raw) = fs::read_to_string(udir.join("info.json")) else {
                        continue;
                    };
                    let Ok(info) = serde_json::from_str::<crate::UploadInfo>(&raw) else {
                        continue;
                    };
                    if info.bucket != bucket {
                        continue;
                    }
                    for rule in &abort_rules {
                        if rule.matches(&info.key, &info.tags) {
                            if let Some(ts) = rule.abort_expiry_ts(info.initiated) {
                                if now_ts >= ts {
                                    to_abort.push(udir);
                                    stats.aborted_uploads += 1;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            for udir in to_abort {
                let _ = fs::remove_dir_all(udir);
            }
        }

        if let Some(dir) = self
            .lifecycle_state_path(bucket)
            .parent()
            .map(|p| p.to_path_buf())
        {
            let _ = fs::create_dir_all(dir);
        }
        let _ = write_file_atomic(
            &self.lifecycle_state_path(bucket),
            now_ts.to_string().as_bytes(),
            bucket,
        );

        Ok(stats)
    }

    pub(crate) fn put_bucket_lifecycle(
        &self,
        req: &mut Request,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let body = read_small_body(req, 4 * 1024 * 1024).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let text = String::from_utf8_lossy(&body).to_string();
        let rules = parse_lifecycle_config(&text).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><LifecycleConfiguration xmlns=\"{S3_XMLNS}\">{}</LifecycleConfiguration>",
            rules
                .iter()
                .map(|r| r.canonical_xml.as_str())
                .collect::<Vec<_>>()
                .join("")
        );
        let p = self.lifecycle_path(bucket);
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir).map_err(|e| map_fs_err(e, bucket))?;
        }
        write_file_atomic(&p, xml.as_bytes(), bucket)?;
        Ok(http::Response::builder()
            .status(200)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_bucket_lifecycle(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let raw = fs::read_to_string(self.lifecycle_path(bucket)).map_err(|_| {
            S3Error::new(
                404,
                "NoSuchLifecycleConfiguration",
                "The lifecycle configuration does not exist",
            )
            .with_res(res_path.to_string())
        })?;
        Ok(crate::xml_response(200, raw))
    }

    pub(crate) fn delete_bucket_lifecycle(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let _ = fs::remove_file(self.lifecycle_path(bucket));
        let _ = fs::remove_file(self.lifecycle_state_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn run_lifecycle_now(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        let stats = self
            .run_lifecycle(bucket, unix_now(), true)
            .map_err(|mut e| {
                e.resource = res_path.to_string();
                e
            })?;
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><LifecycleRunResult xmlns=\"{S3_XMLNS}\"><ExpiredObjects>{}</ExpiredObjects><AbortedMultipartUploads>{}</AbortedMultipartUploads></LifecycleRunResult>",
            stats.expired_objects, stats.aborted_uploads
        );
        Ok(crate::xml_response(200, xml))
    }
}
