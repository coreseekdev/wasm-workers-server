use crate::tagging::xml_tag_opt;
use crate::{header_string, map_fs_err, read_small_body, S3Error, S3Server};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use wasm_workers_rs::http;
use wasm_workers_rs::web::{Body, Request};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Owner,
    Anonymous,
}

pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_t = 0usize;
    while j < t.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            star_t = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            star_t += 1;
            j = star_t;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}

fn value_to_strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

fn principal_is_public(stmt: &Value) -> bool {
    match stmt.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(Value::Object(o)) => {
            for k in ["AWS", "CanonicalUser", "Service"] {
                if let Some(v) = o.get(k) {
                    if value_to_strings(v).iter().any(|s| s == "*") {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn principal_matches_anonymous(stmt: &Value) -> bool {
    match stmt.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(Value::Object(o)) => o
            .get("AWS")
            .map(|v| value_to_strings(v).iter().any(|s| s == "*"))
            .unwrap_or(false),
        _ => false,
    }
}

fn statements_array(doc: &Value) -> Vec<&Value> {
    match doc.get("Statement") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => Vec::new(),
    }
}

fn statement_actions(stmt: &Value) -> Vec<String> {
    stmt.get("Action")
        .map(value_to_strings)
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn statement_resources(stmt: &Value) -> Vec<String> {
    stmt.get("Resource")
        .map(value_to_strings)
        .unwrap_or_default()
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    wildcard_match(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

struct EvalEnv<'a> {
    req: &'a Request,
    object_tags: Option<&'a BTreeMap<String, String>>,
}

fn context_value<'a>(key: &str, env: &'a EvalEnv<'a>) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    if let Some(tag_name) = lower.strip_prefix("s3:existingobjecttag/") {
        let orig_tag = &key[key.len() - tag_name.len()..];
        return env.object_tags.and_then(|m| m.get(orig_tag)).cloned();
    }
    if let Some(tag_name) = lower.strip_prefix("s3:requesttag/") {
        let orig_tag = &key[key.len() - tag_name.len()..];
        let raw = header_string(env.req, "x-amz-tagging").unwrap_or_default();
        for seg in raw.split('&') {
            if let Some((k, v)) = seg.split_once('=') {
                if k == orig_tag {
                    return Some(v.to_string());
                }
            }
        }
        return None;
    }
    match lower.as_str() {
        "s3:prefix" => env.req.query_param("prefix").map(|s| s.to_string()),
        "s3:delimiter" => env.req.query_param("delimiter").map(|s| s.to_string()),
        "s3:max-keys" => env.req.query_param("max-keys").map(|s| s.to_string()),
        "aws:sourceip" => header_string(env.req, "x-forwarded-for")
            .and_then(|v| v.split(',').next().map(|s| s.trim().to_string()))
            .or_else(|| header_string(env.req, "x-real-ip")),
        "aws:principaltype" => Some("Anonymous".to_string()),
        _ => None,
    }
}

fn condition_matches(stmt: &Value, env: &EvalEnv<'_>) -> bool {
    let Some(cond) = stmt.get("Condition").and_then(|c| c.as_object()) else {
        return true;
    };
    for (op_raw, map_val) in cond {
        let Some(map) = map_val.as_object() else {
            return false;
        };
        let op_l = op_raw.to_ascii_lowercase();
        let if_exists = op_l.ends_with("ifexists");
        let base_op: String = if if_exists {
            op_l[..op_l.len() - "ifexists".len()].to_string()
        } else {
            op_l.clone()
        };
        for (ckey, expected_v) in map {
            let actual = context_value(ckey, env);
            let expected_vals = value_to_strings(expected_v);
            if base_op == "null" {
                let want_null = expected_vals
                    .first()
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if actual.is_none() != want_null {
                    return false;
                }
                continue;
            }
            let Some(actual_s) = actual else {
                if if_exists {
                    continue;
                }
                return false;
            };
            if expected_vals.is_empty() {
                return false;
            }
            let matched = match base_op.as_str() {
                "stringequals" => expected_vals.iter().any(|e| e == &actual_s),
                "stringnotequals" => !expected_vals.iter().any(|e| e == &actual_s),
                "stringlike" => expected_vals.iter().any(|e| wildcard_match(e, &actual_s)),
                "stringnotlike" => !expected_vals.iter().any(|e| wildcard_match(e, &actual_s)),
                _ => return false,
            };
            if !matched {
                return false;
            }
        }
    }
    true
}

fn statement_matches(stmt: &Value, action: &str, resource: &str, env: &EvalEnv<'_>) -> bool {
    let act = action.to_ascii_lowercase();
    let actions = statement_actions(stmt);
    let act_ok = actions
        .iter()
        .any(|a| a == "*" || a == "s3:*" || glob_match_ci(a, &act));
    if !act_ok {
        return false;
    }
    let resources = statement_resources(stmt);
    let res_ok = resources
        .iter()
        .any(|r| r == "*" || wildcard_match(r, resource));
    if !res_ok {
        return false;
    }
    if !principal_matches_anonymous(stmt) {
        return false;
    }
    condition_matches(stmt, env)
}

fn validate_policy_doc(doc: &Value, bucket: &str) -> Result<(), S3Error> {
    let bad = |msg: &str| S3Error::new(400, "MalformedPolicy", msg);
    let Some(obj) = doc.as_object() else {
        return Err(bad("Policy document must be a JSON object"));
    };
    if let Some(v) = obj.get("Version") {
        if !v.is_string() {
            return Err(bad("Policy Version must be a string"));
        }
    }
    let stmts: Vec<&Value> = match obj.get("Statement") {
        Some(Value::Array(arr)) if !arr.is_empty() => arr.iter().collect(),
        Some(o @ Value::Object(_)) => vec![o],
        _ => return Err(bad("Policy Statement must be a non-empty array or object")),
    };
    for stmt in stmts {
        let Some(so) = stmt.as_object() else {
            return Err(bad("Each Statement entry must be an object"));
        };
        match so.get("Effect").and_then(|e| e.as_str()) {
            Some("Allow") | Some("Deny") => {}
            _ => return Err(bad("Statement Effect must be Allow or Deny")),
        }
        let actions = so.get("Action").map(value_to_strings).unwrap_or_default();
        if actions.is_empty() || actions.iter().any(|a| a.is_empty()) {
            return Err(bad(
                "Statement Action must be a non-empty string or array of strings",
            ));
        }
        let resources = so.get("Resource").map(value_to_strings).unwrap_or_default();
        if resources.is_empty() {
            return Err(bad(
                "Statement Resource must be a non-empty string or array of strings",
            ));
        }
        for r in &resources {
            if r == "*" {
                continue;
            }
            let Some(rest) = r.strip_prefix("arn:aws:s3:::") else {
                return Err(bad("Policy has invalid resource ARN"));
            };
            if rest.is_empty() {
                return Err(bad("Policy has invalid resource ARN"));
            }
            let first_seg = rest.split('/').next().unwrap_or("");
            if first_seg != bucket && !first_seg.contains('*') && !first_seg.contains('?') {
                return Err(bad("Policy has invalid resource: bucket mismatch"));
            }
        }
        match so.get("Principal") {
            Some(Value::String(s)) if !s.is_empty() => {}
            Some(Value::Object(o))
                if o.get("AWS").is_some() || o.get("CanonicalUser").is_some() => {}
            _ => {
                return Err(bad(
                    "Statement Principal must be a string or AWS principal object",
                ))
            }
        }
        if let Some(cond_v) = so.get("Condition") {
            let Some(cond) = cond_v.as_object() else {
                return Err(bad("Statement Condition must be an object"));
            };
            for (op, cond_map) in cond {
                if !cond_map.is_object() {
                    return Err(bad("Condition operator value must be an object"));
                }
                let mut base = op.to_ascii_lowercase();
                if base.ends_with("ifexists") {
                    base.truncate(base.len() - "ifexists".len());
                }
                if !matches!(
                    base.as_str(),
                    "stringequals" | "stringnotequals" | "stringlike" | "stringnotlike" | "null"
                ) {
                    return Err(bad(&format!("Unsupported condition operator: {op}")));
                }
            }
        }
    }
    Ok(())
}

fn request_policy_target(
    req: &Request,
    method: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> (String, String, bool) {
    let q_has = |name: &str| req.query_pairs().iter().any(|(k, _)| k == name);
    let Some(b) = bucket else {
        return (
            "s3:ListAllMyBuckets".to_string(),
            "arn:aws:s3:::*".to_string(),
            false,
        );
    };
    let b_res = format!("arn:aws:s3:::{b}");
    let o_res = || format!("arn:aws:s3:::{}/{}", b, key.unwrap_or(""));
    if let Some(_k) = key {
        return match method {
            "GET" | "HEAD" => {
                if q_has("tagging") {
                    ("s3:GetObjectTagging".into(), o_res(), true)
                } else if q_has("uploadId") {
                    ("s3:ListMultipartUploadParts".into(), o_res(), true)
                } else {
                    ("s3:GetObject".into(), o_res(), true)
                }
            }
            "PUT" => {
                if q_has("tagging") {
                    ("s3:PutObjectTagging".into(), o_res(), false)
                } else {
                    ("s3:PutObject".into(), o_res(), false)
                }
            }
            "DELETE" => {
                if q_has("tagging") {
                    ("s3:DeleteObjectTagging".into(), o_res(), false)
                } else {
                    ("s3:DeleteObject".into(), o_res(), false)
                }
            }
            "POST" => {
                if q_has("uploads") {
                    ("s3:PutObject".into(), o_res(), false)
                } else {
                    ("s3:AbortMultipartUpload".into(), o_res(), false)
                }
            }
            _ => ("s3:Unknown".into(), o_res(), false),
        };
    }
    match method {
        "GET" | "HEAD" => {
            if q_has("cors") {
                ("s3:GetBucketCORS".into(), b_res, false)
            } else if q_has("policy") {
                ("s3:GetBucketPolicy".into(), b_res, false)
            } else if q_has("tagging") {
                ("s3:GetBucketTagging".into(), b_res, false)
            } else if q_has("lifecycle") {
                ("s3:GetLifecycleConfiguration".into(), b_res, false)
            } else if q_has("location") {
                ("s3:GetBucketLocation".into(), b_res, true)
            } else if q_has("versions") {
                ("s3:ListBucketVersions".into(), b_res, true)
            } else if q_has("uploads") {
                ("s3:ListBucketMultipartUploads".into(), b_res, true)
            } else {
                ("s3:ListBucket".into(), b_res, true)
            }
        }
        "PUT" => {
            if q_has("cors") {
                ("s3:PutBucketCORS".into(), b_res, false)
            } else if q_has("policy") {
                ("s3:PutBucketPolicy".into(), b_res, false)
            } else if q_has("tagging") {
                ("s3:PutBucketTagging".into(), b_res, false)
            } else if q_has("lifecycle") {
                ("s3:PutLifecycleConfiguration".into(), b_res, false)
            } else if q_has("publicAccessBlock") {
                ("s3:PutBucketPublicAccessBlock".into(), b_res, false)
            } else {
                ("s3:CreateBucket".into(), b_res, false)
            }
        }
        "DELETE" => {
            if q_has("policy") {
                ("s3:DeleteBucketPolicy".into(), b_res, false)
            } else if q_has("tagging") || q_has("cors") || q_has("lifecycle") {
                ("s3:PutBucketTagging".into(), b_res, false)
            } else {
                ("s3:DeleteBucket".into(), b_res, false)
            }
        }
        "POST" => {
            if q_has("delete") {
                ("s3:DeleteObject".into(), format!("{b_res}/*"), false)
            } else {
                ("s3:PutObject".into(), format!("{b_res}/*"), false)
            }
        }
        _ => ("s3:Unknown".into(), b_res, false),
    }
}

impl S3Server {
    pub(crate) fn policy_path(&self, bucket: &str) -> PathBuf {
        self.root.join("policy").join(format!("{bucket}.json"))
    }

    pub(crate) fn bucket_pab_flags(&self, bucket: &str) -> (bool, bool) {
        let Ok(raw) = fs::read_to_string(self.pab_path(bucket)) else {
            return (false, false);
        };
        let bp = xml_tag_opt(&raw, "BlockPublicPolicy")
            .map(|s| s.trim() == "true")
            .unwrap_or(false);
        let rb = xml_tag_opt(&raw, "RestrictPublicBuckets")
            .map(|s| s.trim() == "true")
            .unwrap_or(false);
        (bp, rb)
    }

    pub(crate) fn authorize_request(
        &self,
        identity: Identity,
        req: &Request,
        bucket: Option<&str>,
        key: Option<&str>,
    ) -> Result<(), S3Error> {
        if identity == Identity::Owner || self.auth.allow_anonymous {
            return Ok(());
        }
        if req.query_pairs().iter().any(|(k, _)| k == "lifecycle-run") {
            return Err(
                S3Error::new(403, "AccessDenied", "Access Denied").with_res(req.path().to_string())
            );
        }
        let method = req.method().as_str().to_string();
        let (action, resource, is_read) = request_policy_target(req, &method, bucket, key);

        if is_read
            && self
                .public_read_buckets
                .iter()
                .any(|b| b == "*" || Some(b.as_str()) == bucket)
        {
            return Ok(());
        }

        if let Some(b) = bucket {
            let (_bp, restrict_public) = self.bucket_pab_flags(b);
            if !restrict_public {
                if let Ok(raw) = fs::read_to_string(self.policy_path(b)) {
                    if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
                        let mut tags_meta: Option<crate::ObjectMeta> = None;
                        if raw.contains("ExistingObjectTag") {
                            if let (Some(bn), Some(k)) = (bucket, key) {
                                if self.object_data_path(bn, k).is_file() {
                                    tags_meta = Some(self.read_object_meta(bn, k));
                                }
                            }
                        }
                        let env = EvalEnv {
                            req,
                            object_tags: tags_meta.as_ref().map(|m| &m.tags),
                        };
                        for stmt in statements_array(&doc) {
                            if stmt.get("Effect").and_then(|e| e.as_str()) == Some("Deny")
                                && statement_matches(stmt, &action, &resource, &env)
                            {
                                return Err(S3Error::new(403, "AccessDenied", "Access Denied")
                                    .with_res(req.path().to_string()));
                            }
                        }
                        for stmt in statements_array(&doc) {
                            if stmt.get("Effect").and_then(|e| e.as_str()) == Some("Allow")
                                && statement_matches(stmt, &action, &resource, &env)
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        Err(S3Error::new(403, "AccessDenied", "Access Denied").with_res(req.path().to_string()))
    }

    pub(crate) fn put_bucket_policy(
        &self,
        req: &mut Request,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let body = read_small_body(req, 20 * 1024).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let text = String::from_utf8(body).map_err(|_| {
            S3Error::new(400, "MalformedPolicy", "Policy must be valid UTF-8 JSON")
                .with_res(res_path.to_string())
        })?;
        let doc: Value = serde_json::from_str(&text).map_err(|_| {
            S3Error::new(400, "MalformedPolicy", "Policy is not valid JSON")
                .with_res(res_path.to_string())
        })?;
        validate_policy_doc(&doc, bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;

        let is_public = statements_array(&doc).iter().any(|s| {
            s.get("Effect").and_then(|e| e.as_str()) == Some("Allow") && principal_is_public(s)
        });
        let (block_public_policy, _) = self.bucket_pab_flags(bucket);
        if is_public && block_public_policy {
            return Err(S3Error::new(
                403,
                "AccessDenied",
                "Bucket policy is public and BlockPublicPolicy is enabled on this bucket",
            )
            .with_res(res_path.to_string()));
        }

        let p = self.policy_path(bucket);
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir).map_err(|e| map_fs_err(e, bucket))?;
        }
        crate::write_file_atomic(&p, text.as_bytes(), bucket)?;
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }

    pub(crate) fn get_bucket_policy(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let raw = fs::read_to_string(self.policy_path(bucket)).map_err(|_| {
            S3Error::new(
                404,
                "NoSuchBucketPolicy",
                "The bucket policy does not exist",
            )
            .with_res(res_path.to_string())
        })?;
        http::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(raw))
            .map_err(|e| S3Error::new(500, "InternalError", &e.to_string()))
    }

    pub(crate) fn delete_bucket_policy(
        &self,
        bucket: &str,
        res_path: &str,
    ) -> Result<http::Response<Body>, S3Error> {
        self.ensure_bucket(bucket).map_err(|mut e| {
            e.resource = res_path.to_string();
            e
        })?;
        let _ = fs::remove_file(self.policy_path(bucket));
        Ok(http::Response::builder()
            .status(204)
            .body(Body::empty())
            .unwrap_or_else(|_| http::Response::new(Body::empty())))
    }
}
