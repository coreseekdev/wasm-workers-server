use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use wws_worker::Worker;

lazy_static! {
    pub static ref MANIFEST: RwLock<ManifestRuntime> = RwLock::new(ManifestRuntime::empty());
}

#[derive(Clone, Debug)]
enum PatternSeg {
    Static(String),
    Param(String),
    CatchAll(String),
    OptCatchAll(String),
}

#[derive(Clone, Debug)]
pub struct CompiledPattern {
    pub raw: String,
    segs: Vec<PatternSeg>,
    kinds: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ArtifactRecord {
    pub context_hash: String,
    pub hash_short: String,
    pub label: String,
    pub hash_mode: String,
    pub version_tag: String,
    pub artifact_file: String,
    pub wasm_sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RouteBinding {
    pub pattern: String,
    pub artifact: String,
    pub history: Vec<String>,
    pub updated_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ManifestDoc {
    pub version: u32,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ArtifactRecord>,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteBinding>,
}

impl Default for ManifestDoc {
    fn default() -> Self {
        Self {
            version: 1,
            artifacts: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }
}

pub struct ManifestRuntime {
    pub doc: ManifestDoc,
    workers: HashMap<String, std::sync::Arc<Worker>>,
    compiled: BTreeMap<String, CompiledPattern>,
}

impl ManifestRuntime {
    fn empty() -> Self {
        Self {
            doc: ManifestDoc::default(),
            workers: HashMap::new(),
            compiled: BTreeMap::new(),
        }
    }
}

pub struct ManifestMatch {
    pub worker: std::sync::Arc<Worker>,
    pub params: HashMap<String, String>,
    pub pattern: String,
    pub context_hash: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn artifacts_dir(root: &Path) -> PathBuf {
    root.join(".wws").join("artifacts")
}

pub fn manifest_path(root: &Path) -> PathBuf {
    root.join(".wws").join("manifest.json")
}

fn valid_param_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn compile_pattern(input: &str) -> Result<CompiledPattern, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("URL pattern cannot be empty".into());
    }
    let normalized = format!("/{}", trimmed.trim_start_matches('/').trim_end_matches('/'));
    let normalized = if normalized == "/" {
        "/".into()
    } else {
        normalized
    };

    let first_seg = normalized
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    if matches!(first_seg, "_api" | "_panel" | "_lab") {
        return Err(format!(
            "pattern '{normalized}' uses reserved prefix /{first_seg}"
        ));
    }

    let raw_segs: Vec<&str> = if normalized == "/" {
        Vec::new()
    } else {
        normalized.trim_start_matches('/').split('/').collect()
    };
    let len = raw_segs.len();
    let mut segs = Vec::with_capacity(len);
    let mut kinds = Vec::with_capacity(len);

    for (i, seg) in raw_segs.iter().enumerate() {
        if seg.is_empty() {
            return Err(format!("pattern '{normalized}' has an empty segment"));
        }
        let parsed = if seg.starts_with("[[...") && seg.ends_with("]]") {
            let name = &seg[5..seg.len() - 2];
            if !valid_param_name(name) {
                return Err(format!(
                    "invalid optional catch-all parameter in segment '{seg}'"
                ));
            }
            if i + 1 != len {
                return Err(format!(
                    "optional catch-all segment '{seg}' must be the last segment"
                ));
            }
            kinds.push(3u8);
            PatternSeg::OptCatchAll(name.to_string())
        } else if seg.starts_with("[...") && seg.ends_with(']') {
            let name = &seg[4..seg.len() - 1];
            if !valid_param_name(name) {
                return Err(format!("invalid catch-all parameter in segment '{seg}'"));
            }
            if i + 1 != len {
                return Err(format!(
                    "catch-all segment '{seg}' must be the last segment"
                ));
            }
            kinds.push(2u8);
            PatternSeg::CatchAll(name.to_string())
        } else if seg.starts_with('[') && seg.ends_with(']') {
            let name = &seg[1..seg.len() - 1];
            if !valid_param_name(name) {
                return Err(format!("invalid parameter name in segment '{seg}'"));
            }
            kinds.push(1u8);
            PatternSeg::Param(name.to_string())
        } else if seg.contains('[') || seg.contains(']') {
            return Err(format!("malformed brackets in segment '{seg}'"));
        } else {
            kinds.push(0u8);
            PatternSeg::Static(seg.to_string())
        };
        segs.push(parsed);
    }

    Ok(CompiledPattern {
        raw: normalized,
        segs,
        kinds,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (h(bytes[i + 1]), h(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl CompiledPattern {
    pub fn matches(&self, path: &str) -> Option<HashMap<String, String>> {
        let trimmed = path.trim_end_matches('/');
        let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
        let path_segs: Vec<&str> = if trimmed == "/" {
            Vec::new()
        } else {
            trimmed.trim_start_matches('/').split('/').collect()
        };

        let mut params = HashMap::new();
        let mut pi = 0usize;
        for seg in &self.segs {
            match seg {
                PatternSeg::Static(s) => {
                    let cur = path_segs.get(pi)?;
                    if *cur != s {
                        return None;
                    }
                    pi += 1;
                }
                PatternSeg::Param(name) => {
                    let cur = path_segs.get(pi)?;
                    if cur.is_empty() {
                        return None;
                    }
                    params.insert(name.clone(), percent_decode(cur));
                    pi += 1;
                }
                PatternSeg::CatchAll(name) => {
                    let rest = &path_segs[pi.min(path_segs.len())..];
                    if rest.is_empty() {
                        return None;
                    }
                    params.insert(name.clone(), percent_decode(&rest.join("/")));
                    return Some(params);
                }
                PatternSeg::OptCatchAll(name) => {
                    let rest = &path_segs[pi.min(path_segs.len())..];
                    params.insert(name.clone(), percent_decode(&rest.join("/")));
                    return Some(params);
                }
            }
        }
        if pi == path_segs.len() {
            Some(params)
        } else {
            None
        }
    }

    fn beats(&self, other: &CompiledPattern) -> bool {
        match self.kinds.cmp(&other.kinds) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => {
                if self.segs.len() != other.segs.len() {
                    return self.segs.len() > other.segs.len();
                }
                self.raw < other.raw
            }
        }
    }
}

fn slugify(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-');
    if s.is_empty() {
        "artifact".into()
    } else {
        s.chars().take(64).collect()
    }
}

pub fn canonical_context_hash(
    wasm_bytes: &[u8],
    toml_text: &str,
) -> Result<(String, String), String> {
    let parsed: toml::Value =
        toml::from_str(toml_text).map_err(|e| format!("config TOML parse error: {e}"))?;
    let canonical = toml::to_string(&parsed).map_err(|e| e.to_string())?;
    let wasm_sha = sha256::digest(wasm_bytes);
    let context_hash = sha256::digest(format!("{wasm_sha}\n{canonical}").as_bytes());
    Ok((context_hash, canonical))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let parent = path
        .parent()
        .ok_or_else(|| "invalid parent path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(".tmp-{}-{n}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn artifact_paths(root: &Path, rec: &ArtifactRecord) -> (PathBuf, PathBuf) {
    let dir = artifacts_dir(root);
    (
        dir.join(&rec.artifact_file),
        dir.join(format!("{}.toml", rec.version_tag)),
    )
}

fn build_runtime_for_doc(
    root: &Path,
    doc: &ManifestDoc,
    project_config: &wws_config::Config,
) -> Result<ManifestRuntime, String> {
    let mut workers = HashMap::new();
    for hash in doc
        .routes
        .values()
        .map(|b| b.artifact.clone())
        .collect::<Vec<_>>()
    {
        if workers.contains_key(&hash) {
            continue;
        }
        if let Some(rec) = doc.artifacts.get(&hash) {
            let (wasm_path, _) = artifact_paths(root, rec);
            match Worker::new(root, &wasm_path, project_config) {
                Ok(w) => {
                    workers.insert(hash, std::sync::Arc::new(w));
                }
                Err(e) => {
                    eprintln!("warning: failed to load manifest worker {hash} for routes: {e}");
                }
            }
        }
    }
    let mut compiled = BTreeMap::new();
    for (pattern, binding) in &doc.routes {
        if workers.contains_key(&binding.artifact) {
            if let Ok(cp) = compile_pattern(pattern) {
                compiled.insert(cp.raw.clone(), cp);
            }
        }
    }
    Ok(ManifestRuntime {
        doc: doc.clone(),
        workers,
        compiled,
    })
}

fn persist_and_swap(
    root: &Path,
    doc: &ManifestDoc,
    project_config: &wws_config::Config,
) -> Result<(), String> {
    let runtime = build_runtime_for_doc(root, doc, project_config)?;
    let bytes = serde_json::to_vec_pretty(&runtime.doc).map_err(|e| e.to_string())?;
    let path = manifest_path(root);
    write_atomic(&path, &bytes)?;
    let mut guard = MANIFEST
        .write()
        .map_err(|_| "manifest lock poisoned".to_string())?;
    *guard = runtime;
    Ok(())
}

pub fn init_from_disk(root: &Path, project_config: &wws_config::Config) {
    let path = manifest_path(root);
    let doc = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<ManifestDoc>(&s).ok())
        .unwrap_or_default();
    if let Ok(runtime) = build_runtime_for_doc(root, &doc, project_config) {
        if let Ok(mut guard) = MANIFEST.write() {
            *guard = runtime;
        }
    }
}

pub fn upload_artifact(
    root: &Path,
    label: &str,
    wasm_bytes: &[u8],
    toml_text: &str,
    hash_mode: &str,
    _project_config: &wws_config::Config,
) -> Result<ArtifactRecord, String> {
    let (context_hash, canonical_toml) = canonical_context_hash(wasm_bytes, toml_text)?;
    {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        if let Some(existing) = guard.doc.artifacts.get(&context_hash) {
            return Ok(existing.clone());
        }
    }

    let slug = slugify(label);
    let full_mode = hash_mode == "full";
    let mode_str = if full_mode { "full" } else { "short" };
    let suffix = if full_mode {
        context_hash.clone()
    } else {
        context_hash[..12].to_string()
    };
    let version_tag = format!("{slug}-{suffix}");
    let artifact_file = format!("{version_tag}.wasm");
    let dir = artifacts_dir(root);
    let wasm_path = dir.join(&artifact_file);
    let toml_path = dir.join(format!("{version_tag}.toml"));

    write_atomic(&wasm_path, wasm_bytes)?;
    write_atomic(&toml_path, canonical_toml.as_bytes())?;

    let rec = ArtifactRecord {
        context_hash: context_hash.clone(),
        hash_short: context_hash[..12].to_string(),
        label: slug,
        hash_mode: mode_str.into(),
        version_tag,
        artifact_file,
        wasm_sha256: sha256::digest(wasm_bytes),
        size_bytes: wasm_bytes.len() as u64,
        created_at_ms: now_ms(),
    };

    let doc_snapshot = {
        let mut guard = MANIFEST.write().map_err(|_| "manifest lock poisoned")?;
        guard
            .doc
            .artifacts
            .insert(context_hash.clone(), rec.clone());
        guard.doc.clone()
    };
    let bytes = serde_json::to_vec_pretty(&doc_snapshot).map_err(|e| e.to_string())?;
    write_atomic(&manifest_path(root), &bytes)?;
    Ok(rec)
}

pub fn resolve_artifact(doc: &ManifestDoc, id_or_prefix: &str) -> Result<String, String> {
    let q = id_or_prefix.trim().trim_end_matches(".wasm");
    if q.is_empty() {
        return Err("artifact hash or version tag cannot be empty".into());
    }
    if doc.artifacts.contains_key(q) {
        return Ok(q.to_string());
    }
    for (hash, rec) in &doc.artifacts {
        if rec.version_tag == q || rec.artifact_file == id_or_prefix.trim() {
            return Ok(hash.clone());
        }
    }
    if q.len() < 4 {
        return Err("hash prefix too short (minimum 4 hex characters)".into());
    }
    let mut matches = Vec::new();
    for (hash, rec) in &doc.artifacts {
        if hash.starts_with(q) || rec.version_tag.starts_with(q) {
            matches.push(hash.clone());
        }
    }
    matches.sort();
    matches.dedup();
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(format!("no artifact matches '{q}'")),
        _ => Err(format!(
            "ambiguous artifact prefix '{q}' ({} matches)",
            matches.len()
        )),
    }
}

pub fn get_artifact_record(id_or_prefix: &str) -> Result<ArtifactRecord, String> {
    let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
    let hash = resolve_artifact(&guard.doc, id_or_prefix)?;
    guard
        .doc
        .artifacts
        .get(&hash)
        .cloned()
        .ok_or_else(|| "artifact metadata missing".into())
}

pub fn read_artifact_bytes(rec: &ArtifactRecord, root: &Path) -> Result<Vec<u8>, String> {
    let (wasm_path, _) = artifact_paths(root, rec);
    fs::read(wasm_path).map_err(|e| e.to_string())
}

pub fn load_worker_for_artifact(
    root: &Path,
    artifact_ref: &str,
    project_config: &wws_config::Config,
) -> Result<std::sync::Arc<Worker>, String> {
    let rec = get_artifact_record(artifact_ref)?;
    if let Ok(guard) = MANIFEST.read() {
        if let Some(w) = guard.workers.get(&rec.context_hash) {
            return Ok(w.clone());
        }
    }
    let (wasm_path, _) = artifact_paths(root, &rec);
    let w = Worker::new(root, &wasm_path, project_config).map_err(|e| e.to_string())?;
    Ok(std::sync::Arc::new(w))
}

pub fn read_artifact_toml(rec: &ArtifactRecord, root: &Path) -> Result<String, String> {
    let (_, toml_path) = artifact_paths(root, rec);
    fs::read_to_string(toml_path).map_err(|e| e.to_string())
}

pub fn bind_route(
    root: &Path,
    pattern_input: &str,
    artifact_ref: &str,
    project_config: &wws_config::Config,
) -> Result<RouteBinding, String> {
    let cp = compile_pattern(pattern_input)?;
    let artifact_hash = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        resolve_artifact(&guard.doc, artifact_ref)?
    };
    let mut doc = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        guard.doc.clone()
    };
    let mut history = doc
        .routes
        .get(&cp.raw)
        .map(|b| b.history.clone())
        .unwrap_or_default();
    if let Some(prev) = doc.routes.get(&cp.raw).map(|b| b.artifact.clone()) {
        if prev != artifact_hash {
            history.push(prev);
            if history.len() > 50 {
                history.remove(0);
            }
        }
    }
    let binding = RouteBinding {
        pattern: cp.raw.clone(),
        artifact: artifact_hash,
        history,
        updated_at_ms: now_ms(),
    };
    doc.routes.insert(cp.raw.clone(), binding.clone());
    persist_and_swap(root, &doc, project_config)?;
    Ok(binding)
}

pub fn rollback_route(
    root: &Path,
    pattern_input: &str,
    project_config: &wws_config::Config,
) -> Result<RouteBinding, String> {
    let cp = compile_pattern(pattern_input)?;
    let mut doc = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        guard.doc.clone()
    };
    let mut binding = doc
        .routes
        .get(&cp.raw)
        .cloned()
        .ok_or_else(|| format!("no binding exists for pattern '{}'", cp.raw))?;
    let prev = binding
        .history
        .pop()
        .ok_or_else(|| "pattern has no previous version to roll back to".to_string())?;
    binding.artifact = prev;
    binding.updated_at_ms = now_ms();
    doc.routes.insert(cp.raw.clone(), binding.clone());
    persist_and_swap(root, &doc, project_config)?;
    Ok(binding)
}

pub fn unbind_route(
    root: &Path,
    pattern_input: &str,
    project_config: &wws_config::Config,
) -> Result<(), String> {
    let cp = compile_pattern(pattern_input)?;
    let mut doc = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        guard.doc.clone()
    };
    if doc.routes.remove(&cp.raw).is_none() {
        return Err(format!("no binding exists for pattern '{}'", cp.raw));
    }
    persist_and_swap(root, &doc, project_config)
}

pub fn snapshot_doc() -> ManifestDoc {
    MANIFEST.read().map(|g| g.doc.clone()).unwrap_or_default()
}

pub fn match_manifest(path: &str) -> Option<ManifestMatch> {
    let guard = MANIFEST.read().ok()?;
    let mut best: Option<(&CompiledPattern, HashMap<String, String>)> = None;
    for cp in guard.compiled.values() {
        if let Some(params) = cp.matches(path) {
            let replace = match &best {
                None => true,
                Some((b, _)) => cp.beats(b),
            };
            if replace {
                best = Some((cp, params));
            }
        }
    }
    let (cp, params) = best?;
    let binding = guard.doc.routes.get(&cp.raw)?;
    let worker = guard.workers.get(&binding.artifact)?.clone();
    Some(ManifestMatch {
        worker,
        params,
        pattern: cp.raw.clone(),
        context_hash: binding.artifact.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nextjs_style_patterns() {
        let p = compile_pattern("/api/users/[id]").unwrap();
        assert_eq!(p.matches("/api/users/42").unwrap()["id"], "42");
        assert!(p.matches("/api/users").is_none());
        assert!(p.matches("/api/users/1/extra").is_none());

        let tail = compile_pattern("/blog/[...slug]").unwrap();
        assert_eq!(tail.matches("/blog/a/b").unwrap()["slug"], "a/b");
        assert!(tail.matches("/blog").is_none());

        let opt = compile_pattern("/docs/[[...path]]").unwrap();
        assert_eq!(opt.matches("/docs").unwrap()["path"], "");
        assert_eq!(opt.matches("/docs/a/b/c").unwrap()["path"], "a/b/c");

        let root = compile_pattern("/").unwrap();
        assert!(root.matches("/").is_some());
    }

    #[test]
    fn specificity_static_over_param_over_tail() {
        let candidates = [
            compile_pattern("/api/[...rest]").unwrap(),
            compile_pattern("/api/items/[id]").unwrap(),
            compile_pattern("/api/items/new").unwrap(),
            compile_pattern("/api/items/[[...opt]]").unwrap(),
            compile_pattern("/api/items/[...sub]").unwrap(),
        ];
        for (url, expected) in [
            ("/api/items/new", "/api/items/new"),
            ("/api/items/42", "/api/items/[id]"),
            ("/api/items/a/b", "/api/items/[...sub]"),
            ("/api/other/sub", "/api/[...rest]"),
            ("/api/other", "/api/[...rest]"),
        ] {
            let mut best: Option<&CompiledPattern> = None;
            for c in &candidates {
                if c.matches(url).is_some() {
                    if best.map(|b| c.beats(b)).unwrap_or(true) {
                        best = Some(c);
                    }
                }
            }
            assert_eq!(best.unwrap().raw, expected, "for {url}");
        }
    }

    #[test]
    fn rejects_reserved_and_bad_patterns() {
        for bad in [
            "/_api/v1/test",
            "/_panel/x",
            "/x/[...a]/b",
            "/x/[[...a]]/b",
            "/x/[bad",
            "/x/[]",
        ] {
            assert!(compile_pattern(bad).is_err(), "should reject {bad}");
        }
        assert!(compile_pattern("api/items/[id]").is_ok());
    }

    #[test]
    fn context_hash_changes_with_config() {
        let wasm = b"\0asm\x01\0\0\0";
        let (h1, _) = canonical_context_hash(wasm, "version = '1'\n").unwrap();
        let (h2, _) = canonical_context_hash(wasm, "version = \"1\"\n").unwrap();
        assert_eq!(
            h1, h2,
            "formatting-only TOML difference must hash identically"
        );
        let (h3, _) = canonical_context_hash(wasm, "version = '2'\n").unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn git_like_hash_resolution() {
        let mut doc = ManifestDoc::default();
        for h in ["abcdef1234560000", "abcdef1234570000", "fedcba1234560000"] {
            doc.artifacts.insert(
                h.to_string(),
                ArtifactRecord {
                    context_hash: h.to_string(),
                    hash_short: h[..12].into(),
                    label: "x".into(),
                    hash_mode: "short".into(),
                    version_tag: format!("x-{}", &h[..12]),
                    artifact_file: format!("x-{}.wasm", &h[..12]),
                    wasm_sha256: String::new(),
                    size_bytes: 1,
                    created_at_ms: 0,
                },
            );
        }
        assert_eq!(
            resolve_artifact(&doc, "abcdef1234560000").unwrap(),
            "abcdef1234560000"
        );
        assert_eq!(resolve_artifact(&doc, "fedc").unwrap(), "fedcba1234560000");
        assert!(
            resolve_artifact(&doc, "abcdef12").is_err(),
            "ambiguous prefix must fail"
        );
        assert!(
            resolve_artifact(&doc, "ab").is_err(),
            "short prefix rejected"
        );
        assert_eq!(
            resolve_artifact(&doc, "x-fedcba123456").unwrap(),
            "fedcba1234560000"
        );
    }
}
