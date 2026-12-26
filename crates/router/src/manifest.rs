use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use wws_worker::Worker;

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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
    pub version_tag: String,
    pub artifact_file: String,
    pub wasm_sha256: String,
    pub size_bytes: u64,
    pub area: String,
}

pub struct ManifestRuntime {
    pub staging: BTreeMap<String, ArtifactRecord>,
    pub published: BTreeMap<String, ArtifactRecord>,
    /// Pattern -> hash line value. All-zero hash means tombstoned (deprecated) pattern.
    pub rules: BTreeMap<String, String>,
    workers: HashMap<String, std::sync::Arc<Worker>>,
    compiled: BTreeMap<String, CompiledPattern>,
}

impl ManifestRuntime {
    fn empty() -> Self {
        Self {
            staging: BTreeMap::new(),
            published: BTreeMap::new(),
            rules: BTreeMap::new(),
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

pub fn is_zero_hash(h: &str) -> bool {
    !h.is_empty() && h.bytes().all(|b| b == b'0')
}

pub fn upload_dir(root: &Path) -> PathBuf {
    root.join(".wws").join("upload")
}

pub fn published_dir(root: &Path) -> PathBuf {
    root.join(".wws").join("published")
}

pub fn manifest_path(root: &Path) -> PathBuf {
    root.join(".wws").join("manifest.txt")
}

pub fn area_dir(root: &Path, area: &str) -> PathBuf {
    if area == "published" {
        published_dir(root)
    } else {
        upload_dir(root)
    }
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
                return Err(format!("invalid optional catch-all parameter in '{seg}'"));
            }
            if i + 1 != len {
                return Err(format!(
                    "optional catch-all '{seg}' must be the last segment"
                ));
            }
            kinds.push(3u8);
            PatternSeg::OptCatchAll(name.to_string())
        } else if seg.starts_with("[...") && seg.ends_with(']') {
            let name = &seg[4..seg.len() - 1];
            if !valid_param_name(name) {
                return Err(format!("invalid catch-all parameter in '{seg}'"));
            }
            if i + 1 != len {
                return Err(format!("catch-all '{seg}' must be the last segment"));
            }
            kinds.push(2u8);
            PatternSeg::CatchAll(name.to_string())
        } else if seg.starts_with('[') && seg.ends_with(']') {
            let name = &seg[1..seg.len() - 1];
            if !valid_param_name(name) {
                return Err(format!("invalid parameter name in '{seg}'"));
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
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let parent = path
        .parent()
        .ok_or_else(|| "invalid parent path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".tmp-{}-{n}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn artifact_paths(root: &Path, rec: &ArtifactRecord) -> (PathBuf, PathBuf) {
    let dir = area_dir(root, &rec.area);
    (
        dir.join(&rec.artifact_file),
        dir.join(format!("{}.toml", rec.version_tag)),
    )
}

fn is_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse line-based manifest. Separators between hash and pattern may be spaces or tabs.
/// Later lines with the same pattern override earlier ones; all-zero hash records tombstones.
pub fn parse_manifest_rules(text: &str) -> BTreeMap<String, String> {
    let mut rules = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = line.as_bytes();
        let mut split_at = None;
        for (i, b) in bytes.iter().enumerate() {
            if *b == b' ' || *b == b'\t' {
                split_at = Some(i);
                break;
            }
        }
        let Some(i) = split_at else { continue };
        let hash = line[..i].trim();
        let pattern = line[i..].trim();
        if is_64_hex(hash) && !pattern.is_empty() {
            if let Ok(cp) = compile_pattern(pattern) {
                rules.insert(cp.raw, hash.to_string());
            }
        }
    }
    rules
}

pub fn rules_to_manifest_text(rules: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (pattern, hash) in rules {
        out.push_str(hash);
        out.push('\t');
        out.push_str(pattern);
        out.push('\n');
    }
    out
}

fn scan_artifact_dir(root: &Path, area: &str) -> BTreeMap<String, ArtifactRecord> {
    let mut out = BTreeMap::new();
    let dir = area_dir(root, area);
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("wasm") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let Some((label, hash)) = stem.rsplit_once('-') else {
            continue;
        };
        if !is_64_hex(hash) {
            continue;
        }
        let wasm_bytes = fs::read(&path).unwrap_or_default();
        let size_bytes = wasm_bytes.len() as u64;
        out.insert(
            hash.to_string(),
            ArtifactRecord {
                context_hash: hash.to_string(),
                hash_short: hash[..12].to_string(),
                label: label.to_string(),
                version_tag: format!("{label}-{hash}"),
                artifact_file: path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string(),
                wasm_sha256: sha256::digest(&wasm_bytes),
                size_bytes,
                area: area.to_string(),
            },
        );
    }
    out
}

fn build_active_views(
    rules: &BTreeMap<String, String>,
    published: &BTreeMap<String, ArtifactRecord>,
    workers: &HashMap<String, std::sync::Arc<Worker>>,
) -> BTreeMap<String, CompiledPattern> {
    let mut compiled = BTreeMap::new();
    for (pattern, hash) in rules {
        if is_zero_hash(hash) || !published.contains_key(hash) || !workers.contains_key(hash) {
            continue;
        }
        if let Ok(cp) = compile_pattern(pattern) {
            compiled.insert(cp.raw.clone(), cp);
        }
    }
    compiled
}

fn build_workers_for_active_rules(
    root: &Path,
    rules: &BTreeMap<String, String>,
    published: &BTreeMap<String, ArtifactRecord>,
    existing: &HashMap<String, std::sync::Arc<Worker>>,
    project_config: &wws_config::Config,
) -> HashMap<String, std::sync::Arc<Worker>> {
    let mut workers = HashMap::new();
    for hash in rules.values() {
        if is_zero_hash(hash) || workers.contains_key(hash) {
            continue;
        }
        if let Some(w) = existing.get(hash) {
            workers.insert(hash.clone(), w.clone());
            continue;
        }
        if let Some(rec) = published.get(hash) {
            let (wasm_path, _) = artifact_paths(root, rec);
            if let Ok(w) = Worker::new(root, &wasm_path, project_config) {
                workers.insert(hash.clone(), std::sync::Arc::new(w));
            }
        }
    }
    workers
}

pub fn init_from_disk(root: &Path, project_config: &wws_config::Config) {
    let staging = scan_artifact_dir(root, "upload");
    let published = scan_artifact_dir(root, "published");
    let text = fs::read_to_string(manifest_path(root)).unwrap_or_default();
    let rules = parse_manifest_rules(&text);
    let workers =
        build_workers_for_active_rules(root, &rules, &published, &HashMap::new(), project_config);
    let compiled = build_active_views(&rules, &published, &workers);
    if let Ok(mut guard) = MANIFEST.write() {
        *guard = ManifestRuntime {
            staging,
            published,
            rules,
            workers,
            compiled,
        };
    }
}

pub fn upload_staging_artifact(
    root: &Path,
    label: &str,
    wasm_bytes: &[u8],
    toml_text: &str,
    _project_config: &wws_config::Config,
) -> Result<ArtifactRecord, String> {
    let (context_hash, canonical_toml) = canonical_context_hash(wasm_bytes, toml_text)?;
    {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        if let Some(existing) = guard.staging.get(&context_hash) {
            return Ok(existing.clone());
        }
    }

    let slug = slugify(label);
    let version_tag = format!("{slug}-{context_hash}");
    let artifact_file = format!("{version_tag}.wasm");
    let dir = upload_dir(root);
    write_atomic(&dir.join(&artifact_file), wasm_bytes)?;
    write_atomic(
        &dir.join(format!("{version_tag}.toml")),
        canonical_toml.as_bytes(),
    )?;

    let rec = ArtifactRecord {
        context_hash: context_hash.clone(),
        hash_short: context_hash[..12].to_string(),
        label: slug,
        version_tag,
        artifact_file,
        wasm_sha256: sha256::digest(wasm_bytes),
        size_bytes: wasm_bytes.len() as u64,
        area: "upload".into(),
    };
    MANIFEST
        .write()
        .map_err(|_| "manifest lock poisoned")?
        .staging
        .insert(context_hash, rec.clone());
    Ok(rec)
}

pub fn resolve_artifact(
    doc_staging: &BTreeMap<String, ArtifactRecord>,
    doc_published: &BTreeMap<String, ArtifactRecord>,
    id_or_prefix: &str,
) -> Result<String, String> {
    let q = id_or_prefix.trim().trim_end_matches(".wasm");
    if q.is_empty() {
        return Err("artifact hash or name cannot be empty".into());
    }
    let mut combined: BTreeMap<String, &ArtifactRecord> = BTreeMap::new();
    for (k, v) in doc_published {
        combined.insert(k.clone(), v);
    }
    for (k, v) in doc_staging {
        combined.entry(k.clone()).or_insert(v);
    }
    if combined.contains_key(q) {
        return Ok(q.to_string());
    }
    for (hash, rec) in &combined {
        if rec.version_tag == q || rec.artifact_file == id_or_prefix.trim() {
            return Ok((*hash).clone());
        }
    }
    if q.len() < 4 {
        return Err("hash prefix too short (minimum 4 hex characters)".into());
    }
    let mut matches: Vec<String> = combined
        .iter()
        .filter(|(h, r)| h.starts_with(q) || r.version_tag.starts_with(q))
        .map(|(h, _)| h.clone())
        .collect();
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
    let hash = resolve_artifact(&guard.staging, &guard.published, id_or_prefix)?;
    guard
        .staging
        .get(&hash)
        .or_else(|| guard.published.get(&hash))
        .cloned()
        .ok_or_else(|| "artifact metadata missing".into())
}

pub fn read_artifact_bytes(rec: &ArtifactRecord, root: &Path) -> Result<Vec<u8>, String> {
    let (wasm_path, _) = artifact_paths(root, rec);
    fs::read(wasm_path).map_err(|e| e.to_string())
}

pub fn read_artifact_toml(rec: &ArtifactRecord, root: &Path) -> Result<String, String> {
    let (_, toml_path) = artifact_paths(root, rec);
    fs::read_to_string(toml_path).map_err(|e| e.to_string())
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

pub fn rules_snapshot() -> BTreeMap<String, String> {
    MANIFEST.read().map(|g| g.rules.clone()).unwrap_or_default()
}

pub fn staging_snapshot() -> BTreeMap<String, ArtifactRecord> {
    MANIFEST
        .read()
        .map(|g| g.staging.clone())
        .unwrap_or_default()
}

pub fn published_snapshot() -> BTreeMap<String, ArtifactRecord> {
    MANIFEST
        .read()
        .map(|g| g.published.clone())
        .unwrap_or_default()
}

/// Publish a rule: copy artifact from upload staging into published artifact store,
/// write `<hash>\t<pattern>` rule (overwriting same pattern), and atomically swap routing.
pub fn publish_rule(
    root: &Path,
    pattern_input: &str,
    artifact_ref: &str,
    project_config: &wws_config::Config,
) -> Result<String, String> {
    let cp = compile_pattern(pattern_input)?;
    let (rec, staging, mut published, mut rules) = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        let hash = resolve_artifact(&guard.staging, &guard.published, artifact_ref)?;
        let rec = guard
            .staging
            .get(&hash)
            .or_else(|| guard.published.get(&hash))
            .cloned()
            .ok_or_else(|| "artifact missing".to_string())?;
        (
            rec,
            guard.staging.clone(),
            guard.published.clone(),
            guard.rules.clone(),
        )
    };

    let pub_dir = published_dir(root);
    let pub_wasm = pub_dir.join(&rec.artifact_file);
    let pub_toml = pub_dir.join(format!("{}.toml", rec.version_tag));
    if !pub_wasm.exists() {
        let bytes = read_artifact_bytes(&rec, root)?;
        write_atomic(&pub_wasm, &bytes)?;
    }
    if !pub_toml.exists() {
        let toml_text = read_artifact_toml(&rec, root)?;
        write_atomic(&pub_toml, toml_text.as_bytes())?;
    }

    let pub_rec = ArtifactRecord {
        area: "published".into(),
        ..rec.clone()
    };
    published.insert(rec.context_hash.clone(), pub_rec);
    rules.insert(cp.raw.clone(), rec.context_hash.clone());

    persist_runtime(root, project_config, staging, published, rules)?;
    Ok(cp.raw)
}

/// Write an all-zero hash tombstone rule for the pattern (deprecates/removes it).
pub fn tombstone_rule(
    root: &Path,
    pattern_input: &str,
    project_config: &wws_config::Config,
) -> Result<String, String> {
    let cp = compile_pattern(pattern_input)?;
    let (staging, published, mut rules) = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        (
            guard.staging.clone(),
            guard.published.clone(),
            guard.rules.clone(),
        )
    };
    rules.insert(cp.raw.clone(), ZERO_HASH.to_string());
    persist_runtime(root, project_config, staging, published, rules)?;
    Ok(cp.raw)
}

/// Allow writing an explicit rule hash directly (accepts all-zero hash tombstones).
pub fn write_rule_record(
    root: &Path,
    pattern_input: &str,
    hash_or_ref: &str,
    project_config: &wws_config::Config,
) -> Result<String, String> {
    let cp = compile_pattern(pattern_input)?;
    let h = hash_or_ref.trim();
    if is_zero_hash(h) && h.len() == 64 {
        let (staging, published, mut rules) = {
            let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
            (
                guard.staging.clone(),
                guard.published.clone(),
                guard.rules.clone(),
            )
        };
        rules.insert(cp.raw.clone(), ZERO_HASH.to_string());
        persist_runtime(root, project_config, staging, published, rules)?;
        Ok(cp.raw)
    } else {
        publish_rule(root, &cp.raw, h, project_config)
    }
}

fn persist_runtime(
    root: &Path,
    project_config: &wws_config::Config,
    staging: BTreeMap<String, ArtifactRecord>,
    published: BTreeMap<String, ArtifactRecord>,
    rules: BTreeMap<String, String>,
) -> Result<(), String> {
    let manifest_text = rules_to_manifest_text(&rules);
    let path = manifest_path(root);
    write_atomic(&path, manifest_text.as_bytes())?;

    let mut guard = MANIFEST.write().map_err(|_| "manifest lock poisoned")?;
    let workers =
        build_workers_for_active_rules(root, &rules, &published, &guard.workers, project_config);
    let compiled = build_active_views(&rules, &published, &workers);
    *guard = ManifestRuntime {
        staging,
        published,
        rules,
        workers,
        compiled,
    };
    Ok(())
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
    let hash = guard.rules.get(&cp.raw)?;
    if is_zero_hash(hash) {
        return None;
    }
    let worker = guard.workers.get(hash)?.clone();
    Some(ManifestMatch {
        worker,
        params,
        pattern: cp.raw.clone(),
        context_hash: hash.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_manifest_space_tab_override_and_zero_tombstone() {
        let h1 = "1".repeat(64);
        let h2 = "a".repeat(64);
        let text =
            format!("# comment\n{h1} /api/a\n{h2}\t/api/a\n{h1}\t/api/b\n{ZERO_HASH} /api/b\n");
        let rules = parse_manifest_rules(&text);
        assert_eq!(
            rules.get("/api/a").map(String::as_str),
            Some(h2.as_str()),
            "later line overrides earlier same pattern"
        );
        assert_eq!(
            rules.get("/api/b").map(String::as_str),
            Some(ZERO_HASH),
            "tombstone hash preserved in rules"
        );
        let round = parse_manifest_rules(&rules_to_manifest_text(&rules));
        assert_eq!(round, rules);
        assert!(is_zero_hash(ZERO_HASH));
        assert!(!is_zero_hash(&h1));
    }

    #[test]
    fn nextjs_style_patterns_and_specificity() {
        let p = compile_pattern("/api/users/[id]").unwrap();
        assert_eq!(p.matches("/api/users/42").unwrap()["id"], "42");
        let tail = compile_pattern("/blog/[...slug]").unwrap();
        assert!(tail.matches("/blog").is_none());
        assert_eq!(tail.matches("/blog/a/b").unwrap()["slug"], "a/b");
        let opt = compile_pattern("/docs/[[...path]]").unwrap();
        assert_eq!(opt.matches("/docs").unwrap()["path"], "");

        let a = compile_pattern("/api/items/new").unwrap();
        let b = compile_pattern("/api/items/[id]").unwrap();
        let c = compile_pattern("/api/[...rest]").unwrap();
        assert!(a.beats(&b) && b.beats(&c));
        assert!(compile_pattern("/_api/x").is_err());
    }

    #[test]
    fn context_hash_canonical_and_resolution() {
        let wasm = b"\0asm\x01\0\0\0";
        let (h1, _) = canonical_context_hash(wasm, "version = '1'\n").unwrap();
        let (h2, _) = canonical_context_hash(wasm, "version = \"1\"\n").unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let mut staging = BTreeMap::new();
        let rec = ArtifactRecord {
            context_hash: h1.clone(),
            hash_short: h1[..12].into(),
            label: "x".into(),
            version_tag: format!("x-{h1}"),
            artifact_file: format!("x-{h1}.wasm"),
            wasm_sha256: String::new(),
            size_bytes: 1,
            area: "upload".into(),
        };
        assert_eq!(
            rec.version_tag,
            format!("x-{h1}"),
            "artifact tag always name-64hash"
        );
        staging.insert(h1.clone(), rec);
        assert_eq!(
            resolve_artifact(&staging, &BTreeMap::new(), &h1[..12]).unwrap(),
            h1
        );
    }
}
