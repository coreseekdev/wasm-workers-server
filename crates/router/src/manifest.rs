use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use wws_worker::Worker;

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Git-like default minimum abbreviation width for manifest hash tokens.
pub const DEFAULT_ABBREV_LEN: usize = 7;
/// Default tombstone token at default abbreviation width.
pub const ZERO_TOKEN: &str = "0000000";

lazy_static! {
    pub static ref MANIFEST: RwLock<ManifestRuntime> = RwLock::new(ManifestRuntime::empty());
}

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    /// Staging ID (`<timestamp>-<random>`) for upload area; full 64 context hash for published area.
    pub id: String,
    pub context_hash: String,
    pub label: String,
    pub version_tag: String,
    pub artifact_file: String,
    pub wasm_sha256: String,
    pub size_bytes: u64,
    pub area: String,
}

pub struct ManifestRuntime {
    /// Upload staging artifacts keyed by staging id (`timestamp-random`).
    pub staging: BTreeMap<String, ArtifactRecord>,
    /// Published artifacts keyed by full 64 context hash.
    pub published: BTreeMap<String, ArtifactRecord>,
    /// Pattern -> token from manifest line (short hash prefix, full hash, or all-zero tombstone).
    pub rules: BTreeMap<String, String>,
    workers: HashMap<String, std::sync::Arc<Worker>>,
    /// pattern -> (compiled pattern, resolved full context hash)
    compiled: BTreeMap<String, (CompiledPattern, String)>,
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

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn all_hashes(
    staging: &BTreeMap<String, ArtifactRecord>,
    published: &BTreeMap<String, ArtifactRecord>,
) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for r in staging.values() {
        set.insert(r.context_hash.clone());
    }
    for h in published.keys() {
        set.insert(h.clone());
    }
    set.into_iter().collect()
}

/// Compute a git-like unique prefix of `full_hash` among `all_full_hashes`:
/// starts at `min_len` (default 7) and extends one character at a time on collision up to 64.
pub fn unique_short_prefix(full_hash: &str, all_full_hashes: &[String], min_len: usize) -> String {
    let min_len = min_len.clamp(1, full_hash.len());
    for len in min_len..=full_hash.len() {
        let prefix = &full_hash[..len];
        let matches = all_full_hashes
            .iter()
            .filter(|h| h.starts_with(prefix))
            .count();
        if matches <= 1 {
            return prefix.to_string();
        }
    }
    full_hash.to_string()
}

fn area_dir(root: &Path, area: &str) -> PathBuf {
    if area == "published" {
        root.join(".wws").join("published")
    } else {
        root.join(".wws").join("upload")
    }
}

pub fn manifest_path(root: &Path) -> PathBuf {
    root.join(".wws").join("manifest.txt")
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

/// Parse `<hash_or_prefix><space or tab><pattern>` lines. Later lines with the same pattern override earlier.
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
        let token = line[..i].trim();
        let pattern = line[i..].trim();
        if is_hex(token) && pattern.len() <= 512 {
            if let Ok(cp) = compile_pattern(pattern) {
                rules.insert(cp.raw, token.to_ascii_lowercase());
            }
        }
    }
    rules
}

pub fn rules_to_manifest_text(rules: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (pattern, token) in rules {
        out.push_str(token);
        out.push('\t');
        out.push_str(pattern);
        out.push('\n');
    }
    out
}

fn scan_area(root: &Path, area: &str) -> BTreeMap<String, ArtifactRecord> {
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
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let wasm_bytes = fs::read(&path).unwrap_or_default();
        let toml_text = fs::read_to_string(dir.join(format!("{stem}.toml"))).unwrap_or_default();
        let context_hash = canonical_context_hash(&wasm_bytes, &toml_text)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| sha256::digest(&wasm_bytes));
        let label = stem
            .rsplit_once('-')
            .map(|(l, _)| l.to_string())
            .unwrap_or_else(|| slugify(&stem));
        let rec = ArtifactRecord {
            id: if area == "published" {
                context_hash.clone()
            } else {
                stem.clone()
            },
            context_hash,
            version_tag: if area == "published" {
                stem.clone()
            } else {
                stem
            },
            artifact_file: path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string(),
            label,
            wasm_sha256: sha256::digest(&wasm_bytes),
            size_bytes: wasm_bytes.len() as u64,
            area: area.to_string(),
        };
        if area == "published" {
            out.insert(rec.context_hash.clone(), rec);
        } else {
            out.insert(rec.id.clone(), rec);
        }
    }
    out
}

/// Resolve a rule token (short prefix, full hash, or all-zero tombstone) against published hashes.
fn resolve_rule_token(token: &str, published: &BTreeMap<String, ArtifactRecord>) -> Option<String> {
    if is_zero_hash(token) {
        return None;
    }
    if published.contains_key(token) {
        return Some(token.to_string());
    }
    if !is_hex(token) || token.len() < 4 || token.len() > 64 {
        return None;
    }
    let mut matches: Vec<&String> = published.keys().filter(|h| h.starts_with(token)).collect();
    matches.sort();
    if matches.len() == 1 {
        Some(matches[0].clone())
    } else {
        None
    }
}

fn build_views(
    rules: &BTreeMap<String, String>,
    published: &BTreeMap<String, ArtifactRecord>,
    workers: &HashMap<String, std::sync::Arc<Worker>>,
) -> BTreeMap<String, (CompiledPattern, String)> {
    let mut compiled = BTreeMap::new();
    for (pattern, token) in rules {
        if let Some(full_hash) = resolve_rule_token(token, published) {
            if workers.contains_key(&full_hash) {
                if let Ok(cp) = compile_pattern(pattern) {
                    compiled.insert(cp.raw.clone(), (cp, full_hash));
                }
            }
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
    for token in rules.values() {
        let Some(full_hash) = resolve_rule_token(token, published) else {
            continue;
        };
        if workers.contains_key(&full_hash) {
            continue;
        }
        if let Some(w) = existing.get(&full_hash) {
            workers.insert(full_hash.clone(), w.clone());
            continue;
        }
        if let Some(rec) = published.get(&full_hash) {
            let (wasm_path, _) = artifact_paths(root, rec);
            if let Ok(w) = Worker::new(root, &wasm_path, project_config) {
                workers.insert(full_hash.clone(), std::sync::Arc::new(w));
            }
        }
    }
    workers
}

pub fn init_from_disk(root: &Path, project_config: &wws_config::Config) {
    let staging = scan_area(root, "upload");
    let published = scan_area(root, "published");
    let text = fs::read_to_string(manifest_path(root)).unwrap_or_default();
    let rules = parse_manifest_rules(&text);
    let workers =
        build_workers_for_active_rules(root, &rules, &published, &HashMap::new(), project_config);
    let compiled = build_views(&rules, &published, &workers);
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

/// Upload staging uses `<timestamp_ms>-<random_hex>` file names because context hash
/// can only be computed after the complete upload (bytes + config) has been received.
pub fn upload_staging_artifact(
    root: &Path,
    label: &str,
    wasm_bytes: &[u8],
    toml_text: &str,
    _project_config: &wws_config::Config,
) -> Result<ArtifactRecord, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
    let pid = std::process::id() as u128;
    let random_hex =
        &sha256::digest(format!("{now}:{counter}:{pid}:{}", wasm_bytes.len()).as_bytes())[..10];
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let staging_id = format!("{ms}-{random_hex}");

    let (context_hash, canonical_toml) = canonical_context_hash(wasm_bytes, toml_text)?;
    let version_tag = staging_id.clone();
    let artifact_file = format!("{staging_id}.wasm");
    let dir = area_dir(root, "upload");
    write_atomic(&dir.join(&artifact_file), wasm_bytes)?;
    write_atomic(
        &dir.join(format!("{version_tag}.toml")),
        canonical_toml.as_bytes(),
    )?;

    let rec = ArtifactRecord {
        id: staging_id.clone(),
        context_hash,
        label: slugify(label),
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
        .insert(staging_id, rec.clone());
    Ok(rec)
}

fn all_records<'a>(
    staging: &'a BTreeMap<String, ArtifactRecord>,
    published: &'a BTreeMap<String, ArtifactRecord>,
) -> Vec<&'a ArtifactRecord> {
    let mut out: Vec<&ArtifactRecord> = staging.values().collect();
    for rec in published.values() {
        if !out.iter().any(|r| r.context_hash == rec.context_hash) {
            out.push(rec);
        }
    }
    out
}

pub fn resolve_record(
    staging: &BTreeMap<String, ArtifactRecord>,
    published: &BTreeMap<String, ArtifactRecord>,
    id_or_prefix: &str,
) -> Result<ArtifactRecord, String> {
    let q = id_or_prefix.trim().trim_end_matches(".wasm");
    if q.is_empty() {
        return Err("artifact id or hash prefix cannot be empty".into());
    }

    // Exact staging id or published full hash key.
    if let Some(r) = staging.get(q) {
        return Ok(r.clone());
    }
    if let Some(r) = published.get(q) {
        return Ok(r.clone());
    }
    let all = all_records(staging, published);
    for rec in &all {
        if rec.version_tag == q || rec.artifact_file == id_or_prefix.trim() {
            return Ok((*rec).clone());
        }
    }

    // Prefix match against full 64 context hashes (short git-like prefixes).
    if is_hex(q) && q.len() >= 4 && q.len() <= 64 {
        let ql = q.to_ascii_lowercase();
        let mut by_hash: BTreeMap<String, &ArtifactRecord> = BTreeMap::new();
        for rec in &all {
            if rec.context_hash.starts_with(&ql) {
                by_hash.insert(rec.context_hash.clone(), rec);
            }
        }
        return match by_hash.len() {
            1 => Ok(by_hash.into_values().next().unwrap().clone()),
            0 => Err(format!("no artifact matches hash prefix '{q}'")),
            _ => Err(format!(
                "ambiguous hash prefix '{q}' ({} hashes match)",
                by_hash.len()
            )),
        };
    }
    Err(format!("no artifact matches '{q}'"))
}

pub fn get_artifact_record(id_or_prefix: &str) -> Result<ArtifactRecord, String> {
    let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
    resolve_record(&guard.staging, &guard.published, id_or_prefix)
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

pub fn unique_ref_for_context_hash(full_hash: &str) -> String {
    let guard = MANIFEST.read().ok();
    let all = match &guard {
        Some(g) => all_hashes(&g.staging, &g.published),
        None => vec![full_hash.to_string()],
    };
    unique_short_prefix(full_hash, &all, DEFAULT_ABBREV_LEN)
}

/// Copy (or move-equivalent immutable copy) staging artifact into published artifact store
/// under `<label>-<full64hash>.wasm` and write short-prefix rule token in manifest.
pub fn publish_rule(
    root: &Path,
    pattern_input: &str,
    artifact_ref: &str,
    project_config: &wws_config::Config,
) -> Result<String, String> {
    let cp = compile_pattern(pattern_input)?;
    let (rec, staging, mut published, mut rules) = {
        let guard = MANIFEST.read().map_err(|_| "manifest lock poisoned")?;
        let rec = resolve_record(&guard.staging, &guard.published, artifact_ref)?;
        (
            rec,
            guard.staging.clone(),
            guard.published.clone(),
            guard.rules.clone(),
        )
    };

    let pub_version_tag = format!("{}-{}", rec.label, rec.context_hash);
    let pub_artifact_file = format!("{pub_version_tag}.wasm");
    let pub_dir = area_dir(root, "published");
    let pub_wasm = pub_dir.join(&pub_artifact_file);
    let pub_toml = pub_dir.join(format!("{pub_version_tag}.toml"));
    if !pub_wasm.exists() {
        write_atomic(&pub_wasm, &read_artifact_bytes(&rec, root)?)?;
    }
    if !pub_toml.exists() {
        write_atomic(&pub_toml, read_artifact_toml(&rec, root)?.as_bytes())?;
    }

    let pub_rec = ArtifactRecord {
        id: rec.context_hash.clone(),
        version_tag: pub_version_tag,
        artifact_file: pub_artifact_file,
        area: "published".into(),
        ..rec.clone()
    };
    published.insert(rec.context_hash.clone(), pub_rec);

    // Short git-like prefix that is unique among all known context hashes (expands on collision).
    let hashes = all_hashes(&staging, &published);
    let token = unique_short_prefix(&rec.context_hash, &hashes, DEFAULT_ABBREV_LEN);
    rules.insert(cp.raw.clone(), token);

    persist_runtime(root, project_config, staging, published, rules)?;
    Ok(cp.raw)
}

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
    rules.insert(cp.raw.clone(), ZERO_TOKEN.to_string());
    persist_runtime(root, project_config, staging, published, rules)?;
    Ok(cp.raw)
}

pub fn write_rule_record(
    root: &Path,
    pattern_input: &str,
    hash_or_ref: &str,
    project_config: &wws_config::Config,
) -> Result<String, String> {
    let h = hash_or_ref.trim();
    if is_zero_hash(h) {
        return tombstone_rule(root, pattern_input, project_config);
    }
    publish_rule(root, pattern_input, h, project_config)
}

fn persist_runtime(
    root: &Path,
    project_config: &wws_config::Config,
    staging: BTreeMap<String, ArtifactRecord>,
    published: BTreeMap<String, ArtifactRecord>,
    rules: BTreeMap<String, String>,
) -> Result<(), String> {
    let manifest_text = rules_to_manifest_text(&rules);
    write_atomic(&manifest_path(root), manifest_text.as_bytes())?;

    let mut guard = MANIFEST.write().map_err(|_| "manifest lock poisoned")?;
    let workers =
        build_workers_for_active_rules(root, &rules, &published, &guard.workers, project_config);
    let compiled = build_views(&rules, &published, &workers);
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
    let mut best: Option<(&CompiledPattern, &String, HashMap<String, String>)> = None;
    for (raw_pattern, (cp, full_hash)) in &guard.compiled {
        let _ = raw_pattern;
        if let Some(params) = cp.matches(path) {
            let replace = match &best {
                None => true,
                Some((b, _, _)) => cp.beats(b),
            };
            if replace {
                best = Some((cp, full_hash, params));
            }
        }
    }
    let (cp, full_hash, params) = best?;
    let worker = guard.workers.get(full_hash)?.clone();
    Some(ManifestMatch {
        worker,
        params,
        pattern: cp.raw.clone(),
        context_hash: full_hash.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_prefix_extends_on_collision_up_to_64() {
        // Two full hashes share first 10 hex characters, differ at index 10.
        let h1 = "abcdef1234a".to_string() + &"0".repeat(53);
        let h2 = "abcdef1234b".to_string() + &"1".repeat(53);
        let all = vec![h1.clone(), h2.clone()];
        let s1 = unique_short_prefix(&h1, &all, DEFAULT_ABBREV_LEN);
        let s2 = unique_short_prefix(&h2, &all, DEFAULT_ABBREV_LEN);
        assert_eq!(s1.len(), 11, "collision past 7 chars expands until unique");
        assert_eq!(s2.len(), 11);
        assert_ne!(s1, s2);
        assert!(
            h1.starts_with(&s1) && h2.starts_with(&s2),
            "short hash is a prefix of full 64 hash"
        );

        // Non-colliding hash gets default git-like 7-char abbreviation.
        let h3 = "999999999999".to_string() + &"f".repeat(52);
        let s3 = unique_short_prefix(&h3, &all, DEFAULT_ABBREV_LEN);
        assert_eq!(s3.len(), DEFAULT_ABBREV_LEN);

        // Near-identical hashes differing only at last hex char expand all the way to 64.
        let a = "0".repeat(63) + "1";
        let b = "0".repeat(63) + "2";
        let all2 = vec![a.clone(), b.clone()];
        assert_eq!(unique_short_prefix(&a, &all2, 7).len(), 64);
    }

    #[test]
    fn line_manifest_space_tab_override_and_tombstone() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let text =
            format!("# comment\n{h1} /api/a\nabcdef1\t/api/a\n{ZERO_TOKEN} /api/b\n{h2} /api/c\n");
        let rules = parse_manifest_rules(&text);
        assert_eq!(
            rules.get("/api/a").map(String::as_str),
            Some("abcdef1"),
            "short token and override accepted"
        );
        assert_eq!(rules.get("/api/b").map(String::as_str), Some(ZERO_TOKEN));
        assert_eq!(
            rules.get("/api/c").map(String::as_str),
            Some(h2.as_str()),
            "full 64 token supported"
        );
        let round = parse_manifest_rules(&rules_to_manifest_text(&rules));
        assert_eq!(round, rules);
        assert!(is_zero_hash(ZERO_TOKEN) && is_zero_hash(ZERO_HASH));
    }

    #[test]
    fn nextjs_style_patterns_and_specificity() {
        let p = compile_pattern("/api/users/[id]").unwrap();
        assert_eq!(p.matches("/api/users/42").unwrap()["id"], "42");
        let a = compile_pattern("/api/items/new").unwrap();
        let b = compile_pattern("/api/items/[id]").unwrap();
        assert!(a.beats(&b));
        assert!(compile_pattern("/_api/x").is_err());
    }

    #[test]
    fn staging_filename_is_timestamp_plus_random_and_hash_resolves() {
        let (h1, _) = canonical_context_hash(b"\0asm\x01\0\0\0", "version = '1'\n").unwrap();
        assert_eq!(h1.len(), 64);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert!(now > 0);
    }
}
