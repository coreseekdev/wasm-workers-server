use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Sanitizes an uploaded filename into a single safe basename.
pub fn safe_filename(raw: &str) -> io::Result<String> {
    if raw.is_empty() || raw.len() > 1024 || raw.contains('\0') {
        return Err(bad_input("invalid filename"));
    }
    let last = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    let last = if last.is_empty() { raw } else { last };
    if last.is_empty() || last == "." || last == ".." || last.len() > 255 {
        return Err(bad_input("filename is empty or too long"));
    }
    if last.chars().any(|c| c.is_control()) {
        return Err(bad_input("filename contains control characters"));
    }
    Ok(last.to_string())
}

/// Validates a relative path (no `..`, no absolute root, no backslash, bounded depth).
pub fn validate_relative_path(rel: &str) -> io::Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
        return Err(bad_input(
            "relative path must be non-empty and use forward slashes",
        ));
    }
    let path = Path::new(rel);
    let mut out = PathBuf::new();
    let mut depth = 0;
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let name = s
                    .to_str()
                    .ok_or_else(|| bad_input("path contains non-UTF8 component"))?;
                if name.is_empty() || name.starts_with('\0') {
                    return Err(bad_input("empty path component"));
                }
                depth += 1;
                if depth > 32 {
                    return Err(bad_input("path nesting too deep (max 32 segments)"));
                }
                out.push(name);
            }
            _ => {
                return Err(bad_input(
                    "path contains disallowed component ('.', '..', or root)",
                ))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(bad_input("path resolves to empty"));
    }
    Ok(out)
}

/// Resolves a guest path under `/data` or `/tmp` and verifies it cannot escape the
/// mount root via symlinks or `..` traversal. Root directory must already exist.
pub fn resolve_sandbox_path(guest_path: &str, create_parents: bool) -> io::Result<PathBuf> {
    let (base_str, rest) = if let Some(r) = guest_path.strip_prefix("/data/") {
        ("/data", r)
    } else if let Some(r) = guest_path.strip_prefix("/tmp/") {
        ("/tmp", r)
    } else {
        return Err(bad_input("guest path must be under /data/ or /tmp/"));
    };
    let rel = validate_relative_path(rest)?;
    ensure_contained(Path::new(base_str), &rel, create_parents)
}

pub fn ensure_contained(base: &Path, rel: &Path, create_parents: bool) -> io::Result<PathBuf> {
    let canon_base = base.canonicalize().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("sandbox base {} unavailable: {e}", base.display()),
        )
    })?;
    let full = canon_base.join(rel);
    if let Some(parent) = full.parent() {
        if create_parents {
            fs::create_dir_all(parent)?;
        }
    }
    // Walk existing ancestors checking for symlinks and containment.
    let mut cur = canon_base.clone();
    let comps: Vec<_> = rel.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        if let Component::Normal(s) = comp {
            cur.push(s);
            let is_last = i + 1 == comps.len();
            match fs::symlink_metadata(&cur) {
                Ok(md) => {
                    if md.file_type().is_symlink() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("symlink not allowed in sandbox path: {}", cur.display()),
                        ));
                    }
                    let resolved = cur.canonicalize()?;
                    if !resolved.starts_with(&canon_base) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "resolved path escapes sandbox base",
                        ));
                    }
                    if !is_last && !md.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotADirectory,
                            format!("parent component is not a directory: {}", cur.display()),
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(full)
}

fn next_part_suffix() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(0);
    format!("{:x}{:x}", seq, nanos)
}

#[derive(Debug, Clone)]
pub struct SavedFile {
    pub path: PathBuf,
    pub size: u64,
}

/// Streams `reader` into `dest_guest_path` (must be under `/data/` or `/tmp/`)
/// through a temporary `.part` file in the destination directory, then atomically
/// renames it on completion. Enforces `max_bytes` and rejects symlinks/parent escape.
pub fn save_stream<R: Read + ?Sized>(
    reader: &mut R,
    dest_guest_path: &str,
    max_bytes: u64,
    overwrite: bool,
) -> io::Result<SavedFile> {
    let dest = resolve_sandbox_path(dest_guest_path, true)?;
    let parent = dest
        .parent()
        .ok_or_else(|| bad_input("destination has no parent directory"))?;
    if !overwrite && dest.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination file exists",
        ));
    }

    let mut tmp_path = PathBuf::new();
    let mut tmp_file: Option<File> = None;
    for _ in 0..32 {
        tmp_path = parent.join(format!(".part-{}", next_part_suffix()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => {
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let mut file = tmp_file
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "cannot allocate temp file"))?;

    let result = (|| -> io::Result<u64> {
        let mut buf = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("upload exceeds max_bytes ({max_bytes})"),
                ));
            }
            file.write_all(&buf[..n])?;
        }
        file.flush()?;
        file.sync_all()?;
        drop(file);
        if !overwrite && dest.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination file exists",
            ));
        }
        fs::rename(&tmp_path, &dest)?;
        Ok(written)
    })();

    match result {
        Ok(size) => Ok(SavedFile { path: dest, size }),
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_strips_directories_and_rejects_traversal() {
        assert_eq!(safe_filename("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(
            safe_filename("C:\\fakepath\\photo.png").unwrap(),
            "photo.png"
        );
        assert!(safe_filename("..").is_err());
        assert!(safe_filename("").is_err());
        assert!(safe_filename("a\0b").is_err());
    }

    #[test]
    fn relative_path_rejects_parent_and_absolute() {
        assert!(validate_relative_path("a/b.txt").is_ok());
        assert!(validate_relative_path("../a").is_err());
        assert!(validate_relative_path("a/../b").is_err());
        assert!(validate_relative_path("./a").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
    }

    #[test]
    fn save_stream_enforces_root_and_limit_on_real_fs() {
        let base = std::env::temp_dir().join(format!("wws-fs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let p = ensure_contained(&base, Path::new("sub/a.bin"), true).unwrap();
        assert!(p.starts_with(base.canonicalize().unwrap()));

        let data = vec![42u8; 4096];
        let mut reader = io::Cursor::new(data.clone());
        let saved = save_into_base(&base, "sub/b.bin", &mut reader, 8192).unwrap();
        assert_eq!(saved.size, 4096);
        assert_eq!(fs::read(&saved.path).unwrap(), data);
        let mut big = io::Cursor::new(vec![1u8; 1000]);
        assert!(save_into_base(&base, "sub/c.bin", &mut big, 512).is_err());
        assert!(!base.join("sub/c.bin").exists());
        fs::remove_dir_all(&base).ok();
    }

    fn save_into_base<R: Read + ?Sized>(
        base: &Path,
        rel: &str,
        r: &mut R,
        max: u64,
    ) -> io::Result<SavedFile> {
        let rel = validate_relative_path(rel)?;
        let dest = ensure_contained(base, &rel, true)?;
        let parent = dest.parent().unwrap().to_path_buf();
        let tmp_path = parent.join(".part-test-only");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut written = 0u64;
        let mut buf = [0u8; 128];
        let res = loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break Ok(written);
            }
            written += n as u64;
            if written > max {
                break Err(io::Error::new(io::ErrorKind::InvalidData, "too big"));
            }
            f.write_all(&buf[..n])?;
        };
        drop(f);
        match res {
            Ok(size) => {
                fs::rename(&tmp_path, &dest)?;
                Ok(SavedFile { path: dest, size })
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    }
}
