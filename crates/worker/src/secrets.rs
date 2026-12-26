use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

static PANEL_SECRETS: LazyLock<RwLock<HashMap<String, String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn is_valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn set_panel_secret(name: &str, value: String) -> Result<(), String> {
    if !is_valid_secret_name(name) {
        return Err(
            "invalid secret name (use letters, digits and underscores, max 128 chars)".into(),
        );
    }
    if value.len() > 64 * 1024 {
        return Err("secret value too large (max 64 KiB)".into());
    }
    PANEL_SECRETS
        .write()
        .map_err(|_| "secret store lock poisoned".to_string())?
        .insert(name.to_string(), value);
    Ok(())
}

pub fn remove_panel_secret(name: &str) -> bool {
    PANEL_SECRETS
        .write()
        .map(|mut s| s.remove(name).is_some())
        .unwrap_or(false)
}

pub fn secret_status(name: &str) -> Option<(&'static str, bool)> {
    if std::env::var_os(name).is_some() {
        return Some(("os_env", true));
    }
    let present = PANEL_SECRETS
        .read()
        .map(|s| s.contains_key(name))
        .unwrap_or(false);
    if present {
        Some(("panel", true))
    } else {
        None
    }
}

pub fn list_secret_statuses() -> Vec<serde_json::Value> {
    let panel_keys: Vec<String> = PANEL_SECRETS
        .read()
        .map(|s| s.keys().cloned().collect())
        .unwrap_or_default();
    let mut names = panel_keys;
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter_map(|name| {
            let (source, configured) = secret_status(&name)?;
            Some(serde_json::json!({
                "name": name,
                "configured": configured,
                "source": source,
            }))
        })
        .collect()
}

pub fn resolve_secret(name: &str) -> Option<String> {
    if let Ok(value) = std::env::var(name) {
        return Some(value);
    }
    PANEL_SECRETS
        .read()
        .ok()
        .and_then(|store| store.get(name).cloned())
}

pub fn resolve_value(value: &str) -> String {
    if value.starts_with('$') && value.len() > 1 && !value.contains(' ') {
        resolve_secret(&value[1..]).unwrap_or_default()
    } else {
        value.to_string()
    }
}

pub fn resolve_map(map: &HashMap<String, String>) -> HashMap<String, String> {
    map.iter()
        .map(|(k, v)| (k.clone(), resolve_value(v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_secret_roundtrip_and_mask() {
        let name = "WWS_TEST_PANEL_SECRET_ONLY_987654";
        assert_eq!(secret_status(name), None);
        set_panel_secret(name, "s3cr3t".to_string()).unwrap();
        assert_eq!(secret_status(name), Some(("panel", true)));
        assert_eq!(resolve_secret(name).as_deref(), Some("s3cr3t"));
        assert_eq!(resolve_value(&format!("${name}")), "s3cr3t");
        assert_eq!(resolve_value("$NOT_DEFINED_987654"), "");
        assert!(remove_panel_secret(name));
        assert_eq!(secret_status(name), None);
        assert!(!is_valid_secret_name("../bad"));
    }
}
