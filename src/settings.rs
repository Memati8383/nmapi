//! Persisted user settings: load, validate and save as JSON under the config
//! directory. A file written by a newer build is never overwritten or truncated.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Bump when a field changes meaning, not when one is added: `#[serde(default)]`
/// already fills new fields from `Settings::default()`.
pub const SETTINGS_VERSION: u32 = 1;

/// Container-level `#[serde(default)]` means any missing field falls back to
/// `Settings::default()`, so older files load without a migration step.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub version: u32,
    pub targets: String,
    pub ports: String,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub tcp: bool,
    pub udp: bool,
    pub service_detection: bool,
    pub dns_lookup: bool,
    pub host_discovery: bool,
    pub scripts: Vec<String>,
    pub os_detection: bool,
    pub syn_scan: bool,
    pub language: String,
    pub theme: String,
    pub show_closed: bool,
    pub window_size: [f32; 2],
}

impl Default for Settings {
    fn default() -> Self {
        let defaults = crate::types::ScanConfig::default();
        Self {
            version: SETTINGS_VERSION,
            targets: defaults.targets,
            ports: defaults.ports,
            timeout_ms: defaults.timeout_ms,
            concurrency: defaults.concurrency,
            tcp: defaults.tcp,
            udp: defaults.udp,
            service_detection: defaults.service_detection,
            dns_lookup: defaults.dns_lookup,
            host_discovery: defaults.host_discovery,
            scripts: defaults.scripts,
            os_detection: defaults.os_detection,
            syn_scan: defaults.syn_scan,
            language: "tr".into(),
            theme: "dark".into(),
            show_closed: false,
            window_size: [1280.0, 820.0],
        }
    }
}

impl Settings {
    pub fn to_scan_config(&self) -> crate::types::ScanConfig {
        crate::types::ScanConfig {
            targets: self.targets.clone(),
            ports: self.ports.clone(),
            timeout_ms: self.timeout_ms,
            concurrency: self.concurrency,
            tcp: self.tcp,
            udp: self.udp,
            service_detection: self.service_detection,
            dns_lookup: self.dns_lookup,
            host_discovery: self.host_discovery,
            scripts: self.scripts.clone(),
            os_detection: self.os_detection,
            syn_scan: self.syn_scan,
        }
    }

    pub fn apply_scan_config(&mut self, config: &crate::types::ScanConfig) {
        self.targets = config.targets.clone();
        self.ports = config.ports.clone();
        self.timeout_ms = config.timeout_ms;
        self.concurrency = config.concurrency;
        self.tcp = config.tcp;
        self.udp = config.udp;
        self.service_detection = config.service_detection;
        self.dns_lookup = config.dns_lookup;
        self.host_discovery = config.host_discovery;
        self.scripts = config.scripts.clone();
        self.os_detection = config.os_detection;
        self.syn_scan = config.syn_scan;
    }

    /// Enforce every range before the values reach the scanner or the UI. The file
    /// may have been hand-edited, so nothing read from disk is trusted.
    pub fn clamp(&mut self) {
        self.timeout_ms = self.timeout_ms.clamp(50, 60_000);
        self.concurrency = self.concurrency.clamp(1, 4096);
        self.window_size[0] = self.window_size[0].clamp(800.0, 3840.0);
        self.window_size[1] = self.window_size[1].clamp(560.0, 2160.0);
        // Theme and language are looked up by name at startup; anything unknown
        // resets to the built-in default rather than failing the load.
        if !matches!(self.theme.as_str(), "dark" | "light" | "system") {
            self.theme = "dark".into();
        }
        if !matches!(self.language.as_str(), "tr" | "en") {
            self.language = "tr".into();
        }
        // Script ids that no longer exist are dropped; a bad id must not make the
        // whole settings file unloadable.
        self.scripts = crate::scripts::resolve_scripts(&self.scripts).unwrap_or_default();
    }
}

/// `%APPDATA%\nmapi\settings.json` on Windows, `~/.config/nmapi/settings.json`
/// elsewhere. `None` when neither environment variable is set.
pub fn settings_path() -> Option<PathBuf> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.is_empty() {
            return Some(PathBuf::from(appdata).join("nmapi").join("settings.json"));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("nmapi")
            .join("settings.json"),
    )
}

pub fn load() -> Settings {
    match settings_path() {
        Some(path) => load_from(&path),
        None => Settings::default(),
    }
}

/// A missing file yields defaults. An unparseable one is renamed aside so the
/// next save cannot silently destroy the only copy.
pub fn load_from(path: &Path) -> Settings {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(_) => return Settings::default(),
    };
    match serde_json::from_str::<Settings>(&raw) {
        Ok(mut settings) => {
            if settings.version > SETTINGS_VERSION {
                // A newer build wrote this file. Run on in-memory defaults this session;
                // save_to refuses to replace the file, so the user's data survives.
                return Settings::default();
            }
            settings.version = SETTINGS_VERSION;
            settings.clamp();
            settings
        }
        Err(_) => {
            // Keep the unreadable file for inspection and fall back to defaults.
            let backup = path.with_extension("json.corrupt");
            let _ = fs::rename(path, backup);
            Settings::default()
        }
    }
}

pub fn save(settings: &Settings) -> Result<(), String> {
    let path = settings_path().ok_or_else(|| "could not locate a config directory".to_string())?;
    save_to(&path, settings)
}

/// Write atomically: a sibling temp file, then a rename over the target. The temp
/// file sits next to the destination so the rename stays within one volume, and a
/// reader sees either the old file or the complete new one, never a partial write.
pub fn save_to(path: &Path, settings: &Settings) -> Result<(), String> {
    // Refuse to overwrite a file written by a newer build; the user may downgrade
    // and come back, and those settings are not ours to discard.
    let newer = fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Settings>(&raw).ok())
        .is_some_and(|old| old.version > SETTINGS_VERSION);
    if newer {
        return Err("ayar dosyası daha yeni bir sürüme ait".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    // Same directory as the target: rename is only atomic within one volume.
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("replace {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let mut s = Settings::default();
        s.clamp();
        assert!(s.tcp);
        assert!(!s.udp);
        assert!(s.timeout_ms >= 50);
    }

    #[test]
    fn roundtrip() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("nmapi-settings-test-{}", std::process::id()));
        let path = dir.join("settings.json");
        let s = Settings {
            targets: "192.168.1.0/24".into(),
            ..Default::default()
        };
        save_to(&path, &s).unwrap();
        let loaded = load_from(&path);
        assert_eq!(loaded.targets, "192.168.1.0/24");
        let _ = fs::remove_dir_all(&dir);
    }
}
