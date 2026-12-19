//! Persistent non-sensitive kiosk UI settings (`kiosk.json`).
//!
//! Security rule: this file may NEVER store passwords, tokens, secret keys, session IDs,
//! pickup codes, or anything derived from a customer's print job.

use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

const DEFAULT_SHOP_NAME: &str = "Counter 1 · Shred Print Shop";
const DEFAULT_TEXT_SIZE_PCT: u16 = 100;

/// Non-sensitive desktop kiosk settings stored in `kiosk.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiConfig {
    pub shop_name: String,
    pub printer_uri: String,
    pub pinned_printer_cert_sha256: Option<String>,
    pub text_size_pct: u16,
    pub motion_enabled: bool,
    pub demo_mode: bool,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            shop_name: DEFAULT_SHOP_NAME.to_owned(),
            printer_uri: String::new(),
            pinned_printer_cert_sha256: None,
            text_size_pct: DEFAULT_TEXT_SIZE_PCT,
            motion_enabled: true,
            demo_mode: false,
        }
    }
}

/// Maps any text size percentage to one of the supported zoom levels: `100`, `125`, or `150`.
pub fn sanitize_text_size(pct: u16) -> u16 {
    if pct < 113 {
        100
    } else if pct < 138 {
        125
    } else {
        150
    }
}

/// Returns the platform-standard path for `kiosk.json`.
///
/// - Windows: `%APPDATA%\shredprint\kiosk.json`
/// - Unix: `$XDG_CONFIG_HOME/shredprint/kiosk.json`, or `$HOME/.config/shredprint/kiosk.json`
pub fn config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        return std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|base| PathBuf::from(base).join("shredprint").join("kiosk.json"));
    }

    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("shredprint").join("kiosk.json"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("shredprint")
                    .join("kiosk.json")
            })
    }
}

/// Loads `GuiConfig` from [`config_path`], falling back to defaults if unavailable or invalid.
pub fn load_config() -> GuiConfig {
    config_path()
        .map(|path| load_config_from(&path))
        .unwrap_or_default()
}

/// Loads `GuiConfig` from `path`, falling back to defaults if missing or invalid JSON.
/// Always sanitizes `text_size_pct`.
pub fn load_config_from(path: &Path) -> GuiConfig {
    let raw = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return GuiConfig::default(),
    };
    let mut cfg: GuiConfig = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(_) => return GuiConfig::default(),
    };
    cfg.text_size_pct = sanitize_text_size(cfg.text_size_pct);
    cfg
}

/// Saves `cfg` to [`config_path`].
pub fn save_config(cfg: &GuiConfig) -> io::Result<()> {
    let path = config_path().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine platform config directory for kiosk.json",
        )
    })?;
    save_config_to(&path, cfg)
}

/// Saves `cfg` as pretty JSON to `path`, creating parent directories and sanitizing `text_size_pct`.
pub fn save_config_to(path: &Path, cfg: &GuiConfig) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut sanitized = cfg.clone();
    sanitized.text_size_pct = sanitize_text_size(sanitized.text_size_pct);
    let mut json = serde_json::to_string_pretty(&sanitized)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    json.push('\n');
    std::fs::write(path, json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        dir: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!(
                "shredprint_gui_config_{label}_{pid}_{nanos}_{seq}"
            ));
            Self { dir }
        }

        fn config_file(&self) -> PathBuf {
            self.dir.join("nested").join("kiosk.json")
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn round_trip_save_and_load() {
        let tmp = TempDirGuard::new("roundtrip");
        let path = tmp.config_file();
        let cfg = GuiConfig {
            shop_name: "Counter 2 · Demo Prints".to_owned(),
            printer_uri: "ipp://192.168.1.50/ipp/print".to_owned(),
            pinned_printer_cert_sha256: Some("a".repeat(64)),
            text_size_pct: 125,
            motion_enabled: false,
            demo_mode: true,
        };

        save_config_to(&path, &cfg).expect("save should create parent dirs and write json");
        let loaded = load_config_from(&path);
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn missing_file_falls_back_to_default() {
        let tmp = TempDirGuard::new("missing");
        let path = tmp.config_file();
        assert_eq!(load_config_from(&path), GuiConfig::default());
    }

    #[test]
    fn invalid_json_falls_back_to_default() {
        let tmp = TempDirGuard::new("invalid");
        let path = tmp.config_file();
        std::fs::create_dir_all(path.parent().expect("has parent")).expect("mkdir");
        std::fs::write(&path, "{ not valid json").expect("write");

        assert_eq!(load_config_from(&path), GuiConfig::default());
    }

    #[test]
    fn partial_json_uses_defaults_and_sanitizes_text_size() {
        let tmp = TempDirGuard::new("partial");
        let path = tmp.config_file();
        std::fs::create_dir_all(path.parent().expect("has parent")).expect("mkdir");
        std::fs::write(&path, r#"{ "shop_name": "Front Desk", "text_size_pct": 140 }"#)
            .expect("write");

        let loaded = load_config_from(&path);
        assert_eq!(loaded.shop_name, "Front Desk");
        assert_eq!(loaded.printer_uri, "");
        assert_eq!(loaded.pinned_printer_cert_sha256, None);
        assert_eq!(loaded.text_size_pct, 150);
        assert!(loaded.motion_enabled);
        assert!(!loaded.demo_mode);
    }

    #[test]
    fn save_sanitizes_text_size_on_disk() {
        let tmp = TempDirGuard::new("sanitize_save");
        let path = tmp.config_file();
        let cfg = GuiConfig {
            text_size_pct: 999,
            ..GuiConfig::default()
        };
        save_config_to(&path, &cfg).expect("save");
        let raw = std::fs::read_to_string(&path).expect("read");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("parse");
        assert_eq!(value["text_size_pct"].as_u64(), Some(150));
    }

    #[test]
    fn sanitize_text_size_maps_to_allowed_values() {
        assert_eq!(sanitize_text_size(0), 100);
        assert_eq!(sanitize_text_size(80), 100);
        assert_eq!(sanitize_text_size(100), 100);
        assert_eq!(sanitize_text_size(112), 100);
        assert_eq!(sanitize_text_size(113), 125);
        assert_eq!(sanitize_text_size(125), 125);
        assert_eq!(sanitize_text_size(137), 125);
        assert_eq!(sanitize_text_size(138), 150);
        assert_eq!(sanitize_text_size(150), 150);
        assert_eq!(sanitize_text_size(250), 150);
    }

    #[test]
    fn serialized_config_contains_no_secret_keys() {
        let cfg = GuiConfig {
            shop_name: "Counter 1 · Test Shop".to_owned(),
            printer_uri: "ipp://192.168.1.50/ipp/print".to_owned(),
            pinned_printer_cert_sha256: Some("0".repeat(64)),
            text_size_pct: 125,
            motion_enabled: true,
            demo_mode: false,
        };
        let value = serde_json::to_value(&cfg).expect("serialize");
        let obj = value.as_object().expect("json object");
        let forbidden = ["password", "token", "secret", "key", "code"];
        for key in obj.keys() {
            let lower = key.to_ascii_lowercase();
            for word in forbidden {
                assert!(
                    !lower.contains(word),
                    "config JSON must never contain sensitive key '{key}' (matched '{word}')"
                );
            }
        }
        assert_eq!(obj.len(), 6);
    }
}
