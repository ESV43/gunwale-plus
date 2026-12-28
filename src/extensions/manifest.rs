//! Chrome WebExtension `manifest.json` parser (Manifest V2 & V3).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::protocol;

/// Maximum `manifest.json` size accepted (512 KiB).
pub const MAX_MANIFEST_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunAt {
    DocumentStart,
    DocumentEnd,
    #[default]
    DocumentIdle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContentScript {
    pub matches: Vec<String>,
    pub exclude_matches: Vec<String>,
    pub js: Vec<String>,
    pub css: Vec<String>,
    pub run_at: RunAt,
    pub all_frames: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BackgroundConfig {
    /// MV3 background service worker path.
    pub service_worker: Option<String>,
    /// MV3 worker module type (`"module"` or classic).
    #[serde(rename = "type")]
    pub worker_type: Option<String>,
    /// MV2 background scripts list.
    pub scripts: Vec<String>,
    /// MV2 persistent flag.
    pub persistent: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ActionConfig {
    pub default_popup: Option<String>,
    pub default_title: Option<String>,
    /// Can be either a string path or an object mapping pixel sizes to paths.
    pub default_icon: serde_json::Value,
}

impl ActionConfig {
    pub fn pick_icon(&self) -> Option<String> {
        if let Some(s) = self.default_icon.as_str() {
            return Some(s.to_string());
        }
        let map = self.default_icon.as_object()?;
        for size in ["48", "32", "64", "128", "16"] {
            if let Some(v) = map.get(size).and_then(|v| v.as_str()) {
                return Some(v.to_string());
            }
        }
        map.values().find_map(|v| v.as_str().map(str::to_string))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OptionsUi {
    pub page: String,
    pub open_in_tab: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnrResource {
    pub id: String,
    pub enabled: bool,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeclarativeNetRequest {
    pub rule_resources: Vec<DnrResource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Manifest {
    pub manifest_version: u8,
    pub name: String,
    pub version: String,
    pub description: String,
    pub default_locale: Option<String>,
    pub homepage_url: Option<String>,
    pub icons: HashMap<String, String>,
    pub permissions: Vec<String>,
    pub optional_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub content_scripts: Vec<ContentScript>,
    pub background: Option<BackgroundConfig>,
    pub action: Option<ActionConfig>,
    pub browser_action: Option<ActionConfig>,
    pub page_action: Option<ActionConfig>,
    pub options_page: Option<String>,
    pub options_ui: Option<OptionsUi>,
    pub declarative_net_request: Option<DeclarativeNetRequest>,
    /// Stored raw because MV2 uses `Vec<String>` and MV3 uses `Vec<{resources, matches}>`.
    pub web_accessible_resources: serde_json::Value,
}

impl Manifest {
    /// Parse and validate a `manifest.json` buffer.
    pub fn parse(json: &str) -> Result<Self, String> {
        if json.len() > MAX_MANIFEST_BYTES {
            return Err("manifest.json exceeds maximum size".to_string());
        }
        let manifest: Self = serde_json::from_str(json).map_err(|e| format!("invalid manifest.json: {e}"))?;
        if !matches!(manifest.manifest_version, 2 | 3) {
            return Err(format!("unsupported manifest_version: {}", manifest.manifest_version));
        }
        if manifest.name.trim().is_empty() {
            return Err("manifest.json is missing a name".to_string());
        }
        if manifest.version.trim().is_empty() {
            return Err("manifest.json is missing a version".to_string());
        }
        Ok(manifest)
    }

    /// Unified toolbar action config (MV3 `action` or MV2 `browser_action` / `page_action`).
    pub fn effective_action(&self) -> Option<&ActionConfig> {
        self.action
            .as_ref()
            .or(self.browser_action.as_ref())
            .or(self.page_action.as_ref())
    }

    /// Best icon path for UI rendering.
    pub fn best_icon(&self) -> Option<&str> {
        for size in ["48", "64", "32", "128", "16"] {
            if let Some(p) = self.icons.get(size) {
                return Some(p.as_str());
            }
        }
        self.icons.values().next().map(String::as_str)
    }

    /// Options page path if declared in either MV2 or MV3 format.
    pub fn options_path(&self) -> Option<&str> {
        self.options_ui
            .as_ref()
            .map(|o| o.page.as_str())
            .filter(|s| !s.is_empty())
            .or(self.options_page.as_deref().filter(|s| !s.is_empty()))
    }

    /// Popup HTML path if declared.
    pub fn popup_path(&self) -> Option<&str> {
        self.effective_action()
            .and_then(|a| a.default_popup.as_deref())
            .filter(|s| !s.is_empty())
    }

    /// Deduplicated permission list suitable for display in the Extensions UI.
    pub fn display_permissions(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.permissions.iter().chain(&self.host_permissions) {
            if !p.is_empty() && !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    }

    /// Background entry script(s) for MV2 or MV3.
    pub fn background_scripts(&self) -> Vec<&str> {
        let Some(bg) = self.background.as_ref() else {
            return Vec::new();
        };
        if let Some(sw) = bg.service_worker.as_deref().filter(|s| !s.is_empty()) {
            return vec![sw];
        }
        bg.scripts.iter().map(String::as_str).filter(|s| !s.is_empty()).collect()
    }
}

/// Match a Chrome WebExtension match pattern against a URL.
///
/// Only `http://` and `https://` URLs are ever matched — internal browser pages,
/// `file:`, `about:`, `data:`, and `javascript:` always return `false`.
pub fn chrome_pattern_matches(pattern: &str, url: &str) -> bool {
    if protocol::is_internal(url) {
        return false;
    }
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) else {
        return false;
    };
    let pat = pattern.trim();
    if pat == "<all_urls>" {
        return true;
    }
    let Some((pat_scheme, rest)) = pat.split_once("://") else {
        return false;
    };
    match pat_scheme {
        "*" => {}
        "http" if scheme == "http" => {}
        "https" if scheme == "https" => {}
        _ => return false,
    }
    let (pat_host, pat_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => return false,
    };
    let pat_host = pat_host.to_ascii_lowercase();
    let host_ok = if pat_host == "*" {
        true
    } else if let Some(suffix) = pat_host.strip_prefix("*.") {
        host == suffix || (host.len() > suffix.len() && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    } else {
        host == pat_host
    };
    if !host_ok {
        return false;
    }
    let mut full_path = parsed.path().to_string();
    if let Some(q) = parsed.query() {
        full_path.push('?');
        full_path.push_str(q);
    }
    wildcard_match(pat_path, &full_path)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut backtrack = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            backtrack = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            backtrack += 1;
            ti = backtrack;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Check whether a `ContentScript` should run on `url`.
pub fn content_script_matches(cs: &ContentScript, url: &str) -> bool {
    if !cs.matches.iter().any(|p| chrome_pattern_matches(p, url)) {
        return false;
    }
    !cs.exclude_matches.iter().any(|p| chrome_pattern_matches(p, url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mv3_manifest_and_matches_patterns() {
        let json = r#"{
            "manifest_version": 3,
            "name": "Example Blocker",
            "version": "1.2.3",
            "permissions": ["storage", "tabs"],
            "host_permissions": ["*://*.example.com/*"],
            "action": { "default_popup": "popup.html", "default_title": "Open" },
            "background": { "service_worker": "bg.js", "type": "module" },
            "content_scripts": [{
                "matches": ["https://*.example.com/*"],
                "exclude_matches": ["https://admin.example.com/*"],
                "js": ["content.js"],
                "css": ["style.css"],
                "run_at": "document_start"
            }]
        }"#;
        let m = Manifest::parse(json).unwrap();
        assert_eq!(m.manifest_version, 3);
        assert_eq!(m.popup_path(), Some("popup.html"));
        assert_eq!(m.background_scripts(), vec!["bg.js"]);
        assert!(content_script_matches(&m.content_scripts[0], "https://www.example.com/page"));
        assert!(content_script_matches(&m.content_scripts[0], "https://example.com/"));
        assert!(!content_script_matches(&m.content_scripts[0], "https://admin.example.com/panel"));
        assert!(!chrome_pattern_matches("<all_urls>", "file:///etc/passwd"));
        assert!(!chrome_pattern_matches("<all_urls>", "about:blank"));
    }
}
