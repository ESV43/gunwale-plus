//! Container Workspaces: Firefox Multi-Account / Floorp / Zen-style cookie &
//! storage isolation paired with live workspace switching.
//!
//! * The `"default"` container always reuses the browser's main `WebContext`
//!   (zero extra RAM / zero extra processes).
//! * Non-default containers each get `<data_dir>/containers/<id>/web-data`,
//!   lazily instantiated **only** when a tab in that container wakes up.
//! * Domain rules ("Always open this site in container X") are matched purely
//!   in Rust with zero JS overhead.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::tabs::TabGroupColor;

/// File name under the browser's config directory.
pub const CONTAINERS_FILE: &str = "containers.json";
/// Subdirectory under `data_dir` containing isolated per-container engine profiles.
pub const CONTAINERS_DIR: &str = "containers";
/// Reserved ID for the main shared container.
pub const DEFAULT_CONTAINER_ID: &str = "default";
/// Limits to keep UI and memory bounded.
pub const MAX_CONTAINERS: usize = 24;
pub const MAX_RULES: usize = 200;
pub const MAX_NAME_LEN: usize = 40;

/// Supported monochrome icon names for containers.
pub const CONTAINER_ICONS: [&str; 9] = [
    "layers",
    "home",
    "briefcase",
    "bank",
    "bag",
    "shield",
    "code",
    "heart",
    "globe",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Container {
    pub id: String,
    pub name: String,
    pub color: TabGroupColor,
    pub icon: String,
}

impl Default for Container {
    fn default() -> Self {
        Self {
            id: DEFAULT_CONTAINER_ID.to_string(),
            name: "Default".to_string(),
            color: TabGroupColor::Blue,
            icon: "layers".to_string(),
        }
    }
}

impl Container {
    pub fn is_default(&self) -> bool {
        self.id == DEFAULT_CONTAINER_ID
    }
}

/// Automatic routing rule: open matching domains in a specific container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerRule {
    pub pattern: String,
    pub container_id: String,
    pub enabled: bool,
}

/// Persisted container definitions and domain routing rules (`containers.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerStore {
    pub containers: Vec<Container>,
    pub rules: Vec<ContainerRule>,
}

impl Default for ContainerStore {
    fn default() -> Self {
        Self {
            containers: default_containers(),
            rules: Vec::new(),
        }
    }
}

/// Built-in starter containers covering the most common isolation workflows.
pub fn default_containers() -> Vec<Container> {
    vec![
        Container {
            id: DEFAULT_CONTAINER_ID.to_string(),
            name: "Default".to_string(),
            color: TabGroupColor::Gray,
            icon: "layers".to_string(),
        },
        Container {
            id: "personal".to_string(),
            name: "Personal".to_string(),
            color: TabGroupColor::Blue,
            icon: "home".to_string(),
        },
        Container {
            id: "work".to_string(),
            name: "Work".to_string(),
            color: TabGroupColor::Orange,
            icon: "briefcase".to_string(),
        },
        Container {
            id: "banking".to_string(),
            name: "Banking".to_string(),
            color: TabGroupColor::Green,
            icon: "bank".to_string(),
        },
        Container {
            id: "shopping".to_string(),
            name: "Shopping".to_string(),
            color: TabGroupColor::Pink,
            icon: "bag".to_string(),
        },
    ]
}

/// Convert a user-supplied name into a safe filesystem-friendly slug ID.
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-').to_string();
    if trimmed.is_empty() { "container".to_string() } else { trimmed }
}

/// True when `id` is a safe container identifier (never traverses paths).
pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Isolated `web-data` directory for a container, or `None` for the default container.
pub fn container_web_data_dir(data_dir: &Path, container_id: &str) -> Option<PathBuf> {
    if container_id.is_empty() || container_id == DEFAULT_CONTAINER_ID || !is_valid_id(container_id) {
        return None;
    }
    Some(data_dir.join(CONTAINERS_DIR).join(container_id).join("web-data"))
}

/// Delete all persisted cookies/storage/cache for a non-default container.
pub fn clear_container_data(data_dir: &Path, container_id: &str) -> io::Result<()> {
    let Some(web_data) = container_web_data_dir(data_dir, container_id) else {
        return Ok(());
    };
    let root = web_data.parent().unwrap_or(&web_data);
    if root.starts_with(data_dir.join(CONTAINERS_DIR)) && root.exists() {
        fs::remove_dir_all(root)?;
    }
    Ok(())
}

impl ContainerStore {
    pub fn load(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        let mut store: Self = crate::config::load_json_or_default(path);
        store.sanitize();
        store
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::config::save_json(path, self)
    }

    pub fn sanitize(&mut self) {
        let mut seen = Vec::new();
        let mut cleaned = Vec::new();

        // Always keep the reserved default container first.
        let default_entry = self
            .containers
            .iter()
            .find(|c| c.id == DEFAULT_CONTAINER_ID)
            .cloned()
            .unwrap_or_default();
        seen.push(DEFAULT_CONTAINER_ID.to_string());
        cleaned.push(default_entry);

        for mut c in std::mem::take(&mut self.containers) {
            if cleaned.len() >= MAX_CONTAINERS {
                break;
            }
            if c.id == DEFAULT_CONTAINER_ID {
                continue;
            }
            c.name = c.name.trim().chars().take(MAX_NAME_LEN).collect();
            if c.name.is_empty() {
                continue;
            }
            if !is_valid_id(&c.id) {
                c.id = slugify(&c.name);
            }
            if !CONTAINER_ICONS.contains(&c.icon.as_str()) {
                c.icon = "layers".to_string();
            }
            if seen.contains(&c.id) {
                continue;
            }
            seen.push(c.id.clone());
            cleaned.push(c);
        }
        self.containers = cleaned;

        let valid_ids: Vec<String> = self.containers.iter().map(|c| c.id.clone()).collect();
        self.rules.truncate(MAX_RULES);
        self.rules.retain(|r| {
            !r.pattern.trim().is_empty() && valid_ids.iter().any(|id| id == &r.container_id)
        });
    }

    pub fn get(&self, id: &str) -> Option<&Container> {
        self.containers.iter().find(|c| c.id == id)
    }

    pub fn upsert(&mut self, mut container: Container) -> Result<Container, &'static str> {
        container.name = container.name.trim().chars().take(MAX_NAME_LEN).collect();
        if container.name.is_empty() {
            return Err("container name cannot be empty");
        }
        if !CONTAINER_ICONS.contains(&container.icon.as_str()) {
            container.icon = "layers".to_string();
        }
        if container.id.is_empty() || !is_valid_id(&container.id) {
            let base = slugify(&container.name);
            let mut candidate = base.clone();
            let mut n = 2usize;
            while self.containers.iter().any(|c| c.id == candidate) {
                candidate = format!("{base}-{n}");
                n += 1;
            }
            container.id = candidate;
        }
        if let Some(existing) = self.containers.iter_mut().find(|c| c.id == container.id) {
            *existing = container.clone();
            return Ok(container);
        }
        if self.containers.len() >= MAX_CONTAINERS {
            return Err("maximum number of containers reached");
        }
        self.containers.push(container.clone());
        Ok(container)
    }

    /// Delete a non-default container and remove its domain routing rules.
    pub fn remove(&mut self, id: &str) -> bool {
        if id == DEFAULT_CONTAINER_ID {
            return false;
        }
        let before = self.containers.len();
        self.containers.retain(|c| c.id != id);
        self.rules.retain(|r| r.container_id != id);
        self.containers.len() < before
    }

    /// Assign an automatic domain rule (replaces existing rule for the same pattern).
    pub fn set_rule(&mut self, pattern: &str, container_id: &str) -> bool {
        let pattern = pattern.trim().to_ascii_lowercase();
        if pattern.is_empty() || self.get(container_id).is_none() {
            return false;
        }
        if let Some(existing) = self.rules.iter_mut().find(|r| r.pattern == pattern) {
            existing.container_id = container_id.to_string();
            existing.enabled = true;
            return true;
        }
        if self.rules.len() >= MAX_RULES {
            return false;
        }
        self.rules.push(ContainerRule {
            pattern,
            container_id: container_id.to_string(),
            enabled: true,
        });
        true
    }

    pub fn remove_rule(&mut self, pattern: &str) -> bool {
        let norm = pattern.trim().to_ascii_lowercase();
        let before = self.rules.len();
        self.rules.retain(|r| r.pattern != norm);
        self.rules.len() < before
    }

    /// Return the container ID matched by the first enabled rule for `url`.
    pub fn container_for_url(&self, url: &str) -> Option<&str> {
        let parsed = Url::parse(url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        for rule in self.rules.iter().filter(|r| r.enabled) {
            if host_matches_rule(&rule.pattern, &host) {
                return Some(&rule.container_id);
            }
        }
        None
    }
}

fn host_matches_rule(pattern: &str, host: &str) -> bool {
    let p = pattern
        .trim()
        .to_ascii_lowercase();
    let p = p
        .strip_prefix("https://")
        .or_else(|| p.strip_prefix("http://"))
        .unwrap_or(&p);
    let p = p.split('/').next().unwrap_or(p).trim_end_matches('.');
    if let Some(base) = p.strip_prefix("*.") {
        host == base
            || (host.len() > base.len()
                && host.ends_with(base)
                && host.as_bytes()[host.len() - base.len() - 1] == b'.')
    } else {
        host == p
            || (host.len() == p.len() + 4 && host.starts_with("www.") && &host[4..] == p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_container_cannot_be_removed_and_uses_shared_context() {
        let mut store = ContainerStore::default();
        assert!(!store.remove(DEFAULT_CONTAINER_ID));
        assert!(container_web_data_dir(Path::new("/tmp/data"), DEFAULT_CONTAINER_ID).is_none());
        assert_eq!(
            container_web_data_dir(Path::new("/tmp/data"), "work"),
            Some(PathBuf::from("/tmp/data/containers/work/web-data"))
        );
    }

    #[test]
    fn matches_domain_rules_and_cleans_up_on_remove() {
        let mut store = ContainerStore::default();
        assert!(store.set_rule("*.mybank.example", "banking"));
        assert_eq!(
            store.container_for_url("https://login.mybank.example/auth"),
            Some("banking")
        );
        assert_eq!(
            store.container_for_url("https://mybank.example/"),
            Some("banking")
        );
        assert_eq!(
            store.container_for_url("https://evil-mybank.example/"),
            None
        );
        assert!(store.remove("banking"));
        assert!(store.rules.is_empty());
    }
}
