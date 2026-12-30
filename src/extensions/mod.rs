//! Pure-Rust Chrome Addons / WebExtensions engine.
//!
//! Runs extensions natively on the OS web engine (WebKitGTK, WebView2, WKWebView)
//! with **zero** bundled Chromium:
//! * Parses and safely extracts `.crx` (CRX2/CRX3), `.zip`, and unpacked folders.
//! * Parses Manifest V2 and V3 (`manifest.json`), match patterns, icons, popups,
//!   options pages, content scripts, and `declarativeNetRequest` rule sets.
//! * Compiles DNR rules directly into Gunwale's existing `adblock` filter engine.
//! * Injects content CSS/JS with an isolated `chrome.*` / `browser.*` shim
//!   (`polyfill.js`) — zero bytes injected and zero RAM used when none are enabled.
//! * Serves extension resources strictly under `scheme://ext/<id>/<path>`.

pub mod dnr;
pub mod manifest;
pub mod zip;
pub mod webstore;

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::branding::PROTOCOL_SCHEME;
use crate::page_scripts::{js_string, style};

pub use manifest::{ContentScript, Manifest, RunAt};

/// Metadata registry file inside the browser's config directory.
pub const EXTENSIONS_FILE: &str = "extensions.json";
/// Subdirectory under `data_dir` holding extracted extensions and their storage.
pub const EXTENSIONS_DIR: &str = "extensions";
/// Hard cap on installed extensions to keep startup and RAM minimal.
pub const MAX_EXTENSIONS: usize = 64;
/// Hard cap on persisted JSON storage per extension (5 MiB).
pub const MAX_STORAGE_BYTES: usize = 5 * 1024 * 1024;
/// Hard cap on total CSS or JS injected per extension per page (512 KiB).
pub const MAX_SCRIPT_BYTES: usize = 512 * 1024;

/// Slim toolbar summary pushed to the top bar (omits descriptions and permissions to keep chrome RAM lean).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeExtensionBadge {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge_color: Option<String>,
}

/// Embedded WebExtension JS compatibility shim.
pub const POLYFILL_JS: &str = include_str!("polyfill.js");

/// Installed extension entry persisted in `extensions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InstalledExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub manifest_version: u8,
    pub enabled: bool,
    pub dir_name: String,
    pub source_kind: ExtensionSource,
    pub permissions: Vec<String>,
    pub popup_path: Option<String>,
    pub options_path: Option<String>,
    pub icon_path: Option<String>,
    /// Live runtime badge text set by `chrome.action.setBadgeText`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge_color: Option<String>,
}

impl Default for InstalledExtension {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            version: "0.0.0".to_string(),
            description: String::new(),
            manifest_version: 3,
            enabled: true,
            dir_name: String::new(),
            source_kind: ExtensionSource::Unpacked,
            permissions: Vec::new(),
            popup_path: None,
            options_path: None,
            icon_path: None,
            badge_text: None,
            badge_color: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ExtensionSource {
    #[default]
    Unpacked,
    Zip,
    Crx,
}

/// Summary DTO pushed to `gunwale://extensions`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub manifest_version: u8,
    pub enabled: bool,
    pub permissions: Vec<String>,
    pub has_popup: bool,
    pub has_options: bool,
    pub icon_url: Option<String>,
    pub popup_url: Option<String>,
    pub options_url: Option<String>,
    pub badge_text: Option<String>,
    pub badge_color: Option<String>,
    pub source_kind: ExtensionSource,
}

/// Bundle of content scripts to inject into a page or frame.
#[derive(Debug, Clone, Default)]
pub struct InjectionBundle {
    /// Scripts injected into the top-level document only.
    pub main_frame: String,
    /// Scripts injected into every frame (including iframes).
    pub all_frames: String,
}

impl InjectionBundle {
    pub fn is_empty(&self) -> bool {
        self.main_frame.is_empty() && self.all_frames.is_empty()
    }
}

/// Derive a deterministic 32-character Chrome-style extension ID (`a`..=`p`).
pub fn derive_id(seed: &[u8]) -> String {
    let hash = Sha256::digest(seed);
    encode_id(&hash[..16])
}

fn encode_id(hash: &[u8]) -> String {
    let mut id = String::with_capacity(32);
    for byte in hash {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    id
}

/// True when `id` is a valid lowercase alphanumeric/hyphen extension ID.
pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Registry and on-disk manager for installed extensions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ExtensionStore {
    pub extensions: Vec<InstalledExtension>,
    #[serde(skip)]
    manifests: HashMap<String, Manifest>,
    #[serde(skip)]
    toolbar_icons: HashMap<String, String>,
}

fn entry_for(manifest: &Manifest, id: String, source_kind: ExtensionSource) -> InstalledExtension {
    InstalledExtension {
        id: id.clone(),
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        description: manifest.description.clone(),
        manifest_version: manifest.manifest_version,
        enabled: true,
        dir_name: id,
        source_kind,
        permissions: manifest.display_permissions(),
        popup_path: manifest.popup_path().map(str::to_string),
        options_path: manifest.options_path().map(str::to_string),
        icon_path: manifest.best_icon().map(str::to_string),
        badge_text: None,
        badge_color: None,
    }
}

impl ExtensionStore {
    /// Load `extensions.json` lazily — returns empty with zero allocations when unused.
    pub fn load_lazy(config_file: &Path, extensions_dir: &Path) -> Self {
        if !config_file.exists() {
            return Self::default();
        }
        let mut store: Self = crate::config::load_json_or_default(config_file);
        store.sanitize();
        store.load_manifests(extensions_dir);
        store
    }

    pub fn save(&self, config_file: &Path) -> io::Result<()> {
        crate::config::save_json(config_file, self)
    }

    pub fn sanitize(&mut self) {
        self.extensions.truncate(MAX_EXTENSIONS);
        self.extensions.retain(|e| is_valid_id(&e.id) && !e.name.trim().is_empty());
    }

    fn load_manifests(&mut self, extensions_dir: &Path) {
        self.manifests.clear();
        // Only keep parsed manifests in RAM for enabled extensions.
        for ext in self.extensions.iter().filter(|e| e.enabled) {
            let path = extensions_dir.join(&ext.dir_name).join("manifest.json");
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(manifest) = Manifest::parse(&raw)
            {
                self.manifests.insert(ext.id.clone(), manifest);
            }
        }
        self.manifests.shrink_to_fit();
        for id in self.manifests.keys().cloned().collect::<Vec<_>>() {
            self.cache_toolbar_icon(extensions_dir, &id);
        }
    }

    fn cache_toolbar_icon(&mut self, root: &Path, id: &str) {
        use base64::{Engine, engine::general_purpose::STANDARD};
        self.toolbar_icons.remove(id);
        let Some(manifest) = self.manifests.get(id) else { return };
        let path = manifest.effective_action().and_then(|a| a.pick_icon())
            .or_else(|| manifest.best_icon().map(str::to_owned));
        if let Some(path) = path
            && let Some((bytes, mime)) = self.read_resource(root, id, &path)
            && bytes.len() <= 64 * 1024 && mime.starts_with("image/")
        {
            self.toolbar_icons.insert(id.to_owned(), format!("data:{mime};base64,{}", STANDARD.encode(bytes)));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
    }

    pub fn has_enabled(&self) -> bool {
        self.extensions.iter().any(|e| e.enabled)
    }

    pub fn get(&self, id: &str) -> Option<&InstalledExtension> {
        self.extensions.iter().find(|e| e.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut InstalledExtension> {
        self.extensions.iter_mut().find(|e| e.id == id)
    }

    /// Minimal summaries pushed to the top bar (zero allocations when empty).
    pub fn chrome_badges(&self) -> Vec<ChromeExtensionBadge> {
        if self.extensions.is_empty() {
            return Vec::new();
        }
        self.extensions
            .iter()
            .filter(|e| e.enabled && (e.popup_path.is_some() || e.options_path.is_some()))
            .map(|e| ChromeExtensionBadge {
                id: e.id.clone(),
                name: e.name.clone(),
                enabled: e.enabled,
                icon_url: self.toolbar_icons.get(&e.id).cloned(),
                badge_text: e.badge_text.clone(),
                badge_color: e.badge_color.clone(),
            })
            .collect()
    }

    /// Build UI summaries safe to send to `gunwale://extensions` or the sidebar.
    pub fn summaries(&self) -> Vec<ExtensionSummary> {
        self.extensions
            .iter()
            .map(|e| ExtensionSummary {
                id: e.id.clone(),
                name: e.name.clone(),
                version: e.version.clone(),
                description: e.description.clone(),
                manifest_version: e.manifest_version,
                enabled: e.enabled,
                permissions: e.permissions.clone(),
                has_popup: e.popup_path.is_some(),
                has_options: e.options_path.is_some(),
                icon_url: e.icon_path.as_deref().map(|p| ext_resource_url(&e.id, p)),
                popup_url: e.popup_path.as_deref().map(|p| ext_resource_url(&e.id, p)),
                options_url: e.options_path.as_deref().map(|p| ext_resource_url(&e.id, p)),
                badge_text: e.badge_text.clone(),
                badge_color: e.badge_color.clone(),
                source_kind: e.source_kind,
            })
            .collect()
    }

    /// Install an extension from an unpacked directory, `.zip`, or `.crx` file.
    pub fn install_from_path(
        &mut self,
        source_path: &Path,
        extensions_dir: &Path,
    ) -> Result<InstalledExtension, String> {
        if self.extensions.len() >= MAX_EXTENSIONS {
            return Err(format!("maximum of {MAX_EXTENSIONS} extensions reached"));
        }
        fs::create_dir_all(extensions_dir).map_err(|e| e.to_string())?;

        let (id, dir_name, source_kind, dest_dir) = if source_path.is_dir() {
            let manifest_raw = fs::read_to_string(source_path.join("manifest.json"))
                .map_err(|e| format!("could not read manifest.json: {e}"))?;
            let manifest = Manifest::parse(&manifest_raw)?;
            let seed = format!("unpacked:{}:{}", source_path.display(), manifest.name);
            let id = derive_id(seed.as_bytes());
            let dir_name = id.clone();
            let dest = extensions_dir.join(&dir_name);
            if dest.exists() {
                let _ = fs::remove_dir_all(&dest);
            }
            let mut copied_bytes = 0u64;
            let mut copied_files = 0usize;
            if let Err(e) = copy_dir_safe(source_path, &dest, 0, &mut copied_bytes, &mut copied_files) {
                let _ = fs::remove_dir_all(&dest);
                return Err(format!("copy failed: {e}"));
            }
            (id, dir_name, ExtensionSource::Unpacked, dest)
        } else {
            let bytes = {
                let meta = fs::metadata(source_path).map_err(|e| e.to_string())?;
                if meta.len() > zip::MAX_ARCHIVE_BYTES {
                    return Err("extension archive exceeds maximum allowed size".to_string());
                }
                fs::read(source_path).map_err(|e| e.to_string())?
            };
            let is_crx = bytes.starts_with(b"Cr24");
            let (_, crx_key) = zip::unwrap_crx(&bytes).map_err(|e| e.to_string())?;
            let id = derive_id(crx_key.unwrap_or(&bytes));
            let dir_name = id.clone();
            let dest = extensions_dir.join(&dir_name);
            if dest.exists() {
                let _ = fs::remove_dir_all(&dest);
            }
            zip::extract_archive_bytes(&bytes, &dest).map_err(|e| e.to_string())?;
            let source_kind = if is_crx { ExtensionSource::Crx } else { ExtensionSource::Zip };
            (id, dir_name, source_kind, dest)
        };

        let manifest_raw = fs::read_to_string(dest_dir.join("manifest.json")).map_err(|e| {
            let _ = fs::remove_dir_all(&dest_dir);
            format!("missing manifest.json after extraction: {e}")
        })?;
        let manifest = Manifest::parse(&manifest_raw).inspect_err(|_| {
            let _ = fs::remove_dir_all(&dest_dir);
        })?;

        let entry = entry_for(&manifest, dir_name, source_kind);
        self.extensions.retain(|e| e.id != id);
        self.extensions.push(entry.clone());
        self.manifests.insert(id.clone(), manifest);
        self.cache_toolbar_icon(extensions_dir, &id);
        Ok(entry)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let Some(ext) = self.get_mut(id) else { return false };
        ext.enabled = enabled;
        if !enabled {
            self.manifests.remove(id);
            self.manifests.shrink_to_fit();
        }
        true
    }

    /// Ensure an enabled extension's manifest is loaded in memory after toggling it back on.
    pub fn ensure_manifest_loaded(&mut self, extensions_dir: &Path, id: &str) {
        if self.manifests.contains_key(id) {
            return;
        }
        let Some(dir_name) = self.get(id).filter(|e| e.enabled).map(|e| e.dir_name.clone()) else {
            return;
        };
        let path = extensions_dir.join(dir_name).join("manifest.json");
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(manifest) = Manifest::parse(&raw)
        {
            self.manifests.insert(id.to_string(), manifest);
            self.cache_toolbar_icon(extensions_dir, id);
        }
    }

    pub fn remove(&mut self, id: &str, extensions_dir: &Path) -> bool {
        let Some(pos) = self.extensions.iter().position(|e| e.id == id) else {
            return false;
        };
        let removed = self.extensions.remove(pos);
        self.toolbar_icons.remove(id);
        self.manifests.remove(id);
        let dir = extensions_dir.join(&removed.dir_name);
        if dir.starts_with(extensions_dir) && dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        true
    }

    /// Read a resource file belonging to `id` safely (blocks path traversal).
    pub fn read_resource(&self, extensions_dir: &Path, id: &str, rel_path: &str) -> Option<(Vec<u8>, &'static str)> {
        if !is_valid_id(id) {
            return None;
        }
        let ext = self.get(id)?;
        let clean = zip::sanitize_entry_path(rel_path.trim_start_matches('/')).ok()?;
        let base = extensions_dir.join(&ext.dir_name);
        let full = base.join(&clean);
        let canon_base = fs::canonicalize(&base).ok()?;
        let canon_full = fs::canonicalize(&full).ok()?;
        if !canon_full.starts_with(&canon_base) || !canon_full.is_file() {
            return None;
        }
        let meta = fs::metadata(&canon_full).ok()?;
        if meta.len() > zip::MAX_FILE_BYTES as u64 {
            return None;
        }
        let bytes = fs::read(&canon_full).ok()?;
        Some((bytes, mime_for_path(&clean)))
    }

    /// Load persisted `chrome.storage` JSON for one extension.
    pub fn read_storage(&self, extensions_dir: &Path, id: &str) -> serde_json::Value {
        if !is_valid_id(id) {
            return serde_json::json!({});
        }
        let path = storage_file(extensions_dir, id);
        if !path.exists() {
            return serde_json::json!({});
        }
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({}))
    }

    /// Persist `chrome.storage` area JSON for one extension with a size cap.
    pub fn write_storage_area(
        &self,
        extensions_dir: &Path,
        id: &str,
        area: &str,
        data: serde_json::Value,
    ) -> Result<(), String> {
        if !is_valid_id(id) || !matches!(area, "local" | "sync") {
            return Err("invalid extension storage target".to_string());
        }
        if self.get(id).is_none() {
            return Err("extension not found".to_string());
        }
        let mut root = self.read_storage(extensions_dir, id);
        if !root.is_object() {
            root = serde_json::json!({});
        }
        if let Some(obj) = root.as_object_mut() {
            obj.insert(area.to_string(), data);
        }
        let encoded = serde_json::to_vec(&root).map_err(|e| e.to_string())?;
        if encoded.len() > MAX_STORAGE_BYTES {
            return Err("extension storage quota exceeded (5 MB)".to_string());
        }
        let path = storage_file(extensions_dir, id);
        crate::config::save_json(&path, &root).map_err(|e| e.to_string())
    }

    /// Collect all AdBlock-formatted rules compiled from enabled MV3 DNR rule sets.
    pub fn collect_dnr_rules(&self, extensions_dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        for ext in self.extensions.iter().filter(|e| e.enabled) {
            let Some(manifest) = self.manifests.get(&ext.id) else { continue };
            let Some(dnr_cfg) = manifest.declarative_net_request.as_ref() else { continue };
            for res in dnr_cfg.rule_resources.iter().filter(|r| r.enabled) {
                let Ok(clean) = zip::sanitize_entry_path(res.path.trim_start_matches('/')) else {
                    continue;
                };
                let full = extensions_dir.join(&ext.dir_name).join(clean);
                if let Ok(raw) = fs::read_to_string(full) {
                    out.extend(dnr::compile_dnr_json(&raw));
                }
            }
        }
        out
    }

    /// Build isolated JS/CSS injection scripts for all enabled extensions matching `url`.
    ///
    /// Returns empty strings (0 bytes injected) when no extension matches.
    pub fn build_content_scripts(&self, extensions_dir: &Path, url: &str) -> InjectionBundle {
        let mut bundle = InjectionBundle::default();
        if !self.has_enabled() || crate::protocol::is_internal(url) {
            return bundle;
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return bundle;
        }

        // Installed scripts must not change what the Web Store presents for review.
        if url::Url::parse(url).is_ok_and(|u| u.host_str() == Some("chromewebstore.google.com")) {
            return bundle;
        }
        for ext in self.extensions.iter().filter(|e| e.enabled) {
            let Some(manifest) = self.manifests.get(&ext.id) else { continue };
            let matching: Vec<&ContentScript> = manifest
                .content_scripts
                .iter()
                .filter(|cs| manifest::content_script_matches(cs, url))
                .collect();
            if matching.is_empty() {
                continue;
            }

            let ext_dir = extensions_dir.join(&ext.dir_name);
            let base_url = format!("{PROTOCOL_SCHEME}://ext/");
            // Initialize the API once per frame scope. Repeating the manifest and up to
            // 5 MiB of storage for every matching entry can dwarf the scripts themselves.
            let mut initialized = [false; 2];
            let mut setup = None;
            // The per-page limit spans all matching entries, including subframe scripts.
            let (mut css_left, mut js_left) = (MAX_SCRIPT_BYTES, MAX_SCRIPT_BYTES);
            for cs in matching {
                let css_buf = content_files(&ext_dir, &cs.css, &mut css_left, "\n");
                let js_buf = content_files(&ext_dir, &cs.js, &mut js_left, "\n;\n");

                if css_buf.is_empty() && js_buf.is_empty() {
                    continue;
                }

                let output = if cs.all_frames { &mut bundle.all_frames } else { &mut bundle.main_frame };
                if !css_buf.is_empty() {
                    output.push_str(&style(&format!("ext-{}", ext.id), &css_buf, true));
                    output.push_str(";\n");
                }
                if js_buf.is_empty() {
                    continue;
                }
                let started = &mut initialized[usize::from(cs.all_frames)];
                if !*started {
                    let prelude = setup.get_or_insert_with(|| {
                        let storage = self.read_storage(extensions_dir, &ext.id);
                        let manifest = serde_json::to_string(manifest).unwrap_or_else(|_| "{}".to_string());
                        format!(
                            "(function(){{\n\
                            const __make = {POLYFILL_JS};\n\
                            const __bridge = {{\n\
                              baseUrl: {base},\n\
                              send: function(){{ return Promise.resolve(undefined); }},\n\
                              persistStorage: function(){{}},\n\
                            }};\n\
                            const chrome = __make({id}, {manifest}, {storage}, {{}}, __bridge);\n\
                            const browser = chrome;\n",
                            base = js_string(&base_url),
                            id = js_string(&ext.id),
                        )
                    });
                    output.push_str(prelude);
                    *started = true;
                }
                // Keep each entry's declarations local and include its source only once.
                output.push_str("(function(){\n");
                if cs.run_at != RunAt::DocumentStart {
                    output.push_str("const run = function(){\n");
                }
                output.push_str(&js_buf);
                match cs.run_at {
                    RunAt::DocumentStart => {}
                    RunAt::DocumentEnd => output.push_str(
                        "\n};\nif (document.readyState === 'loading') \
                        document.addEventListener('DOMContentLoaded', run, { once: true }); else run();"
                    ),
                    RunAt::DocumentIdle => output.push_str(
                        "\n};\nif (document.readyState === 'complete') run(); \
                        else window.addEventListener('load', run, { once: true });"
                    ),
                }
                output.push_str("\n})();\n");
            }
            for (started, output) in initialized.into_iter().zip([&mut bundle.main_frame, &mut bundle.all_frames]) {
                if started {
                    output.push_str("})();\n");
                }
            }
        }
        bundle
    }
}

/// Read whole files only. A large file should not allocate its full size on the UI thread.
fn content_files(dir: &Path, names: &[String], remaining: &mut usize, separator: &str) -> String {
    let mut out = String::new();
    for name in names {
        if *remaining == 0 {
            break;
        }
        let Ok(path) = zip::sanitize_entry_path(name.trim_start_matches('/')) else { continue };
        let Ok(file) = fs::File::open(dir.join(path)) else { continue };
        let start = out.len();
        match file.take(*remaining as u64 + 1).read_to_string(&mut out) {
            Ok(n) if n <= *remaining => {
                *remaining -= n;
                out.push_str(separator);
            }
            Ok(_) => {
                out.truncate(start);
                break;
            }
            Err(_) => out.truncate(start),
        }
    }
    out
}

fn storage_file(extensions_dir: &Path, id: &str) -> PathBuf {
    extensions_dir.join(format!("{id}.storage.json"))
}

pub fn ext_resource_url(id: &str, rel_path: &str) -> String {
    let clean = rel_path.trim_start_matches('/');
    format!("{PROTOCOL_SCHEME}://ext/{id}/{clean}")
}

fn copy_dir_safe(
    src: &Path,
    dst: &Path,
    depth: usize,
    total_bytes: &mut u64,
    total_files: &mut usize,
) -> io::Result<()> {
    if depth > 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "directory nesting too deep"));
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_safe(&entry.path(), &target, depth + 1, total_bytes, total_files)?;
        } else if meta.is_file() {
            if meta.len() > zip::MAX_FILE_BYTES as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "extension file exceeds size limit"));
            }
            *total_files += 1;
            *total_bytes = total_bytes
                .checked_add(meta.len())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "extension size overflow"))?;
            if *total_files > zip::MAX_ENTRIES || *total_bytes > zip::MAX_TOTAL_BYTES as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unpacked extension exceeds safety limit"));
            }
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn mime_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_chrome_style_ids() {
        let id = derive_id(b"my-extension");
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        assert_eq!(id, derive_id(b"my-extension"));
    }

    #[test]
    fn toolbar_actions_follow_the_installed_manifest_and_enabled_state() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("addon");
        let root = tmp.path().join("installed");
        let config = tmp.path().join("extensions.json");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("manifest.json"), r#"{
            "manifest_version": 2, "name": "Controls", "version": "1",
            "browser_action": {"default_popup": "menu.html", "default_icon": {"16": "icon.png"}}
        }"#).unwrap();
        fs::write(src.join("icon.png"), b"icon").unwrap();
        fs::write(src.join("menu.html"), b"menu").unwrap();
        let mut store = ExtensionStore::default();
        let ext = store.install_from_path(&src, &root).unwrap();
        store.save(&config).unwrap();
        let mut store = ExtensionStore::load_lazy(&config, &root);
        assert_eq!(store.chrome_badges()[0].icon_url.as_deref(), Some("data:image/png;base64,aWNvbg=="));
        let path = store.get(&ext.id).unwrap().popup_path.as_deref().unwrap();
        assert_eq!(store.read_resource(&root, &ext.id, path).unwrap().0, b"menu");
        assert!(store.read_resource(&root, &ext.id, "../extensions.json").is_none());
        store.set_enabled(&ext.id, false);
        assert!(store.chrome_badges().is_empty());
        store.set_enabled(&ext.id, true);
        store.ensure_manifest_loaded(&root, &ext.id);
        assert_eq!(store.chrome_badges()[0].id, ext.id);
    }

    #[test]
    fn installs_unpacked_extension_and_builds_scripts() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("myext");
        let ext_dir = tmp.path().join("installed");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("manifest.json"),
            r#"{
                "manifest_version": 3,
                "name": "Dark Helper",
                "version": "0.1.0",
                "description": "Adds custom style",
                "content_scripts": [{
                    "matches": ["https://*.example.com/*"],
                    "js": ["cs.js"],
                    "css": ["cs.css"],
                    "run_at": "document_start"
                }]
            }"#,
        )
        .unwrap();
        fs::write(src.join("cs.css"), "body { outline: 1px solid red; }").unwrap();
        fs::write(src.join("cs.js"), "chrome.storage.local.set({ ok: true });").unwrap();

        let mut store = ExtensionStore::default();
        let ext = store.install_from_path(&src, &ext_dir).unwrap();
        assert_eq!(ext.name, "Dark Helper");
        assert!(store.has_enabled());

        let bundle = store.build_content_scripts(&ext_dir, "https://www.example.com/hello");
        assert!(!bundle.main_frame.is_empty());
        assert!(bundle.main_frame.contains("chrome.storage.local.set"));
        assert!(store.build_content_scripts(&ext_dir, "https://other.org/").is_empty());

        store.set_enabled(&ext.id, false);
        assert!(store.build_content_scripts(&ext_dir, "https://www.example.com/hello").is_empty());

        assert!(store.remove(&ext.id, &ext_dir));
        assert!(store.is_empty());
    }
}
