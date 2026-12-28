//! Handlers for the pure-Rust Chrome Addons engine, Container Workspaces,
//! and Vivaldi / Floorp-style Sidebar & Web Panels.

use std::path::PathBuf;

use serde_json::json;

use super::Browser;
use crate::config::LayoutMode;
use crate::containers::{self, Container, DEFAULT_CONTAINER_ID};
use crate::ipc::{Capability, PageName};
use crate::platform;
use crate::protocol::InternalPage;
use crate::sidebar::SidebarMode;
use crate::tabs::{TabGroupColor, TabId};

impl Browser {
    // ------------------------------------------------------------------
    // Pure-Rust Chrome Addons / WebExtensions
    // ------------------------------------------------------------------

    pub(super) fn send_extensions_list(&self, tab: Option<TabId>, cap: Capability) {
        let list = self.extensions.summaries();
        let payload = json!({
            "type": "extensionsList",
            "extensions": list,
            "isPrivate": self.is_private(),
        });
        if let Some(id) = tab {
            self.send_to_page(id, cap, &payload);
        }
    }

    pub(super) fn install_extension(
        &mut self,
        tab: Option<TabId>,
        cap: Capability,
        path: Option<String>,
        unpacked: bool,
    ) {
        if self.is_private() {
            return;
        }
        let chosen = match path.filter(|p| !p.trim().is_empty()) {
            Some(p) => Some(PathBuf::from(p)),
            None if unpacked => self.views.pick_folder(None),
            None => None,
        };
        let Some(source_path) = chosen else {
            return;
        };
        let ext_dir = self.paths.extensions_dir();
        let cfg_file = self.paths.extensions_file();
        match self.extensions.install_from_path(&source_path, &ext_dir) {
            Ok(ext) => {
                if let Err(e) = self.extensions.save(&cfg_file) {
                    tracing::error!("could not persist extensions.json: {e}");
                }
                self.chrome_dirty = true;
                if let Some(id) = tab {
                    self.send_to_page(
                        id,
                        cap,
                        &json!({
                            "type": "extensionResult",
                            "ok": true,
                            "extension": ext,
                            "extensions": self.extensions.summaries(),
                        }),
                    );
                }
            }
            Err(err) => {
                tracing::warn!("extension install failed: {err}");
                if let Some(id) = tab {
                    self.send_to_page(
                        id,
                        cap,
                        &json!({
                            "type": "extensionResult",
                            "ok": false,
                            "error": err,
                            "extensions": self.extensions.summaries(),
                        }),
                    );
                }
            }
        }
    }

    pub(super) fn toggle_extension(&mut self, tab: Option<TabId>, cap: Capability, ext_id: &str, enabled: bool) {
        if self.is_private() {
            return;
        }
        if self.extensions.set_enabled(ext_id, enabled) {
            if enabled {
                self.extensions.ensure_manifest_loaded(&self.paths.extensions_dir(), ext_id);
            }
            if let Err(e) = self.extensions.save(&self.paths.extensions_file()) {
                tracing::error!("could not persist extensions.json: {e}");
            }
            self.chrome_dirty = true;
        }
        if let Some(id) = tab {
            self.send_extensions_list(Some(id), cap);
        }
    }

    pub(super) fn remove_extension(&mut self, tab: Option<TabId>, cap: Capability, ext_id: &str) {
        if self.is_private() {
            return;
        }
        if self.extensions.remove(ext_id, &self.paths.extensions_dir()) {
            if let Err(e) = self.extensions.save(&self.paths.extensions_file()) {
                tracing::error!("could not persist extensions.json: {e}");
            }
            self.chrome_dirty = true;
        }
        if let Some(id) = tab {
            self.send_extensions_list(Some(id), cap);
        }
    }

    // ------------------------------------------------------------------
    // Container Workspaces
    // ------------------------------------------------------------------

    pub(super) fn send_containers_list(&self, tab: Option<TabId>, cap: Capability) {
        let payload = json!({
            "type": "containersList",
            "containers": self.containers.containers,
            "rules": self.containers.rules,
            "activeContainer": self.config.active_container,
        });
        if let Some(id) = tab {
            self.send_to_page(id, cap, &payload);
        }
    }

    pub(super) fn save_container(&mut self, id: String, name: String, color: TabGroupColor, icon: String) {
        if self.is_private() {
            return;
        }
        let item = Container { id, name, color, icon };
        match self.containers.upsert(item) {
            Ok(_) => {
                if let Err(e) = self.containers.save(&self.paths.containers_file()) {
                    tracing::error!("could not persist containers.json: {e}");
                }
                self.chrome_dirty = true;
            }
            Err(err) => tracing::warn!("container save refused: {err}"),
        }
    }

    pub(super) fn remove_container(&mut self, id: &str) {
        if self.is_private() || id == DEFAULT_CONTAINER_ID {
            return;
        }
        if self.containers.remove(id) {
            // Reassign any tabs in the removed container back to default.
            let affected: Vec<TabId> = self
                .tabs
                .tabs()
                .iter()
                .filter(|t| t.container_id == id)
                .map(|t| t.id)
                .collect();
            for tab_id in affected {
                self.tabs.set_tab_container(tab_id, DEFAULT_CONTAINER_ID);
            }
            if self.config.active_container == id {
                self.config.active_container = DEFAULT_CONTAINER_ID.to_string();
                self.save_config();
            }
            if let Err(e) = self.containers.save(&self.paths.containers_file()) {
                tracing::error!("could not persist containers.json: {e}");
            }
            // Drop any idle container engine context before deleting its folder on disk.
            self.views.release_container(id);
            let _ = containers::clear_container_data(&self.paths.data_dir, id);
            self.session_dirty = true;
            self.chrome_dirty = true;
        }
    }

    pub(super) fn clear_container_data(&mut self, id: &str) {
        if self.is_private() || id == DEFAULT_CONTAINER_ID {
            return;
        }
        // Release its WebContext first so Windows/SQLite file locks do not block cleanup.
        self.views.release_container(id);
        if let Err(e) = containers::clear_container_data(&self.paths.data_dir, id) {
            tracing::warn!("could not clear container data for {id}: {e}");
        }
    }

    pub(super) fn set_container_rule(&mut self, pattern: &str, container_id: &str) {
        if self.is_private() {
            return;
        }
        if self.containers.set_rule(pattern, container_id)
            && let Err(e) = self.containers.save(&self.paths.containers_file())
        {
            tracing::error!("could not persist containers.json: {e}");
        }
    }

    pub(super) fn remove_container_rule(&mut self, pattern: &str) {
        if self.is_private() {
            return;
        }
        if self.containers.remove_rule(pattern)
            && let Err(e) = self.containers.save(&self.paths.containers_file())
        {
            tracing::error!("could not persist containers.json: {e}");
        }
    }

    pub(super) fn switch_container(&mut self, container_id: &str) {
        if self.containers.get(container_id).is_none() {
            return;
        }
        self.config.active_container = container_id.to_string();
        if !self.is_private() {
            self.save_config();
        }
        self.chrome_dirty = true;
    }

    pub(super) fn reopen_tab_in_container(&mut self, tab_id: TabId, container_id: &str) {
        if self.containers.get(container_id).is_none() {
            return;
        }
        let Some(url) = self.tabs.get(tab_id).map(|t| t.url.clone()) else {
            return;
        };
        // Internal browser pages always run in the main shared context.
        if crate::protocol::is_internal(&url) {
            return;
        }
        if !self.tabs.set_tab_container(tab_id, container_id) {
            return;
        }
        // Recreate the tab's webview inside the target container's isolated WebContext.
        // `destroy_tab_view` automatically releases the old container's engine process if idle.
        self.views.destroy_tab_view(tab_id);
        self.session_dirty = true;
        self.chrome_dirty = true;
        if self.tabs.active_id() == Some(tab_id) {
            self.navigate(Some(tab_id), &url);
        }
    }

    // ------------------------------------------------------------------
    // Vivaldi / Floorp-style Sidebar & Web Panels
    // ------------------------------------------------------------------

    pub(super) fn sidebar_set_panel(&mut self, panel: String) {
        let valid = panel.is_empty()
            || crate::sidebar::BUILTIN_PANELS.contains(&panel.as_str())
            || panel
                .strip_prefix("web:")
                .is_some_and(|id| self.config.sidebar.web_panel(id).is_some());
        if !valid {
            return;
        }
        if panel == "extensions" && !self.config.appearance.layout.is_sidebar() {
            self.open_internal(InternalPage::from_host("extensions").unwrap_or(InternalPage::Extensions));
            return;
        }
        self.config.sidebar.active_panel = panel;
        if !self.config.appearance.layout.is_sidebar() {
            self.config.appearance.layout = LayoutMode::SidebarLeft;
        }
        if !self.is_private() {
            self.save_config();
        }
        self.relayout();
        self.chrome_dirty = true;
    }

    pub(super) fn sidebar_set_mode(&mut self, mode: SidebarMode) {
        self.config.sidebar.mode = mode;
        if !self.is_private() {
            self.save_config();
        }
        self.relayout();
        self.chrome_dirty = true;
    }

    pub(super) fn sidebar_set_panel_width(&mut self, width: u32) {
        self.config.sidebar.panel_width = width.clamp(
            crate::sidebar::MIN_PANEL_WIDTH,
            crate::sidebar::MAX_PANEL_WIDTH,
        );
        if !self.is_private() {
            self.save_config();
        }
        self.relayout();
        self.chrome_dirty = true;
    }

    pub(super) fn web_panel_add(&mut self, title: &str, url: &str, mobile_ua: bool) {
        if self.is_private() {
            return;
        }
        match self.config.sidebar.add_web_panel(title, url, mobile_ua) {
            Ok(panel) => {
                self.config.sidebar.active_panel = format!("web:{}", panel.id);
                self.save_config();
                self.chrome_dirty = true;
            }
            Err(err) => tracing::warn!("web panel add refused: {err}"),
        }
    }

    pub(super) fn web_panel_remove(&mut self, id: &str) {
        if self.is_private() {
            return;
        }
        if self.config.sidebar.remove_web_panel(id) {
            self.save_config();
            self.chrome_dirty = true;
        }
    }

    pub(super) fn web_panel_toggle_mobile(&mut self, id: &str) {
        if self.is_private() {
            return;
        }
        if let Some(panel) = self.config.sidebar.web_panel_mut(id) {
            panel.mobile_ua = !panel.mobile_ua;
            self.save_config();
            self.chrome_dirty = true;
        }
    }

    /// Unused helper guard so `PageName::Extensions` and `platform` stay referenced cleanly.
    #[allow(dead_code)]
    pub(super) fn open_extensions_page(&mut self) {
        let _ = platform::CONTENT_BLOCKING;
        self.open_internal(PageName::Extensions.page());
    }
}
