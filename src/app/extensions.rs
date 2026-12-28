//! Handlers for the pure-Rust Chrome Addons engine.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;

use super::Browser;
use crate::extensions::webstore::{self, Package};
use crate::ipc::Capability;
use crate::protocol::InternalPage;
use crate::tabs::TabId;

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
}


pub(super) struct Review {
    pub tab: TabId,
    id: String,
    result: Option<Result<Arc<Package>, String>>,
}

impl Review {
    pub fn payload(&self) -> serde_json::Value {
        match &self.result {
            None => json!({"id": self.id, "loading": true}),
            Some(Err(error)) => json!({"id": self.id, "error": error}),
            Some(Ok(package)) => json!({"id": self.id, "entry": package.entry}),
        }
    }
}

impl Browser {
    pub(super) fn review_store(&mut self, source: Option<TabId>) {
        let Some(tab) = source.filter(|t| Some(*t) == self.tabs.active_id()) else { return };
        if self.is_private() || self.views.kind(tab) != Some(crate::webview::ViewKind::Web) { return; }
        // Derive the ID from the live top-level URL. The website supplies no URL, path or package.
        let Some(id) = self.views.view(tab).and_then(|view| view.url().ok())
            .and_then(|url| webstore::listing_id(&url)) else { return };
        self.open_internal(InternalPage::Extensions);
        let Some(tab) = self.tabs.active_id() else { return };
        if self.store_review.as_ref().is_some_and(|r| r.tab == tab && r.result.is_none()) { return; }
        let installed = self.extensions.get(&id).is_some();
        self.store_review = Some(Review {
            tab, id: id.clone(), result: installed.then(|| Err("Already installed".into())),
        });
        self.send_page_state(tab, Capability::Extensions);
        if installed { return; }
        let (window, proxy, root) = (self.window_id(), self.proxy.clone(), self.paths.extensions_dir());
        let requested = id.clone();
        if let Err(e) = std::thread::Builder::new().name("store-download".into()).spawn(move || {
            let result = webstore::fetch(&requested, &root).map(Arc::new);
            let _ = proxy.send_event(super::UserEvent::StoreReady { window, tab, id: requested, result });
        }) {
            self.store_ready(tab, id, Err(e.to_string()));
        }
    }

    pub(super) fn store_ready(&mut self, tab: TabId, id: String, result: Result<Arc<Package>, String>) {
        if let Some(review) = self.store_review.as_mut().filter(|r| r.tab == tab && r.id == id) {
            review.result = Some(result);
            self.send_page_state(tab, Capability::Extensions);
        }
    }

    pub(super) fn decide_store(&mut self, source: Option<TabId>, id: &str, accept: bool) {
        let Some(tab) = source.filter(|t| Some(*t) == self.tabs.active_id()) else { return };
        let Some(review) = self.store_review.take_if(|r| r.tab == tab && r.id == id) else { return };
        self.send_page_state(tab, Capability::Extensions);
        if !accept || self.is_private() { return; }
        let Some(Ok(package)) = review.result else { return };
        let result = package.install(&mut self.extensions, &self.paths.extensions_dir(), &self.paths.extensions_file());
        self.chrome_dirty = true;
        self.send_to_page(tab, Capability::Extensions, &json!({
            "type": "extensionResult", "ok": result.is_ok(), "error": result.err(),
            "extensions": self.extensions.summaries(),
        }));
    }
}
