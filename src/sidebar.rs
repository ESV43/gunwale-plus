//! Vivaldi / Floorp-style Sidebar & Web Panels configuration model.
//!
//! Pure data model with zero `wry` dependency so all validation and layout
//! math stay unit-testable. Hidden Web Panels sleep to keep memory minimal.

use serde::{Deserialize, Serialize};

use crate::navigation;

/// Maximum pinned Web Panels allowed in the sidebar rail.
pub const MAX_WEB_PANELS: usize = 20;
/// Clamped sidebar panel width bounds (logical pixels).
pub const MIN_PANEL_WIDTH: u32 = 240;
pub const MAX_PANEL_WIDTH: u32 = 640;
pub const DEFAULT_PANEL_WIDTH: u32 = 320;
/// Slim vertical icon rail width (logical pixels).
pub const RAIL_WIDTH: u32 = 44;
/// Default idle timeout before hidden Web Panels sleep (5 minutes).
pub const DEFAULT_PANEL_SLEEP_SECS: u64 = 300;
/// Mobile User-Agent used when a Web Panel toggles mobile view (Vivaldi/Floorp style).
pub const MOBILE_USER_AGENT: &str =
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";

/// Display behavior of the sidebar panel when opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum SidebarMode {
    /// Side-by-side: insets the main web page cleanly.
    #[default]
    Docked,
    /// Floats over the main page using Gunwale's drawer clipping/shadow (zero page reflow).
    Floating,
}

/// Built-in sidebar panel identifiers.
pub const BUILTIN_PANELS: [&str; 6] = [
    "tabs",
    "bookmarks",
    "history",
    "downloads",
    "notes",
    "extensions",
];

/// A user-pinned Web Panel (e.g. WhatsApp, Discord, Slack, Spotify, ChatGPT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct WebPanel {
    pub id: String,
    pub title: String,
    pub url: String,
    /// Use mobile User-Agent so compact chat/social sites fit cleanly in the narrow panel.
    pub mobile_ua: bool,
    pub muted: bool,
    pub pinned: bool,
}

/// Sidebar & Panel Rail preferences persisted inside `Config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SidebarPrefs {
    /// Currently selected panel ID (`"tabs"`, `"bookmarks"`, `"history"`, `"downloads"`,
    /// `"notes"`, `"extensions"`, or `"web:<panel_id>"`). Empty string = panel collapsed.
    pub active_panel: String,
    pub mode: SidebarMode,
    pub panel_width: u32,
    pub show_rail: bool,
    /// Seconds before an inactive Web Panel destroys its WebView (0 = never sleep).
    pub auto_sleep_secs: u64,
    pub web_panels: Vec<WebPanel>,
    /// Built-in panel IDs hidden by the user from the icon rail.
    pub hidden_panels: Vec<String>,
}

impl Default for SidebarPrefs {
    fn default() -> Self {
        Self {
            active_panel: "tabs".to_string(),
            mode: SidebarMode::Docked,
            panel_width: DEFAULT_PANEL_WIDTH,
            show_rail: true,
            auto_sleep_secs: DEFAULT_PANEL_SLEEP_SECS,
            web_panels: Vec::new(),
            hidden_panels: Vec::new(),
        }
    }
}

impl SidebarPrefs {
    pub fn sanitize(&mut self) {
        self.panel_width = self.panel_width.clamp(MIN_PANEL_WIDTH, MAX_PANEL_WIDTH);
        self.auto_sleep_secs = self.auto_sleep_secs.min(86_400);
        self.hidden_panels.retain(|id| id != "tabs" && BUILTIN_PANELS.contains(&id.as_str()));

        let mut seen = Vec::new();
        let mut cleaned = Vec::new();
        for mut wp in std::mem::take(&mut self.web_panels) {
            if cleaned.len() >= MAX_WEB_PANELS {
                break;
            }
            let Some(url) = validate_panel_url(&wp.url) else {
                continue;
            };
            wp.url = url;
            wp.title = wp.title.trim().chars().take(48).collect();
            if wp.title.is_empty() {
                wp.title = wp.url.clone();
            }
            wp.id = wp.id.trim().to_ascii_lowercase();
            if wp.id.is_empty() || seen.contains(&wp.id) {
                wp.id = format!("wp-{}", cleaned.len() + 1);
            }
            seen.push(wp.id.clone());
            cleaned.push(wp);
        }
        self.web_panels = cleaned;

        let valid_active = self.active_panel.is_empty()
            || BUILTIN_PANELS.contains(&self.active_panel.as_str())
            || self
                .active_panel
                .strip_prefix("web:")
                .is_some_and(|id| self.web_panels.iter().any(|p| p.id == id));
        if !valid_active {
            self.active_panel = "tabs".to_string();
        }
    }

    pub fn add_web_panel(&mut self, title: &str, raw_url: &str, mobile_ua: bool) -> Result<WebPanel, &'static str> {
        if self.web_panels.len() >= MAX_WEB_PANELS {
            return Err("maximum number of web panels reached");
        }
        let Some(url) = validate_panel_url(raw_url) else {
            return Err("only http:// and https:// URLs are allowed in web panels");
        };
        let mut n = 1usize;
        let id = loop {
            let candidate = format!("wp-{n}");
            if !self.web_panels.iter().any(|p| p.id == candidate) {
                break candidate;
            }
            n += 1;
        };
        let panel = WebPanel {
            id,
            title: {
                let t: String = title.trim().chars().take(48).collect();
                if t.is_empty() { url.clone() } else { t }
            },
            url,
            mobile_ua,
            muted: false,
            pinned: true,
        };
        self.web_panels.push(panel.clone());
        Ok(panel)
    }

    pub fn remove_web_panel(&mut self, id: &str) -> bool {
        let before = self.web_panels.len();
        self.web_panels.retain(|p| p.id != id);
        if self.active_panel.strip_prefix("web:") == Some(id) {
            self.active_panel = "tabs".to_string();
        }
        self.web_panels.len() < before
    }

    pub fn web_panel(&self, id: &str) -> Option<&WebPanel> {
        self.web_panels.iter().find(|p| p.id == id)
    }

    pub fn web_panel_mut(&mut self, id: &str) -> Option<&mut WebPanel> {
        self.web_panels.iter_mut().find(|p| p.id == id)
    }

    /// Logical width reserved for the sidebar (rail + docked panel).
    pub fn docked_width(&self) -> u32 {
        if !self.show_rail {
            return 0;
        }
        if self.active_panel.is_empty() || self.mode == SidebarMode::Floating {
            RAIL_WIDTH
        } else {
            RAIL_WIDTH + self.panel_width
        }
    }
}

/// Only allow `http://` and `https://` web panel addresses.
pub fn validate_panel_url(raw: &str) -> Option<String> {
    let url = navigation::normalize_url(raw)?;
    (url.starts_with("http://") || url.starts_with("https://")).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manages_web_panels_and_width_math() {
        let mut prefs = SidebarPrefs::default();
        assert_eq!(prefs.docked_width(), RAIL_WIDTH + DEFAULT_PANEL_WIDTH);

        prefs.mode = SidebarMode::Floating;
        assert_eq!(prefs.docked_width(), RAIL_WIDTH);

        let p = prefs.add_web_panel("Chat", "https://example.com", true).unwrap();
        assert!(p.mobile_ua);
        assert!(prefs.add_web_panel("Bad", "javascript:alert(1)", false).is_err());

        prefs.active_panel = format!("web:{}", p.id);
        assert!(prefs.remove_web_panel(&p.id));
        assert_eq!(prefs.active_panel, "tabs");
    }
}
