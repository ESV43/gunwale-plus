//! Translates Chrome MV3 `declarativeNetRequest` JSON rule lists into
//! AdBlock-syntax filter rules executed natively by Gunwale's `adblock` engine
//! (and compiled to WebKit `UserContentFilter` on Linux/macOS).

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnrRule {
    #[serde(default)]
    action: DnrAction,
    #[serde(default)]
    condition: DnrCondition,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnrAction {
    #[serde(rename = "type", default)]
    kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnrCondition {
    url_filter: Option<String>,
    regex_filter: Option<String>,
    #[serde(default)]
    resource_types: Vec<String>,
    #[serde(default)]
    initiator_domains: Vec<String>,
    #[serde(default)]
    excluded_initiator_domains: Vec<String>,
    #[serde(default)]
    request_domains: Vec<String>,
    #[serde(default)]
    excluded_request_domains: Vec<String>,
    domain_type: Option<String>,
    is_url_filter_case_sensitive: Option<bool>,
}

/// Convert a DNR JSON rules file into AdBlock filter lines.
///
/// Supports `block` and `allow` / `allowAllRequests` rules. Unsupported action
/// types (e.g. `modifyHeaders`, `redirect`) are safely skipped.
pub fn compile_dnr_json(json: &str) -> Vec<String> {
    let Ok(rules) = serde_json::from_str::<Vec<DnrRule>>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for rule in rules {
        if let Some(line) = rule_to_filter(&rule) {
            out.push(line);
        }
    }
    out
}

fn rule_to_filter(rule: &DnrRule) -> Option<String> {
    let is_allow = match rule.action.kind.as_str() {
        "block" => false,
        "allow" | "allowAllRequests" => true,
        _ => return None,
    };

    let base = if let Some(filter) = rule.condition.url_filter.as_deref().filter(|s| !s.is_empty()) {
        filter.to_string()
    } else if let Some(re) = rule.condition.regex_filter.as_deref().filter(|s| !s.is_empty()) {
        format!("/{re}/")
    } else if !rule.condition.request_domains.is_empty() {
        format!("||{}^", rule.condition.request_domains[0])
    } else {
        return None;
    };

    let mut options: Vec<String> = Vec::new();

    if rule.condition.is_url_filter_case_sensitive == Some(true) {
        options.push("match-case".to_string());
    }

    match rule.condition.domain_type.as_deref() {
        Some("thirdParty") => options.push("third-party".to_string()),
        Some("firstParty") => options.push("~third-party".to_string()),
        _ => {}
    }

    for rt in &rule.condition.resource_types {
        if let Some(mapped) = map_resource_type(rt) {
            options.push(mapped.to_string());
        }
    }

    let mut domains: Vec<String> = Vec::new();
    for d in &rule.condition.initiator_domains {
        if !d.is_empty() {
            domains.push(d.to_ascii_lowercase());
        }
    }
    for d in &rule.condition.excluded_initiator_domains {
        if !d.is_empty() {
            domains.push(format!("~{}", d.to_ascii_lowercase()));
        }
    }
    for d in &rule.condition.excluded_request_domains {
        if !d.is_empty() {
            domains.push(format!("~{}", d.to_ascii_lowercase()));
        }
    }
    if !domains.is_empty() {
        options.push(format!("domain={}", domains.join("|")));
    }

    let prefix = if is_allow { "@@" } else { "" };
    if options.is_empty() {
        Some(format!("{prefix}{base}"))
    } else {
        Some(format!("{prefix}{base}${}", options.join(",")))
    }
}

fn map_resource_type(rt: &str) -> Option<&'static str> {
    Some(match rt {
        "main_frame" => "document",
        "sub_frame" => "subdocument",
        "stylesheet" => "stylesheet",
        "script" => "script",
        "image" => "image",
        "font" => "font",
        "xmlhttprequest" => "xmlhttprequest",
        "media" => "media",
        "websocket" => "websocket",
        "ping" => "ping",
        "object" => "object",
        "other" => "other",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_block_and_allow_rules() {
        let json = r#"[
            {
                "id": 1,
                "action": { "type": "block" },
                "condition": {
                    "urlFilter": "||ads.example.com^",
                    "resourceTypes": ["script", "xmlhttprequest"],
                    "domainType": "thirdParty",
                    "excludedInitiatorDomains": ["trusted.example"]
                }
            },
            {
                "id": 2,
                "action": { "type": "allow" },
                "condition": { "urlFilter": "||cdn.example.com/ok.js" }
            },
            {
                "id": 3,
                "action": { "type": "modifyHeaders" },
                "condition": { "urlFilter": "||example.com" }
            }
        ]"#;
        let rules = compile_dnr_json(json);
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0],
            "||ads.example.com^$third-party,script,xmlhttprequest,domain=~trusted.example"
        );
        assert_eq!(rules[1], "@@||cdn.example.com/ok.js");
    }
}
