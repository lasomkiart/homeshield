use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedFormat {
    Hosts,
    Domains,
    Adblock,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Settings {
    #[serde(default = "default_ipv4")]
    pub sinkhole_ipv4: String,
    #[serde(default = "default_ipv6")]
    pub sinkhole_ipv6: String,
    #[serde(default)]
    pub canary_domains: Vec<String>,
}

fn default_ipv4() -> String {
    "0.0.0.0".to_string()
}

fn default_ipv6() -> String {
    "::".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sinkhole_ipv4: default_ipv4(),
            sinkhole_ipv6: default_ipv6(),
            canary_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeedEntry {
    pub name: String,
    pub category: String,
    pub format: FeedFormat,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeedsConfig {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub feeds: Vec<FeedEntry>,
}

pub fn load_feeds_config(path: &Path) -> Result<FeedsConfig, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(path)?;
    let cfg: FeedsConfig = toml::from_str(&content)?;
    Ok(cfg)
}
