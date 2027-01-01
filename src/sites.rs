//! Site manifest model and parsing.
//!
//! Mirrors upstream Sherlock's `sherlock_project/sites.py` and the
//! `resources/data.json` manifest it loads: a JSON object mapping a
//! human-readable site name to its probe configuration, plus an optional
//! `$schema` key that carries no site data.

use indexmap::IndexMap;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;

/// The site manifest bundled with this crate, pinned from upstream Sherlock
/// (see `NOTICE.md`). Upstream fetches the live manifest by default and only
/// uses its bundled copy under `--local`; the same behaviour is planned here,
/// with this embedded copy as the offline fallback.
pub const EMBEDDED_MANIFEST: &str = include_str!("../resources/data.json");

/// Where upstream publishes the live site manifest.
pub const MANIFEST_URL: &str = "https://data.sherlockproject.xyz";

/// Upstream's false-positive exclusions list, honoured unless
/// `--ignore-exclusions` is given.
pub const EXCLUSIONS_URL: &str = "https://raw.githubusercontent.com/sherlock-project/sherlock/refs/heads/exclusions/false_positive_exclusions.txt";

/// How a site signals that a username does *not* exist.
///
/// The manifest schema allows a single value or an array of values; the
/// current upstream manifest uses a single value for every site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorType {
    /// The response body contains one of the site's `errorMsg` strings.
    Message,
    /// The request redirects to the site's `errorUrl`.
    ResponseUrl,
    /// The response status is an error code (see `errorCode`).
    StatusCode,
}

/// HTTP method used to probe a site. Defaults to GET when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RequestMethod {
    Get,
    Post,
    Head,
    Put,
}

/// A manifest field that may be written as one value or an array of values
/// (`errorType`, `errorMsg`, `errorCode`, `tags` in the upstream schema).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    /// All values, whether the manifest wrote one or many.
    pub fn values(&self) -> Vec<&T> {
        match self {
            OneOrMany::One(value) => vec![value],
            OneOrMany::Many(values) => values.iter().collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, OneOrMany::Many(values) if values.is_empty())
    }
}

impl<T: PartialEq> OneOrMany<T> {
    pub fn contains(&self, needle: &T) -> bool {
        self.values().contains(&needle)
    }
}

/// Probe configuration for one site, as written in the manifest.
#[derive(Debug, Clone, Deserialize)]
pub struct Site {
    /// Human-readable site name (the manifest key, filled in after parsing).
    #[serde(skip)]
    pub name: String,
    /// Profile URL template; `{}` is replaced with the username. A few
    /// POST-based sites have no placeholder and carry the username in
    /// `request_payload` instead.
    pub url: String,
    /// Site home page.
    #[serde(rename = "urlMain")]
    pub url_main: String,
    /// URL actually probed when it differs from the profile URL.
    #[serde(rename = "urlProbe", default)]
    pub url_probe: Option<String>,
    /// A username known to be claimed on this site (used by upstream's
    /// manifest validation tests).
    pub username_claimed: String,
    /// Pattern a username must match to be legal on this site. Some upstream
    /// patterns use lookaround, which the `regex` crate cannot compile; the
    /// checker therefore uses `fancy-regex`.
    #[serde(rename = "regexCheck", default)]
    pub regex_check: Option<String>,
    #[serde(rename = "isNSFW", default)]
    pub is_nsfw: bool,
    /// Extra request headers for this site.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// JSON request body template for POST probes; `{}` inside string values
    /// is replaced with the username.
    #[serde(default)]
    pub request_payload: Option<serde_json::Value>,
    #[serde(default)]
    pub request_method: Option<RequestMethod>,
    #[serde(rename = "errorType")]
    pub error_type: OneOrMany<ErrorType>,
    #[serde(rename = "errorMsg", default)]
    pub error_msg: Option<OneOrMany<String>>,
    /// Status code(s) that mean "not claimed" for `status_code` sites when
    /// they differ from the usual HTTP error range.
    #[serde(rename = "errorCode", default)]
    pub error_code: Option<OneOrMany<u16>>,
    #[serde(rename = "errorUrl", default)]
    pub error_url: Option<String>,
    #[serde(default)]
    pub tags: Option<OneOrMany<String>>,
}

impl Site {
    /// Profile URL for `username`.
    pub fn url_for(&self, username: &str) -> String {
        self.url.replace("{}", username)
    }

    /// URL to probe for `username`: `urlProbe` when present, else the
    /// profile URL.
    pub fn probe_url_for(&self, username: &str) -> String {
        match &self.url_probe {
            Some(probe) => probe.replace("{}", username),
            None => self.url_for(username),
        }
    }

    pub fn method(&self) -> RequestMethod {
        self.request_method.unwrap_or(RequestMethod::Get)
    }

    fn validate(&self) -> Result<(), String> {
        if self.url.is_empty() || self.url_main.is_empty() || self.username_claimed.is_empty() {
            return Err("url, urlMain and username_claimed must be non-empty".to_string());
        }
        if self.error_type.is_empty() {
            return Err("errorType must not be empty".to_string());
        }
        // The upstream schema makes errorMsg/errorUrl conditionally required.
        if self.error_type.contains(&ErrorType::Message)
            && self.error_msg.as_ref().is_none_or(|msgs| msgs.is_empty())
        {
            return Err("errorType \"message\" requires a non-empty errorMsg".to_string());
        }
        if self.error_type.contains(&ErrorType::ResponseUrl)
            && self.error_url.as_deref().is_none_or(str::is_empty)
        {
            return Err("errorType \"response_url\" requires a non-empty errorUrl".to_string());
        }
        Ok(())
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name, self.url_main)
    }
}

/// Why a manifest could not be loaded.
#[derive(Debug)]
pub enum ManifestError {
    Json(serde_json::Error),
    Site { name: String, message: String },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Json(error) => write!(f, "problem parsing manifest JSON: {error}"),
            ManifestError::Site { name, message } => {
                write!(f, "invalid manifest entry for '{name}': {message}")
            }
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ManifestError::Json(error) => Some(error),
            ManifestError::Site { .. } => None,
        }
    }
}

impl From<serde_json::Error> for ManifestError {
    fn from(error: serde_json::Error) -> Self {
        ManifestError::Json(error)
    }
}

/// All sites from a manifest, keyed by name. Iteration follows manifest
/// order, as upstream's dict does.
#[derive(Debug, Clone, Default)]
pub struct Manifest {
    sites: IndexMap<String, Site>,
}

impl Manifest {
    /// Parse manifest JSON in upstream `data.json` format. The `$schema`
    /// key, if present, is metadata and is skipped, as upstream does.
    pub fn parse(json: &str) -> Result<Manifest, ManifestError> {
        let mut raw: IndexMap<String, serde_json::Value> = serde_json::from_str(json)?;
        raw.shift_remove("$schema");

        let mut sites = IndexMap::new();
        for (name, value) in raw {
            let mut site: Site =
                serde_json::from_value(value).map_err(|error| ManifestError::Site {
                    name: name.clone(),
                    message: error.to_string(),
                })?;
            site.name = name.clone();
            site.validate().map_err(|message| ManifestError::Site {
                name: name.clone(),
                message,
            })?;
            sites.insert(name, site);
        }
        Ok(Manifest { sites })
    }

    /// The manifest bundled with this crate.
    pub fn embedded() -> Manifest {
        Manifest::parse(EMBEDDED_MANIFEST).expect("embedded manifest is valid; covered by tests")
    }

    pub fn len(&self) -> usize {
        self.sites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&Site> {
        self.sites.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Site> {
        self.sites.values()
    }

    /// Site names sorted case-insensitively, as upstream's
    /// `site_name_list()` returns them.
    pub fn site_name_list(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.sites.keys().map(String::as_str).collect();
        names.sort_by_key(|name| name.to_lowercase());
        names
    }

    /// Drop NSFW sites, except any named in `do_not_remove`
    /// (case-insensitive), mirroring upstream's `remove_nsfw_sites()`.
    pub fn remove_nsfw_sites(&mut self, do_not_remove: &[&str]) {
        let keep: Vec<String> = do_not_remove.iter().map(|s| s.to_lowercase()).collect();
        self.sites
            .retain(|name, site| !site.is_nsfw || keep.contains(&name.to_lowercase()));
    }

    /// Keep only the named sites (case-insensitive, as upstream's `--site`
    /// matching behaves), returning the names that matched nothing.
    pub fn retain_only(&mut self, names: &[&str]) -> Vec<String> {
        let wanted: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
        self.sites
            .retain(|name, _| wanted.contains(&name.to_lowercase()));
        names
            .iter()
            .filter(|name| {
                !self
                    .sites
                    .keys()
                    .any(|kept| kept.eq_ignore_ascii_case(name))
            })
            .map(|name| name.to_string())
            .collect()
    }

    /// The subset of sites named in `names` (case-insensitive), in the
    /// order requested, plus the names that matched nothing. Mirrors
    /// upstream's `--site` pruning, which builds its site dict in
    /// requested order and reports unsupported names.
    pub fn subset(&self, names: &[&str]) -> (Manifest, Vec<String>) {
        let mut sites = IndexMap::new();
        let mut missing = Vec::new();
        for name in names {
            match self
                .sites
                .values()
                .find(|site| site.name.eq_ignore_ascii_case(name))
            {
                Some(site) => {
                    sites.insert(site.name.clone(), site.clone());
                }
                None => missing.push(name.to_string()),
            }
        }
        (Manifest { sites }, missing)
    }

    /// Drop sites named in an exclusions list (exact names, as upstream
    /// applies its false-positive exclusions).
    pub fn remove_sites(&mut self, names: &[&str]) {
        for name in names {
            self.sites.shift_remove(*name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "$schema": "data.schema.json",
        "Example": {
            "url": "https://example.com/{}",
            "urlMain": "https://example.com/",
            "username_claimed": "blue",
            "errorType": "status_code"
        },
        "MsgSite": {
            "url": "https://msg.example/{}",
            "urlMain": "https://msg.example/",
            "username_claimed": "blue",
            "errorType": ["message", "status_code"],
            "errorMsg": ["no such user", "gone"],
            "errorCode": [404, 410],
            "isNSFW": true
        }
    }"#;

    #[test]
    fn parses_and_skips_schema_key() {
        let manifest = Manifest::parse(SAMPLE).unwrap();
        assert_eq!(manifest.len(), 2);
        assert!(manifest.get("$schema").is_none());
    }

    #[test]
    fn one_or_many_fields_accept_both_shapes() {
        let manifest = Manifest::parse(SAMPLE).unwrap();
        let example = manifest.get("Example").unwrap();
        assert_eq!(example.error_type.values(), vec![&ErrorType::StatusCode]);
        assert_eq!(example.method(), RequestMethod::Get);

        let msg = manifest.get("MsgSite").unwrap();
        assert!(msg.error_type.contains(&ErrorType::Message));
        assert_eq!(msg.error_msg.as_ref().unwrap().values().len(), 2);
        assert_eq!(msg.error_code.as_ref().unwrap().values(), vec![&404, &410]);
    }

    #[test]
    fn url_interpolation_and_probe_fallback() {
        let manifest = Manifest::parse(SAMPLE).unwrap();
        let example = manifest.get("Example").unwrap();
        assert_eq!(example.url_for("alice"), "https://example.com/alice");
        assert_eq!(example.probe_url_for("alice"), "https://example.com/alice");
    }

    #[test]
    fn message_sites_require_error_msg() {
        let bad = r#"{"Bad": {"url": "https://x/{}", "urlMain": "https://x/",
            "username_claimed": "blue", "errorType": "message"}}"#;
        let error = Manifest::parse(bad).unwrap_err();
        assert!(error.to_string().contains("errorMsg"), "{error}");
    }

    #[test]
    fn response_url_sites_require_error_url() {
        let bad = r#"{"Bad": {"url": "https://x/{}", "urlMain": "https://x/",
            "username_claimed": "blue", "errorType": "response_url"}}"#;
        let error = Manifest::parse(bad).unwrap_err();
        assert!(error.to_string().contains("errorUrl"), "{error}");

        let empty = r#"{"Bad": {"url": "https://x/{}", "urlMain": "https://x/",
            "username_claimed": "blue", "errorType": "response_url", "errorUrl": ""}}"#;
        let error = Manifest::parse(empty).unwrap_err();
        assert!(error.to_string().contains("errorUrl"), "{error}");
    }

    #[test]
    fn remove_nsfw_sites_honours_exceptions_case_insensitively() {
        let mut manifest = Manifest::parse(SAMPLE).unwrap();
        manifest.remove_nsfw_sites(&["msgsite"]);
        assert_eq!(manifest.len(), 2);

        let mut manifest = Manifest::parse(SAMPLE).unwrap();
        manifest.remove_nsfw_sites(&[]);
        assert_eq!(manifest.len(), 1);
        assert!(manifest.get("MsgSite").is_none());
    }
}
