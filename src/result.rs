//! Query result types, mirroring upstream `sherlock_project/result.py`.

use std::fmt;
use std::time::Duration;

/// Outcome of probing one site for a username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryStatus {
    /// Username detected on the site.
    Claimed,
    /// Username not detected on the site.
    Available,
    /// An error occurred while trying to detect the username.
    Unknown,
    /// Username is not allowable on this site (`regexCheck` failed).
    Illegal,
    /// Request was blocked by a WAF (e.g. Cloudflare).
    Waf,
}

impl fmt::Display for QueryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QueryStatus::Claimed => "Claimed",
            QueryStatus::Available => "Available",
            QueryStatus::Unknown => "Unknown",
            QueryStatus::Illegal => "Illegal",
            QueryStatus::Waf => "WAF",
        })
    }
}

/// Result of one site query, as upstream's `QueryResult`.
#[derive(Debug, Clone)]
pub struct QueryResult {
    pub username: String,
    pub site_name: String,
    /// Profile URL for the username, whether or not it exists.
    pub site_url_user: String,
    pub status: QueryStatus,
    /// Time the probe request took, when a response was received.
    pub query_time: Option<Duration>,
    /// Extra context, e.g. the kind of error for `Unknown` results.
    pub context: Option<String>,
}

impl fmt::Display for QueryResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.status)?;
        if let Some(context) = &self.context {
            write!(f, " ({context})")?;
        }
        Ok(())
    }
}

/// Everything recorded about one site check: upstream's per-site results
/// dictionary (`url_main`, `url_user`, `status`, `http_status`,
/// `response_text`).
#[derive(Debug, Clone)]
pub struct SiteResult {
    pub url_main: String,
    /// Profile URL, or empty when the username is illegal on the site
    /// (matching upstream).
    pub url_user: String,
    pub result: QueryResult,
    pub http_status: Option<u16>,
    /// Response body, kept only when the checker is configured to store it
    /// (upstream keeps it for `--dump-response`).
    pub response_text: Option<String>,
}
