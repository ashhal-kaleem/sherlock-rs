//! Async checker engine: probe sites for a username and classify responses.
//!
//! Detection semantics follow upstream `sherlock()` in
//! `sherlock_project/sherlock.py`, including its quirks:
//!
//! * `status_code` sites are probed with HEAD unless the manifest says
//!   otherwise; other sites get GET so the body can be inspected.
//! * `response_url` sites are probed without following redirects; every
//!   other site follows them.
//! * When `errorType` lists several methods they run in upstream's order
//!   (message, then status_code, then response_url), each skipped once the
//!   username is known to be available, later methods overriding a
//!   "claimed" verdict.
//! * Known WAF challenge fingerprints in the body classify as
//!   [`QueryStatus::Waf`] before any detection method runs.

use crate::result::{QueryResult, QueryStatus, SiteResult};
use crate::sites::{ErrorType, Manifest, OneOrMany, RequestMethod, Site};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// User agent upstream sends so sites do not treat the probe as a bot
/// (which, as upstream notes, it actually is).
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0";

/// WAF challenge fingerprints from upstream, with their fingerprint dates.
/// These should stay highly targeted to avoid false WAF verdicts.
pub const WAF_FINGERPRINTS: [&str; 4] = [
    // 2024-05-13 Cloudflare
    ".loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}body.dark{background-color:#222;color:#d9d9d9}body.dark a{color:#fff}body.dark a:hover{color:#ee730a;text-decoration:underline}body.dark .lds-ring div{border-color:#999 transparent transparent}body.dark .font-red{color:#b20f03}body.dark",
    // 2024-11-11 Cloudflare error page
    "<span id=\"challenge-error-text\">",
    // 2024-11-11 Cloudfront (AWS)
    "AwsWafIntegration.forceRefreshToken",
    // 2024-04-09 PerimeterX / Human Security
    "{return l.onPageView}}),Object.defineProperty(r,\"perimeterxIdentifiers\",{enumerable:",
];

#[derive(Debug, Clone)]
pub struct CheckerConfig {
    /// Per-request timeout. Upstream default: 60 seconds.
    pub timeout: Duration,
    /// Maximum probes in flight. Upstream caps its thread pool at 20.
    pub concurrency: usize,
    pub user_agent: String,
    /// Proxy URL for both HTTP and HTTPS, e.g. `socks5://127.0.0.1:1080`.
    pub proxy: Option<String>,
    /// Keep response bodies in results (needed for `--dump-response`).
    pub store_response_text: bool,
}

impl Default for CheckerConfig {
    fn default() -> Self {
        CheckerConfig {
            timeout: Duration::from_secs(60),
            concurrency: 20,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            proxy: None,
            store_response_text: false,
        }
    }
}

/// Probes sites concurrently. Cheap to clone; clones share connection pools.
///
/// reqwest sets redirect policy per client rather than per request, so the
/// checker holds two clients: one that follows redirects and one that does
/// not (for `response_url` sites).
#[derive(Clone)]
pub struct Checker {
    config: CheckerConfig,
    follow_redirects: reqwest::Client,
    no_redirects: reqwest::Client,
}

impl Checker {
    pub fn new(config: CheckerConfig) -> Result<Checker, reqwest::Error> {
        let build = |redirect: reqwest::redirect::Policy| {
            let mut builder = reqwest::Client::builder().redirect(redirect);
            if let Some(proxy) = &config.proxy {
                builder = builder.proxy(reqwest::Proxy::all(proxy.clone())?);
            }
            builder.build()
        };
        Ok(Checker {
            follow_redirects: build(reqwest::redirect::Policy::limited(30))?,
            no_redirects: build(reqwest::redirect::Policy::none())?,
            config,
        })
    }

    pub fn config(&self) -> &CheckerConfig {
        &self.config
    }

    /// Check `username` against every site in `manifest`, with at most
    /// `config.concurrency` probes in flight. Results come back in manifest
    /// order, as upstream reports them.
    pub async fn check_username(&self, manifest: &Manifest, username: &str) -> Vec<SiteResult> {
        self.check_username_streaming(manifest, username, |_| {})
            .await
    }

    /// Like [`Checker::check_username`], but invokes `on_result` for each
    /// site as its probe completes (completion order), so callers can print
    /// results live instead of waiting for the slowest site. The returned
    /// vector is still in manifest order.
    pub async fn check_username_streaming(
        &self,
        manifest: &Manifest,
        username: &str,
        mut on_result: impl FnMut(&SiteResult),
    ) -> Vec<SiteResult> {
        let semaphore = Arc::new(Semaphore::new(self.config.concurrency.max(1)));
        let mut tasks = JoinSet::new();
        for (index, site) in manifest.iter().enumerate() {
            let checker = self.clone();
            let site = site.clone();
            let username = username.to_string();
            let semaphore = Arc::clone(&semaphore);
            tasks.spawn(async move {
                let _permit = semaphore.acquire_owned().await.expect("semaphore open");
                (index, checker.check_site(&site, &username).await)
            });
        }

        let mut results: Vec<(usize, SiteResult)> = Vec::with_capacity(manifest.len());
        while let Some(joined) = tasks.join_next().await {
            // A panicked probe task is a bug, not a site result; surface it.
            let (index, result) = joined.expect("probe task panicked");
            on_result(&result);
            results.push((index, result));
        }
        results.sort_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    }

    /// Like [`Checker::check_username_streaming`], but invokes `on_result`
    /// in manifest order: a finished result is held until every site before
    /// it has reported, matching upstream's `QueryNotifyPrint` ordering
    /// (which blocks on slow sites). The returned vector is in manifest
    /// order too.
    pub async fn check_username_ordered_streaming(
        &self,
        manifest: &Manifest,
        username: &str,
        mut on_result: impl FnMut(&SiteResult),
    ) -> Vec<SiteResult> {
        let mut pending: BTreeMap<usize, SiteResult> = BTreeMap::new();
        let mut next = 0usize;
        let mut ordered: Vec<SiteResult> = Vec::with_capacity(manifest.len());
        let semaphore = Arc::new(Semaphore::new(self.config.concurrency.max(1)));
        let mut tasks = JoinSet::new();
        for (index, site) in manifest.iter().enumerate() {
            let checker = self.clone();
            let site = site.clone();
            let username = username.to_string();
            let semaphore = Arc::clone(&semaphore);
            tasks.spawn(async move {
                let _permit = semaphore.acquire_owned().await.expect("semaphore open");
                (index, checker.check_site(&site, &username).await)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (index, result) = joined.expect("probe task panicked");
            pending.insert(index, result);
            while let Some(result) = pending.remove(&next) {
                on_result(&result);
                ordered.push(result);
                next += 1;
            }
        }
        ordered
    }

    /// Probe a single site for `username`.
    pub async fn check_site(&self, site: &Site, username: &str) -> SiteResult {
        // Upstream percent-encodes spaces in the profile URL only.
        let url_user = site.url_for(&username.replace(' ', "%20"));

        if let Some(pattern) = &site.regex_check {
            match username_is_legal(pattern, username) {
                Ok(true) => {}
                Ok(false) => {
                    return SiteResult {
                        url_main: site.url_main.clone(),
                        url_user: String::new(),
                        result: QueryResult {
                            username: username.to_string(),
                            site_name: site.name.clone(),
                            site_url_user: url_user,
                            status: QueryStatus::Illegal,
                            query_time: None,
                            context: None,
                        },
                        http_status: None,
                        response_text: None,
                    };
                }
                Err(error) => {
                    // Upstream would raise here; a bad pattern in a custom
                    // manifest should not take down the whole run.
                    return self.unknown(
                        site,
                        username,
                        url_user,
                        format!("Invalid regexCheck: {error}"),
                    );
                }
            }
        }

        let single_error_type = match &site.error_type {
            OneOrMany::One(kind) => Some(*kind),
            OneOrMany::Many(_) => None,
        };
        // Upstream compares errorType to a plain string for both decisions,
        // so a list-valued errorType gets GET and followed redirects.
        let method = match site.request_method {
            Some(method) => method,
            None if single_error_type == Some(ErrorType::StatusCode) => RequestMethod::Head,
            None => RequestMethod::Get,
        };
        let client = if single_error_type == Some(ErrorType::ResponseUrl) {
            &self.no_redirects
        } else {
            &self.follow_redirects
        };

        let mut headers = reqwest::header::HeaderMap::new();
        if let Ok(value) = reqwest::header::HeaderValue::from_str(&self.config.user_agent) {
            headers.insert(reqwest::header::USER_AGENT, value);
        }
        for (name, value) in &site.headers {
            if let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(name.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }

        let mut request = client
            .request(method.into(), site.probe_url_for(username))
            .headers(headers)
            .timeout(self.config.timeout);
        if let Some(payload) = &site.request_payload {
            request = request.json(&interpolate(payload, username));
        }

        let started = Instant::now();
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                return self.unknown(site, username, url_user, error_context(&error).to_string());
            }
        };
        let http_status = response.status().as_u16();
        // HEAD responses carry headers describing a body that is not sent;
        // trying to decode it (e.g. GitHub's gzip content-encoding) fails.
        // Upstream's requests library yields an empty body here.
        let body = if method == RequestMethod::Head {
            String::new()
        } else {
            match response.text().await {
                Ok(body) => body,
                Err(_) if !site.error_type.contains(&ErrorType::Message) => {
                    // Detection does not need the body for this site.
                    String::new()
                }
                Err(_) => {
                    return self.unknown(site, username, url_user, "Encoding Error".to_string());
                }
            }
        };
        let query_time = started.elapsed();
        let status = classify(site, http_status, &body);

        SiteResult {
            url_main: site.url_main.clone(),
            url_user: url_user.clone(),
            result: QueryResult {
                username: username.to_string(),
                site_name: site.name.clone(),
                site_url_user: url_user,
                status,
                query_time: Some(query_time),
                context: None,
            },
            http_status: Some(http_status),
            response_text: self.config.store_response_text.then_some(body),
        }
    }

    fn unknown(
        &self,
        site: &Site,
        username: &str,
        url_user: String,
        context: String,
    ) -> SiteResult {
        SiteResult {
            url_main: site.url_main.clone(),
            url_user: url_user.clone(),
            result: QueryResult {
                username: username.to_string(),
                site_name: site.name.clone(),
                site_url_user: url_user,
                status: QueryStatus::Unknown,
                query_time: None,
                context: Some(context),
            },
            http_status: None,
            response_text: None,
        }
    }
}

impl From<RequestMethod> for reqwest::Method {
    fn from(method: RequestMethod) -> Self {
        match method {
            RequestMethod::Get => reqwest::Method::GET,
            RequestMethod::Post => reqwest::Method::POST,
            RequestMethod::Head => reqwest::Method::HEAD,
            RequestMethod::Put => reqwest::Method::PUT,
        }
    }
}

/// Map a transport failure to upstream's error-context strings. reqwest does
/// not separate proxy failures from other connection failures the way
/// requests does, so those report as "Error Connecting".
fn error_context(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "Timeout Error"
    } else if error.is_connect() {
        "Error Connecting"
    } else {
        "Unknown Error"
    }
}

/// Whether `username` satisfies a site's `regexCheck` pattern. Upstream uses
/// `re.search`, so the pattern need not match the whole username unless it
/// anchors itself. fancy-regex is required because some upstream patterns
/// use lookaround.
pub fn username_is_legal(pattern: &str, username: &str) -> Result<bool, fancy_regex::Error> {
    fancy_regex::Regex::new(pattern)?.is_match(username)
}

/// Replace `{}` with `username` in every string of a JSON value, recursively,
/// as upstream's `interpolate_string` does for request payloads.
pub fn interpolate(value: &serde_json::Value, username: &str) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(text.replace("{}", username)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| interpolate(item, username))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), interpolate(item, username)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Classify a received response for `site`, following upstream's detection
/// order and semantics exactly.
pub fn classify(site: &Site, http_status: u16, body: &str) -> QueryStatus {
    if WAF_FINGERPRINTS.iter().any(|hit| body.contains(hit)) {
        return QueryStatus::Waf;
    }

    let mut status = QueryStatus::Unknown;

    if site.error_type.contains(&ErrorType::Message) {
        let found_error = site
            .error_msg
            .as_ref()
            .map(|messages| {
                messages
                    .values()
                    .iter()
                    .any(|msg| body.contains(msg.as_str()))
            })
            .unwrap_or(false);
        status = if found_error {
            QueryStatus::Available
        } else {
            QueryStatus::Claimed
        };
    }

    if site.error_type.contains(&ErrorType::StatusCode) && status != QueryStatus::Available {
        let error_codes: Vec<u16> = site
            .error_code
            .as_ref()
            .map(|codes| codes.values().into_iter().copied().collect())
            .unwrap_or_default();
        status = if error_codes.contains(&http_status) || !(200..300).contains(&http_status) {
            QueryStatus::Available
        } else {
            QueryStatus::Claimed
        };
    }

    if site.error_type.contains(&ErrorType::ResponseUrl) && status != QueryStatus::Available {
        // Redirects were not followed for these sites, so a 2xx means the
        // profile page itself answered; anything else (including the
        // redirect to the error page) means the username is not there.
        status = if (200..300).contains(&http_status) {
            QueryStatus::Claimed
        } else {
            QueryStatus::Available
        };
    }

    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;

    fn site(json: serde_json::Value) -> Site {
        let manifest =
            Manifest::parse(&serde_json::json!({ "TestSite": json }).to_string()).unwrap();
        manifest.get("TestSite").unwrap().clone()
    }

    fn status_site() -> Site {
        site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": "status_code"
        }))
    }

    #[test]
    fn status_code_classification() {
        let site = status_site();
        assert_eq!(classify(&site, 200, ""), QueryStatus::Claimed);
        assert_eq!(classify(&site, 404, ""), QueryStatus::Available);
        assert_eq!(classify(&site, 301, ""), QueryStatus::Available);
        assert_eq!(classify(&site, 500, ""), QueryStatus::Available);
    }

    #[test]
    fn error_code_overrides_success_range() {
        // Slides-style site: 204 means "not claimed" even though it is 2xx,
        // and a plain 404 is still available via the range check.
        let site = site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": "status_code", "errorCode": 204
        }));
        assert_eq!(classify(&site, 204, ""), QueryStatus::Available);
        assert_eq!(classify(&site, 200, ""), QueryStatus::Claimed);
        assert_eq!(classify(&site, 404, ""), QueryStatus::Available);
    }

    #[test]
    fn message_classification_string_and_list() {
        let single = site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": "message",
            "errorMsg": "no such user"
        }));
        assert_eq!(classify(&single, 200, "welcome"), QueryStatus::Claimed);
        assert_eq!(
            classify(&single, 200, "no such user"),
            QueryStatus::Available
        );

        let list = site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": "message",
            "errorMsg": ["gone", "no such user"]
        }));
        assert_eq!(classify(&list, 404, "gone"), QueryStatus::Available);
    }

    #[test]
    fn response_url_classification() {
        let site = site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": "response_url",
            "errorUrl": "https://example.com/"
        }));
        assert_eq!(classify(&site, 200, ""), QueryStatus::Claimed);
        assert_eq!(classify(&site, 302, ""), QueryStatus::Available);
        assert_eq!(classify(&site, 404, ""), QueryStatus::Available);
    }

    #[test]
    fn combined_error_types_run_in_upstream_order() {
        // message says claimed, status_code then overrides to available.
        let site = site(serde_json::json!({
            "url": "https://example.com/{}", "urlMain": "https://example.com/",
            "username_claimed": "blue", "errorType": ["message", "status_code"],
            "errorMsg": "no such user"
        }));
        assert_eq!(classify(&site, 404, "welcome"), QueryStatus::Available);
        // message says available: status_code is skipped, stays available
        // even on a 200.
        assert_eq!(classify(&site, 200, "no such user"), QueryStatus::Available);
        assert_eq!(classify(&site, 200, "welcome"), QueryStatus::Claimed);
    }

    #[test]
    fn waf_fingerprint_wins_over_detection() {
        let site = status_site();
        let body = "prefix <span id=\"challenge-error-text\"> suffix";
        assert_eq!(classify(&site, 200, body), QueryStatus::Waf);
    }

    #[test]
    fn lookaround_regex_check() {
        // GitHub's actual upstream pattern.
        let pattern = r"^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$";
        assert!(username_is_legal(pattern, "blue").unwrap());
        assert!(username_is_legal(pattern, "a-b").unwrap());
        assert!(!username_is_legal(pattern, "-blue").unwrap());
        assert!(!username_is_legal(pattern, "a--b").unwrap());
    }

    #[test]
    fn every_embedded_regex_check_compiles() {
        let manifest = Manifest::embedded();
        let mut checked = 0;
        for site in manifest.iter() {
            if let Some(pattern) = &site.regex_check {
                fancy_regex::Regex::new(pattern)
                    .unwrap_or_else(|e| panic!("{}: pattern {pattern:?} failed: {e}", site.name));
                checked += 1;
            }
        }
        assert_eq!(checked, 95);
    }

    #[test]
    fn interpolate_payload_recursively() {
        let payload = serde_json::json!({
            "query": "user(name: \"{}\")",
            "variables": {"name": "{}", "count": 3},
            "tags": ["{}", "static"]
        });
        let filled = interpolate(&payload, "alice");
        assert_eq!(filled["variables"]["name"], "alice");
        assert_eq!(filled["variables"]["count"], 3);
        assert_eq!(filled["tags"][0], "alice");
        assert_eq!(filled["query"], "user(name: \"alice\")");
    }
}
