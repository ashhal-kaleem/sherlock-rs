//! Checker engine tests against a local mock HTTP server: each detection
//! type, redirect handling, method selection, WAF, illegal usernames,
//! payloads, timeouts and the concurrency bound. No external network.

use sherlock_rs::{Checker, CheckerConfig, Manifest, QueryStatus};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TestServer {
    base: String,
    max_concurrent: Arc<AtomicUsize>,
}

async fn start_server() -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let current = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let server_max = Arc::clone(&max_concurrent);

    tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            let current = Arc::clone(&current);
            let server_max = Arc::clone(&server_max);
            tokio::spawn(async move {
                let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                server_max.fetch_max(now, Ordering::SeqCst);
                handle(&mut socket).await;
                current.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    TestServer {
        base,
        max_concurrent,
    }
}

async fn handle(socket: &mut tokio::net::TcpStream) {
    // Read headers, then the body if Content-Length says there is one.
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find(&buffer, b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let headers = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let content_length: usize = headers
        .lines()
        .find_map(|line| {
            line.to_lowercase()
                .strip_prefix("content-length:")
                .map(|value| value.trim().parse().unwrap_or(0))
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buffer[header_end..]).to_string();

    // Regression route: HEAD response advertising a gzip body that is
    // never sent (as GitHub does). Reading it must not fail the check.
    if headers.contains("/head-gzip") {
        let response = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n";
        let _ = socket.write_all(response.as_bytes()).await;
        return;
    }

    let mut parts = headers.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let (code, reason, extra_headers, response_body): (u16, &str, &str, &str) = match path.as_str()
    {
        "/claimed" => (200, "OK", "", "hello alice"),
        "/missing" => (404, "Not Found", "", "not here"),
        "/msg-claimed" => (200, "OK", "", "welcome to the profile"),
        "/msg-missing" => (200, "OK", "", "Sorry, no such user"),
        "/redir" => (302, "Found", "Location: /login\r\n", ""),
        "/login" => (200, "OK", "", "login page"),
        "/direct" => (200, "OK", "", "profile page"),
        "/waf" => (
            200,
            "OK",
            "",
            "<span id=\"challenge-error-text\">blocked</span>",
        ),
        // Proves status_code sites are probed with HEAD by default.
        "/head-only" => {
            if method == "HEAD" {
                (200, "OK", "", "")
            } else {
                (404, "Not Found", "", "get not allowed")
            }
        }
        // Proves message sites are probed with GET by default.
        "/get-only" => {
            if method == "GET" {
                (200, "OK", "", "welcome to the profile")
            } else {
                (404, "Not Found", "", "")
            }
        }
        "/echo-user" => {
            if method == "POST" && body.contains("alice") {
                (200, "OK", "", "found")
            } else {
                (404, "Not Found", "", "not found")
            }
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            (200, "OK", "", "slow profile")
        }
        "/timeout" => {
            tokio::time::sleep(Duration::from_secs(2)).await;
            (200, "OK", "", "too late")
        }
        _ => (404, "Not Found", "", "unknown route"),
    };

    let payload = if method == "HEAD" { "" } else { response_body };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{payload}",
        payload.len()
    );
    let _ = socket.write_all(response.as_bytes()).await;
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn manifest(base: &str, sites: serde_json::Value) -> Manifest {
    let text = sites.to_string().replace("{BASE}", base);
    Manifest::parse(&text).unwrap()
}

fn checker() -> Checker {
    Checker::new(CheckerConfig {
        timeout: Duration::from_secs(5),
        ..CheckerConfig::default()
    })
    .unwrap()
}

/// Statuses keyed by site name. (The `json!` macro sorts object keys, so
/// test manifests are alphabetical rather than written order.)
fn by_name(results: &[sherlock_rs::SiteResult]) -> std::collections::BTreeMap<&str, QueryStatus> {
    results
        .iter()
        .map(|r| (r.result.site_name.as_str(), r.result.status))
        .collect()
}

#[tokio::test]
async fn status_code_claimed_and_available() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "ClaimedSite": {"url": "{BASE}/claimed", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"},
            "MissingSite": {"url": "{BASE}/missing", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"},
            "HeadSite": {"url": "{BASE}/head-only", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"}
        }),
    );
    let results = checker().check_username(&manifest, "alice").await;
    let statuses = by_name(&results);
    assert_eq!(statuses["ClaimedSite"], QueryStatus::Claimed);
    assert_eq!(statuses["MissingSite"], QueryStatus::Available);
    // HeadSite only answers HEAD: claimed proves the default method.
    assert_eq!(statuses["HeadSite"], QueryStatus::Claimed);
    assert!(results.iter().all(|r| r.result.query_time.is_some()));
}

#[tokio::test]
async fn message_claimed_and_available() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "MsgClaimed": {"url": "{BASE}/msg-claimed", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "message",
                "errorMsg": "no such user"},
            "MsgMissing": {"url": "{BASE}/msg-missing", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "message",
                "errorMsg": "no such user"},
            "GetSite": {"url": "{BASE}/get-only", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "message",
                "errorMsg": "no such user"}
        }),
    );
    let results = checker().check_username(&manifest, "alice").await;
    let statuses = by_name(&results);
    assert_eq!(statuses["MsgClaimed"], QueryStatus::Claimed);
    assert_eq!(statuses["MsgMissing"], QueryStatus::Available);
    // GetSite only answers GET: claimed proves the default method.
    assert_eq!(statuses["GetSite"], QueryStatus::Claimed);
}

#[tokio::test]
async fn response_url_redirect_means_available_and_others_follow() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "RedirSite": {"url": "{BASE}/redir", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "response_url",
                "errorUrl": "{BASE}/login"},
            "DirectSite": {"url": "{BASE}/direct", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "response_url",
                "errorUrl": "{BASE}/login"},
            "FollowSite": {"url": "{BASE}/redir", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"}
        }),
    );
    let results = checker().check_username(&manifest, "alice").await;
    // response_url: 302 not followed -> available; direct 200 -> claimed.
    // status_code: redirect followed to /login (200) -> claimed.
    let statuses = by_name(&results);
    assert_eq!(statuses["RedirSite"], QueryStatus::Available);
    assert_eq!(statuses["DirectSite"], QueryStatus::Claimed);
    assert_eq!(statuses["FollowSite"], QueryStatus::Claimed);
    let redir = results
        .iter()
        .find(|r| r.result.site_name == "RedirSite")
        .unwrap();
    assert_eq!(redir.http_status, Some(302));
}

#[tokio::test]
async fn waf_challenge_classifies_as_waf() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "WafSite": {"url": "{BASE}/waf", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "message",
                "errorMsg": "no such user"}
        }),
    );
    let results = checker().check_username(&manifest, "alice").await;
    assert_eq!(results[0].result.status, QueryStatus::Waf);
}

#[tokio::test]
async fn illegal_username_is_not_probed() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "StrictSite": {"url": "{BASE}/claimed/{}", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code",
                "regexCheck": "^[a-z]+$"}
        }),
    );
    let results = checker().check_username(&manifest, "Alice123").await;
    assert_eq!(results[0].result.status, QueryStatus::Illegal);
    assert_eq!(results[0].http_status, None);
    assert_eq!(results[0].url_user, "");
}

#[tokio::test]
async fn post_payload_carries_username() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "PayloadSite": {"url": "{BASE}/echo-user", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code",
                "request_method": "POST",
                "request_payload": {"username": "{}"}}
        }),
    );
    let checker = checker();
    let claimed = checker.check_username(&manifest, "alice").await;
    assert_eq!(claimed[0].result.status, QueryStatus::Claimed);
    let available = checker.check_username(&manifest, "bob").await;
    assert_eq!(available[0].result.status, QueryStatus::Available);
}

#[tokio::test]
async fn timeout_is_unknown_with_context() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "SlowSite": {"url": "{BASE}/timeout", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"}
        }),
    );
    let checker = Checker::new(CheckerConfig {
        timeout: Duration::from_millis(150),
        ..CheckerConfig::default()
    })
    .unwrap();
    let results = checker.check_username(&manifest, "alice").await;
    assert_eq!(results[0].result.status, QueryStatus::Unknown);
    assert_eq!(results[0].result.context.as_deref(), Some("Timeout Error"));
}

#[tokio::test]
async fn connection_failure_is_unknown_with_context() {
    let manifest = Manifest::parse(
        r#"{"DownSite": {"url": "http://127.0.0.1:1/{}", "urlMain": "http://127.0.0.1:1/",
            "username_claimed": "alice", "errorType": "status_code"}}"#,
    )
    .unwrap();
    let results = checker().check_username(&manifest, "alice").await;
    assert_eq!(results[0].result.status, QueryStatus::Unknown);
    assert_eq!(
        results[0].result.context.as_deref(),
        Some("Error Connecting")
    );
}

#[tokio::test]
async fn concurrency_is_bounded_and_results_keep_manifest_order() {
    let server = start_server().await;
    let mut sites = serde_json::Map::new();
    for i in 0..12 {
        sites.insert(
            format!("Slow{i:02}"),
            serde_json::json!({"url": "{BASE}/slow", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"}),
        );
    }
    let manifest = manifest(&server.base, serde_json::Value::Object(sites));
    let checker = Checker::new(CheckerConfig {
        timeout: Duration::from_secs(10),
        concurrency: 3,
        ..CheckerConfig::default()
    })
    .unwrap();

    let started = std::time::Instant::now();
    let results = checker.check_username(&manifest, "alice").await;
    let elapsed = started.elapsed();

    assert_eq!(results.len(), 12);
    assert!(results
        .iter()
        .all(|r| r.result.status == QueryStatus::Claimed));
    let names: Vec<&str> = results
        .iter()
        .map(|r| r.result.site_name.as_str())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "results keep manifest order");
    let max = server.max_concurrent.load(Ordering::SeqCst);
    assert!(max <= 3, "concurrency bound exceeded: {max} in flight");
    assert!(max >= 2, "probes did not actually overlap: max {max}");
    // 12 probes x 400ms at concurrency 3 is ~1.6s, far under sequential 4.8s.
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[tokio::test]
async fn head_response_with_advertised_gzip_body_still_classifies() {
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "GzipHeadSite": {"url": "{BASE}/head-gzip", "urlMain": "{BASE}/",
                "username_claimed": "alice", "errorType": "status_code"}
        }),
    );
    let results = checker().check_username(&manifest, "alice").await;
    assert_eq!(results[0].result.status, QueryStatus::Claimed);
    assert_eq!(results[0].http_status, Some(200));
}

#[tokio::test]
async fn ordered_streaming_reports_in_manifest_order() {
    // A is slow, B and C finish first; the callback must still see A, B, C
    // (upstream prints in manifest order, blocking on slow sites).
    let server = start_server().await;
    let manifest = manifest(
        &server.base,
        serde_json::json!({
            "A": {"url": "{BASE}/slow", "urlMain": "{BASE}/",
                  "username_claimed": "alice", "errorType": "status_code"},
            "B": {"url": "{BASE}/claimed", "urlMain": "{BASE}/",
                  "username_claimed": "alice", "errorType": "status_code"},
            "C": {"url": "{BASE}/missing", "urlMain": "{BASE}/",
                  "username_claimed": "alice", "errorType": "status_code"}
        }),
    );
    let mut seen: Vec<String> = Vec::new();
    let results = checker()
        .check_username_ordered_streaming(&manifest, "alice", |site| {
            seen.push(site.result.site_name.clone());
        })
        .await;
    assert_eq!(seen, vec!["A", "B", "C"]);
    let names: Vec<&str> = results
        .iter()
        .map(|r| r.result.site_name.as_str())
        .collect();
    assert_eq!(names, vec!["A", "B", "C"]);
}
