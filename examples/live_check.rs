//! Live smoke check of the checker engine against real sites, ahead of the
//! full CLI (Step 3).
//!
//! Usage: cargo run --example live_check -- <username> [site ...]
//! With no sites named, checks a small default set.

use sherlock_rs::{Checker, CheckerConfig, Manifest};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let username = args.next().unwrap_or_else(|| "blue".to_string());
    let sites: Vec<String> = args.collect();
    let sites: Vec<&str> = if sites.is_empty() {
        vec![
            "GitHub",
            "GitLab",
            "Reddit",
            "HackerNews",
            "Steam Community (User)",
        ]
    } else {
        sites.iter().map(String::as_str).collect()
    };

    let mut manifest = Manifest::embedded();
    let missing = manifest.retain_only(&sites);
    if !missing.is_empty() {
        eprintln!("unknown sites: {}", missing.join(", "));
        std::process::exit(1);
    }

    let checker = Checker::new(CheckerConfig {
        timeout: Duration::from_secs(20),
        ..CheckerConfig::default()
    })
    .expect("checker builds");

    let started = std::time::Instant::now();
    let results = checker.check_username(&manifest, &username).await;
    for site in &results {
        let time = site
            .result
            .query_time
            .map(|d| format!("{:.0}ms", d.as_secs_f64() * 1000.0))
            .unwrap_or_else(|| "-".to_string());
        let context = site
            .result
            .context
            .as_deref()
            .map(|c| format!(" [{c}]"))
            .unwrap_or_default();
        println!(
            "[{:>9}] {:<15} {} ({}){}",
            site.result.status, site.result.site_name, site.url_user, time, context
        );
    }
    println!(
        "{} sites checked for '{username}' in {:.2}s",
        results.len(),
        started.elapsed().as_secs_f64()
    );
}
