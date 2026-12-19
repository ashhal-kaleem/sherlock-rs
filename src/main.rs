//! Command-line entry point.
//!
//! Steps 1-2 of the port land the crate scaffold, the site-manifest model
//! and the async checker engine (see `examples/live_check.rs`); full CLI
//! parity with upstream Sherlock follows in Step 3 (see the roadmap in
//! README.md). Until then the binary reports its version and the size of
//! the embedded manifest so the scaffold is verifiable end to end.

use sherlock_rs::Manifest;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("Sherlock v{}", sherlock_rs::VERSION);
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | None => {
            let manifest = Manifest::embedded();
            println!(
                "Sherlock: Find Usernames Across Social Networks (Version {})",
                sherlock_rs::VERSION
            );
            println!("Rust reimplementation of https://github.com/sherlock-project/sherlock");
            println!();
            println!("Embedded site manifest: {} sites", manifest.len());
            println!("Checker engine ready; full CLI lands in Step 3. See README.md.");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("sherlock-rs: '{other}' is not supported yet (CLI lands in Step 3)");
            ExitCode::FAILURE
        }
    }
}
