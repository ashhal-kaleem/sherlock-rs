//! Command-line entry point.
//!
//! Step 1 of the port lands the crate scaffold and the site-manifest model;
//! the async checker engine and full CLI parity with upstream Sherlock
//! follow in the next steps (see the roadmap in README.md). Until then the
//! binary reports its version and the size of the embedded manifest so the
//! scaffold is verifiable end to end.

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
            println!("The checker engine is under construction; see README.md for the roadmap.");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("sherlock-rs: '{other}' is not supported yet (checker engine in progress)");
            ExitCode::FAILURE
        }
    }
}
