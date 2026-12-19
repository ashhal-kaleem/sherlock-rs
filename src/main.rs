//! Command-line entry point; see `cli.rs` for the interface, which mirrors
//! upstream Sherlock's flags and output.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    sherlock_rs::cli::run().await
}
