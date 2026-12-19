//! sherlock-rs: a Rust reimplementation of
//! [Sherlock](https://github.com/sherlock-project/sherlock), the tool that
//! hunts down social media accounts by username across social networks.
//!
//! The site manifest format, detection semantics and CLI surface follow the
//! upstream Python project (MIT licensed); see `NOTICE.md` for attribution.

pub mod sites;

pub use sites::{ErrorType, Manifest, ManifestError, OneOrMany, RequestMethod, Site};

/// Crate version, as reported by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
