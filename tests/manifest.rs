//! The embedded manifest is pinned from upstream Sherlock at commit
//! 9b8b14b1387c9a9bcf7f27207a5ee2a0eec1ac46 (2026-12-18); see NOTICE.md.
//! Exact counts below are deliberate: syncing a newer upstream manifest
//! should update them consciously, and they catch the parser silently
//! dropping sites or detection types.

use sherlock_rs::{ErrorType, Manifest, RequestMethod};

#[test]
fn embedded_manifest_parses_completely() {
    let manifest = Manifest::embedded();
    assert_eq!(manifest.len(), 481);
}

#[test]
fn detection_type_distribution_matches_upstream() {
    let manifest = Manifest::embedded();
    let count = |kind: ErrorType| {
        manifest
            .iter()
            .filter(|site| site.error_type.contains(&kind))
            .count()
    };
    assert_eq!(count(ErrorType::StatusCode), 327);
    assert_eq!(count(ErrorType::Message), 127);
    assert_eq!(count(ErrorType::ResponseUrl), 27);
}

#[test]
fn nsfw_and_method_counts_match_upstream() {
    let manifest = Manifest::embedded();
    assert_eq!(manifest.iter().filter(|site| site.is_nsfw).count(), 19);
    assert_eq!(
        manifest
            .iter()
            .filter(|site| site.method() == RequestMethod::Post)
            .count(),
        3
    );
    assert_eq!(
        manifest
            .iter()
            .filter(|site| site.request_payload.is_some())
            .count(),
        3
    );
}

#[test]
fn known_sites_have_expected_shape() {
    let manifest = Manifest::embedded();

    let github = manifest.get("GitHub").expect("GitHub is in the manifest");
    assert_eq!(github.url_for("blue"), "https://www.github.com/blue");
    assert!(github.regex_check.is_some());

    // Instagram is probed through a mirror, not the profile URL.
    let instagram = manifest
        .get("Instagram")
        .expect("Instagram is in the manifest");
    assert_eq!(
        instagram.url_for("instagram"),
        "https://instagram.com/instagram"
    );
    assert_eq!(
        instagram.probe_url_for("instagram"),
        "https://imginn.com/instagram"
    );

    // Reddit detects missing users by message and needs a language header.
    let reddit = manifest.get("Reddit").expect("Reddit is in the manifest");
    assert!(reddit.error_type.contains(&ErrorType::Message));
    assert!(reddit.headers.contains_key("accept-language"));
}

#[test]
fn every_site_has_claimed_username_and_home_page() {
    let manifest = Manifest::embedded();
    for site in manifest.iter() {
        assert!(!site.username_claimed.is_empty(), "{}", site.name);
        assert!(site.url_main.starts_with("http"), "{}", site.name);
    }
}

#[test]
fn site_name_list_is_case_insensitively_sorted() {
    let manifest = Manifest::embedded();
    let names = manifest.site_name_list();
    assert_eq!(names.len(), manifest.len());
    let mut sorted = names.clone();
    sorted.sort_by_key(|name| name.to_lowercase());
    assert_eq!(names, sorted);
}
