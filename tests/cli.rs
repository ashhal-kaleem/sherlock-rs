//! CLI behaviour tests: flag surface, validation messages and report files.
//! No external network: the manifest used here points at a closed local
//! port, and `--local` site pruning is checked with an unknown site.

use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str], cwd: &PathBuf) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sherlock-rs"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("binary runs")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sherlock-rs-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn version_and_help() {
    let dir = temp_dir("version");
    let out = run(&["--version"], &dir);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("Sherlock v{}", env!("CARGO_PKG_VERSION"))
    );

    let out = run(&["--help"], &dir);
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--verbose",
        "--folderoutput",
        "--output",
        "--csv",
        "--xlsx",
        "--site",
        "--proxy",
        "--dump-response",
        "--json",
        "--timeout",
        "--print-all",
        "--print-found",
        "--no-color",
        "--browse",
        "--local",
        "--nsfw",
        "--txt",
        "--ignore-exclusions",
        "USERNAMES",
    ] {
        assert!(help.contains(flag), "help is missing {flag}:\n{help}");
    }
}

#[test]
fn output_validation_matches_upstream() {
    let dir = temp_dir("validation");
    let out = run(&["--local", "-o", "a.txt", "-fo", "folder", "alice"], &dir);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains("You can only use one of the output methods."));

    let out = run(&["--local", "-o", "a.txt", "alice", "bob"], &dir);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains("You can only use --output with a single username"));
}

#[test]
fn unknown_site_is_reported_and_fails() {
    let dir = temp_dir("site");
    let out = run(
        &["--local", "--no-color", "--site", "NoSuchSiteXYZ", "alice"],
        &dir,
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains("Error: Desired sites not found: 'NoSuchSiteXYZ'."));
}

#[test]
fn reports_are_written_for_unreachable_site() {
    let dir = temp_dir("reports");
    let manifest = dir.join("manifest.json");
    std::fs::write(
        &manifest,
        r#"{"DownSite": {"url": "http://127.0.0.1:1/{}", "urlMain": "http://127.0.0.1:1/",
            "username_claimed": "alice", "errorType": "status_code"}}"#,
    )
    .unwrap();

    let out = run(
        &[
            "--json",
            manifest.to_str().unwrap(),
            "--ignore-exclusions",
            "--no-color",
            "--print-all",
            "--txt",
            "--csv",
            "--xlsx",
            "alice",
        ],
        &dir,
    );
    assert!(
        out.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("[*] Checking username alice on:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[-] DownSite: Error Connecting"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[*] Search completed with 0 results"),
        "{stdout}"
    );

    let txt = std::fs::read_to_string(dir.join("alice.txt")).unwrap();
    assert_eq!(txt, "Total Websites Username Detected On : 0\n");

    // --print-all includes the Unknown row in the CSV as well.
    let csv = std::fs::read_to_string(dir.join("alice.csv")).unwrap();
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.starts_with("username,name,url_main,url_user,exists"));
    assert!(csv.contains("DownSite"), "{csv}");
    assert!(csv.contains("Unknown"), "{csv}");

    assert!(std::fs::metadata(dir.join("alice.xlsx")).unwrap().len() > 0);
}

#[test]
fn folderoutput_short_flag_and_question_mark_expansion() {
    let dir = temp_dir("folder");
    let manifest = dir.join("manifest.json");
    std::fs::write(
        &manifest,
        r#"{"DownSite": {"url": "http://127.0.0.1:1/{}", "urlMain": "http://127.0.0.1:1/",
            "username_claimed": "alice", "errorType": "status_code"}}"#,
    )
    .unwrap();

    let out = run(
        &[
            "--json",
            manifest.to_str().unwrap(),
            "--ignore-exclusions",
            "--no-color",
            "--txt",
            "--csv",
            "-fo",
            "results",
            "a{?}b",
        ],
        &dir,
    );
    assert!(out.status.success());
    for username in ["a_b", "a-b", "a.b"] {
        assert!(dir.join(format!("results/{username}.txt")).exists());
        assert!(dir.join(format!("results/{username}.csv")).exists());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Checking username a_b on:"));
    assert!(stdout.contains("Checking username a-b on:"));
    assert!(stdout.contains("Checking username a.b on:"));
}

#[test]
fn timeout_rejects_nan_and_infinity_without_panicking() {
    let dir = temp_dir("timeout");
    for bad in ["NaN", "inf", "-inf", "1e30"] {
        let out = run(&["--local", &format!("--timeout={bad}"), "alice"], &dir);
        assert!(!out.status.success(), "{bad} should fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Invalid timeout value"),
            "stderr for {bad}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn json_empty_and_local_conflict_fail_cleanly() {
    let dir = temp_dir("json-conflict");
    let out = run(&["--json", "", "alice"], &dir);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Problem while attempting to access data file ''."),
        "{stdout}"
    );

    let out = run(&["--local", "--json", "custom.json", "alice"], &dir);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("You can only use one of --local or --json."),
        "{stdout}"
    );
}

#[test]
fn output_flag_writes_file_and_checks_expanded_count() {
    let dir = temp_dir("output-flag");
    let manifest = dir.join("manifest.json");
    std::fs::write(
        &manifest,
        r#"{"DownSite": {"url": "http://127.0.0.1:1/{}", "urlMain": "http://127.0.0.1:1/",
            "username_claimed": "alice", "errorType": "status_code"}}"#,
    )
    .unwrap();

    let out = run(
        &[
            "--json",
            manifest.to_str().unwrap(),
            "--ignore-exclusions",
            "--no-color",
            "-o",
            "custom.txt",
            "alice",
        ],
        &dir,
    );
    assert!(out.status.success());
    assert!(dir.join("custom.txt").exists());

    let out = run(&["--local", "-o", "custom.txt", "a{?}b"], &dir);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains("You can only use --output with a single username"));
}

#[test]
fn colored_print_all_resets_terminal_color() {
    let dir = temp_dir("color-reset");
    let manifest = dir.join("manifest.json");
    std::fs::write(
        &manifest,
        r#"{"DownSite": {"url": "http://127.0.0.1:1/{}", "urlMain": "http://127.0.0.1:1/",
            "username_claimed": "alice", "errorType": "status_code"}}"#,
    )
    .unwrap();
    let out = run(
        &[
            "--json",
            manifest.to_str().unwrap(),
            "--ignore-exclusions",
            "--print-all",
            "alice",
        ],
        &dir,
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let down_line = stdout
        .lines()
        .find(|l| l.contains("DownSite"))
        .expect("DownSite line present");
    assert!(down_line.ends_with("\x1b[0m"), "{down_line:?}");
}
