//! Command-line interface, mirroring upstream Sherlock's `main()` and
//! `QueryNotifyPrint` output, including the update check (against this
//! project's own releases), manifest-order result printing, and the
//! closing OSINTSearch line. If the live site manifest cannot be fetched,
//! the run fails with upstream's error, as upstream does; `--local` uses
//! the embedded copy.

use crate::checker::{Checker, CheckerConfig};
use crate::result::{QueryStatus, SiteResult};
use crate::sites::{Manifest, EXCLUSIONS_URL, MANIFEST_URL};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    about = "Sherlock: Find Usernames Across Social Networks",
    disable_version_flag = true
)]
pub struct Args {
    /// Display version information and dependencies.
    #[arg(long = "version")]
    pub version: bool,

    /// Display extra debugging information and metrics.
    #[arg(
        short = 'v',
        long = "verbose",
        alias = "debug",
        visible_short_alias = 'd'
    )]
    pub verbose: bool,

    /// If using multiple usernames, the output of the results will be saved
    /// to this folder.
    #[arg(long = "folderoutput", value_name = "FOLDER")]
    pub folderoutput: Option<PathBuf>,

    /// If using single username, the output of the result will be saved to
    /// this file.
    #[arg(short = 'o', long = "output", value_name = "OUTPUT")]
    pub output: Option<PathBuf>,

    /// Create Comma-Separated Values (CSV) File.
    #[arg(long = "csv")]
    pub csv: bool,

    /// Create the standard file for the modern Microsoft Excel spreadsheet
    /// (xlsx).
    #[arg(long = "xlsx")]
    pub xlsx: bool,

    /// Limit analysis to just the listed sites. Add multiple options to
    /// specify more than one site.
    #[arg(long = "site", value_name = "SITE_NAME")]
    pub site_list: Vec<String>,

    /// Make requests over a proxy. e.g. socks5://127.0.0.1:1080
    #[arg(short = 'p', long = "proxy", value_name = "PROXY_URL")]
    pub proxy: Option<String>,

    /// Dump the HTTP response to stdout for targeted debugging.
    #[arg(long = "dump-response")]
    pub dump_response: bool,

    /// Load data from a JSON file or an online, valid, JSON file. Upstream
    /// PR numbers also accepted.
    #[arg(short = 'j', long = "json", value_name = "JSON_FILE")]
    pub json_file: Option<String>,

    /// Time (in seconds) to wait for response to requests (Default: 60)
    #[arg(long = "timeout", value_name = "TIMEOUT", default_value_t = 60.0, value_parser = parse_timeout)]
    pub timeout: f64,

    /// Output sites where the username was not found.
    #[arg(long = "print-all")]
    pub print_all: bool,

    /// Output sites where the username was found (also if exported as file).
    #[arg(long = "print-found", default_value_t = true, action = clap::ArgAction::SetTrue)]
    pub print_found: bool,

    /// Don't color terminal output
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Browse to all results on default browser.
    #[arg(short = 'b', long = "browse")]
    pub browse: bool,

    /// Force the use of the local data.json file.
    #[arg(short = 'l', long = "local")]
    pub local: bool,

    /// Include checking of NSFW sites from default list.
    #[arg(long = "nsfw")]
    pub nsfw: bool,

    /// Enable creation of a txt file
    #[arg(long = "txt")]
    pub output_txt: bool,

    /// Ignore upstream exclusions (may return more false positives)
    #[arg(long = "ignore-exclusions")]
    pub ignore_exclusions: bool,

    /// One or more usernames to check with social networks. Check similar
    /// usernames using {?} (replace to '_', '-', '.').
    #[arg(value_name = "USERNAMES", required_unless_present = "version")]
    pub usernames: Vec<String>,
}

fn parse_timeout(value: &str) -> Result<f64, String> {
    let parsed: f64 = value.parse().map_err(|_| {
        format!("Invalid timeout value: {value}. Timeout must be a positive number.")
    })?;
    if !parsed.is_finite() || parsed <= 0.0 || Duration::try_from_secs_f64(parsed).is_err() {
        return Err(format!(
            "Invalid timeout value: {value}. Timeout must be a positive number."
        ));
    }
    Ok(parsed)
}

/// Expand `{?}` username variants, as upstream's `multiple_usernames`.
pub fn expand_usernames(usernames: &[String]) -> Vec<String> {
    let mut expanded = Vec::new();
    for username in usernames {
        if username.contains("{?}") {
            for symbol in ["_", "-", "."] {
                expanded.push(username.replace("{?}", symbol));
            }
        } else {
            expanded.push(username.clone());
        }
    }
    expanded
}

mod color {
    pub const BRIGHT: &str = "\x1b[1m";
    pub const GREEN: &str = "\x1b[32m";
    pub const YELLOW: &str = "\x1b[33m";
    pub const WHITE: &str = "\x1b[37m";
    pub const RED: &str = "\x1b[31m";
    pub const RESET: &str = "\x1b[0m";
}

/// Terminal output, mirroring upstream `QueryNotifyPrint`.
pub struct Printer {
    pub verbose: bool,
    pub print_all: bool,
    pub color: bool,
    pub browse: bool,
    pub claimed: usize,
}

impl Printer {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("{code}{text}")
        } else {
            text.to_string()
        }
    }

    pub fn start(&self, username: &str) -> String {
        format!(
            "{}{}[{}*{}] Checking username{} {}{} on:{}\n",
            self.paint(color::BRIGHT, ""),
            self.paint(color::GREEN, ""),
            self.paint(color::YELLOW, ""),
            self.paint(color::GREEN, ""),
            self.paint(color::WHITE, ""),
            username,
            self.paint(color::GREEN, ""),
            self.paint(color::RESET, ""),
        )
    }

    /// One result line, or `None` when upstream would not print it.
    pub fn result_line(&mut self, site: &SiteResult) -> Option<String> {
        let result = &site.result;
        let time_text = if self.verbose {
            result
                .query_time
                .map(|d| format!(" [{}ms]", (d.as_secs_f64() * 1000.0).round() as u64))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let bracket = |printer: &Printer, mark: &str, mark_color: &str| {
            format!(
                "{}{}[{}{}{}]",
                printer.paint(color::BRIGHT, ""),
                printer.paint(color::WHITE, ""),
                printer.paint(mark_color, ""),
                mark,
                printer.paint(color::WHITE, ""),
            )
        };

        match result.status {
            QueryStatus::Claimed => {
                self.claimed += 1;
                if self.browse {
                    let _ = open::that(&result.site_url_user);
                }
                Some(format!(
                    "{}{} {}{}: {}{}",
                    bracket(self, "+", color::GREEN),
                    time_text,
                    self.paint(color::GREEN, ""),
                    result.site_name,
                    self.paint(color::RESET, ""),
                    result.site_url_user,
                ))
            }
            QueryStatus::Available if self.print_all => Some(format!(
                "{}{} {}{}:{} Not Found!{}",
                bracket(self, "-", color::RED),
                time_text,
                self.paint(color::GREEN, ""),
                result.site_name,
                self.paint(color::YELLOW, ""),
                self.paint(color::RESET, ""),
            )),
            QueryStatus::Unknown if self.print_all => Some(format!(
                "{} {}{}:{} {}{} {}",
                bracket(self, "-", color::RED),
                self.paint(color::GREEN, ""),
                result.site_name,
                self.paint(color::RED, ""),
                result.context.as_deref().unwrap_or(""),
                self.paint(color::YELLOW, ""),
                self.paint(color::RESET, ""),
            )),
            QueryStatus::Illegal if self.print_all => Some(format!(
                "{} {}{}:{} Illegal Username Format For This Site!{}",
                bracket(self, "-", color::RED),
                self.paint(color::GREEN, ""),
                result.site_name,
                self.paint(color::YELLOW, ""),
                self.paint(color::RESET, ""),
            )),
            QueryStatus::Waf if self.print_all => Some(format!(
                "{} {}{}:{} Blocked by bot detection{} (proxy may help){}",
                bracket(self, "-", color::RED),
                self.paint(color::GREEN, ""),
                result.site_name,
                self.paint(color::RED, ""),
                self.paint(color::YELLOW, ""),
                self.paint(color::RESET, ""),
            )),
            _ => None,
        }
    }

    pub fn finish(&self) -> String {
        format!(
            "{}{}[{}*{}] Search completed with{} {}{} results{}",
            self.paint(color::BRIGHT, ""),
            self.paint(color::GREEN, ""),
            self.paint(color::YELLOW, ""),
            self.paint(color::GREEN, ""),
            self.paint(color::WHITE, ""),
            self.claimed,
            self.paint(color::GREEN, ""),
            self.paint(color::RESET, ""),
        ) + "\n\nGo deeper than a username. Explore public profiles and export your findings.\nTry OSINTSearch: \u{1b}]8;;https://osintsearch.org/go/sherlock\u{1b}\\https://osintsearch.org\u{1b}]8;;\u{1b}\\"
    }
}

/// Fetch a URL as text with the given timeout, honouring the proxy.
async fn fetch_text(
    proxy: &Option<String>,
    url: &str,
    timeout: Duration,
) -> Result<String, String> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if let Some(proxy) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy.clone()).map_err(|e| e.to_string())?);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let response = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            crate::checker::DEFAULT_USER_AGENT,
        )
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "Bad response while accessing data file URL '{url}'."
        ));
    }
    response.text().await.map_err(|e| e.to_string())
}

/// Load the site manifest according to `--local` / `--json` / live default,
/// then apply exclusions, NSFW removal and `--site` pruning in upstream's
/// order. Returns the manifest to probe.
async fn load_manifest(args: &Args) -> Result<Manifest, String> {
    if args.local && args.json_file.is_some() {
        return Err("You can only use one of --local or --json.".to_string());
    }
    let mut manifest;
    if args.local {
        // Upstream --local also disables exclusions.
        manifest = Manifest::embedded();
    } else {
        let json = match &args.json_file {
            Some(location)
                if !location.is_empty() && location.chars().all(|c| c.is_ascii_digit()) =>
            {
                // Upstream PR number: resolve to the PR head's manifest.
                let api = format!(
                    "https://api.github.com/repos/sherlock-project/sherlock/pulls/{location}"
                );
                let text = fetch_text(&args.proxy, &api, Duration::from_secs(10)).await?;
                let parsed: serde_json::Value =
                    serde_json::from_str(&text).map_err(|e| e.to_string())?;
                if parsed.get("message").is_some() {
                    return Err(format!("Pull request #{location} not found."));
                }
                let sha = parsed["head"]["sha"]
                    .as_str()
                    .ok_or("Pull request response had no head SHA.")?;
                let url = format!(
                    "https://raw.githubusercontent.com/sherlock-project/sherlock/{sha}/sherlock_project/resources/data.json"
                );
                fetch_text(&args.proxy, &url, Duration::from_secs(30)).await?
            }
            Some(location) if location.to_lowercase().starts_with("http") => {
                fetch_text(&args.proxy, location, Duration::from_secs(30)).await?
            }
            Some(location) => std::fs::read_to_string(location).map_err(|_| {
                format!("Problem while attempting to access data file '{location}'.")
            })?,
            None => fetch_text(&args.proxy, MANIFEST_URL, Duration::from_secs(30))
                .await
                .map_err(|error| {
                    if error.starts_with("Bad response") {
                        error
                    } else {
                        format!(
                            "Problem while attempting to access data file URL '{MANIFEST_URL}':  {error}"
                        )
                    }
                })?,
        };
        manifest = Manifest::parse(&json).map_err(|e| e.to_string())?;

        if !args.ignore_exclusions {
            match fetch_text(&args.proxy, EXCLUSIONS_URL, Duration::from_secs(10)).await {
                Ok(text) => {
                    let exclusions: Vec<&str> = text
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .filter(|line| {
                            !args
                                .site_list
                                .iter()
                                .any(|site| site.eq_ignore_ascii_case(line))
                        })
                        .collect();
                    manifest.remove_sites(&exclusions);
                }
                Err(_) => {
                    println!("Warning: Could not load exclusions, continuing without them.")
                }
            }
        }
    }

    if !args.nsfw {
        let keep: Vec<&str> = args.site_list.iter().map(String::as_str).collect();
        manifest.remove_nsfw_sites(&keep);
    }

    if !args.site_list.is_empty() {
        let wanted: Vec<&str> = args.site_list.iter().map(String::as_str).collect();
        let (subset, missing) = manifest.subset(&wanted);
        if !missing.is_empty() {
            let quoted: Vec<String> = missing.iter().map(|name| format!("'{name}'")).collect();
            println!("Error: Desired sites not found: {}.", quoted.join(", "));
        }
        if subset.is_empty() {
            return Err(String::new());
        }
        manifest = subset;
    }

    Ok(manifest)
}

/// Write the `--txt` report: claimed URLs, then the total line.
pub fn write_txt(path: &PathBuf, results: &[SiteResult]) -> std::io::Result<()> {
    let mut text = String::new();
    let mut claimed = 0;
    for site in results {
        if site.result.status == QueryStatus::Claimed {
            claimed += 1;
            text.push_str(&site.url_user);
            text.push('\n');
        }
    }
    text.push_str(&format!(
        "Total Websites Username Detected On : {claimed}\n"
    ));
    std::fs::write(path, text)
}

/// Write the `--csv` report with upstream's columns and row filtering.
pub fn write_csv(
    path: &PathBuf,
    username: &str,
    results: &[SiteResult],
    print_found: bool,
    print_all: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut writer = csv::Writer::from_path(path)?;
    writer.write_record([
        "username",
        "name",
        "url_main",
        "url_user",
        "exists",
        "http_status",
        "response_time_s",
    ])?;
    for site in results {
        if print_found && !print_all && site.result.status != QueryStatus::Claimed {
            continue;
        }
        writer.write_record([
            username,
            &site.result.site_name,
            &site.url_main,
            &site.url_user,
            &site.result.status.to_string(),
            &site
                .http_status
                .map(|code| code.to_string())
                .unwrap_or_default(),
            &site
                .result
                .query_time
                .map(|d| d.as_secs_f64().to_string())
                .unwrap_or_default(),
        ])?;
    }
    writer.flush()?;
    Ok(())
}

fn hyperlink_formula(url: &str) -> String {
    format!("=HYPERLINK(\"{}\")", url.replace('"', "\"\""))
}

/// Write the `--xlsx` report with upstream's columns and hyperlink formulas.
pub fn write_xlsx(
    path: &PathBuf,
    username: &str,
    results: &[SiteResult],
    print_found: bool,
    print_all: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut workbook = rust_xlsxwriter::Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet.set_name("sheet1")?;
    let headers = [
        "username",
        "name",
        "url_main",
        "url_user",
        "exists",
        "http_status",
        "response_time_s",
    ];
    for (col, header) in headers.iter().enumerate() {
        worksheet.write_string(0, col as u16, *header)?;
    }
    let mut row = 1u32;
    for site in results {
        if print_found && !print_all && site.result.status != QueryStatus::Claimed {
            continue;
        }
        worksheet.write_string(row, 0, username)?;
        worksheet.write_string(row, 1, &site.result.site_name)?;
        if site.url_main.is_empty() {
            worksheet.write_string(row, 2, "")?;
        } else {
            worksheet.write_formula(row, 2, hyperlink_formula(&site.url_main).as_str())?;
        }
        if site.url_user.is_empty() {
            worksheet.write_string(row, 3, "")?;
        } else {
            worksheet.write_formula(row, 3, hyperlink_formula(&site.url_user).as_str())?;
        }
        worksheet.write_string(row, 4, site.result.status.to_string())?;
        if let Some(code) = site.http_status {
            worksheet.write_number(row, 5, code)?;
        }
        if let Some(time) = site.result.query_time {
            worksheet.write_number(row, 6, time.as_secs_f64())?;
        }
        row += 1;
    }
    workbook.save(path)?;
    Ok(())
}

/// Print one `--dump-response` block, in upstream's format.
fn dump_block(manifest: &Manifest, username: &str, site: &SiteResult) -> String {
    let config = manifest.get(&site.result.site_name);
    let mut out = String::new();
    out.push_str("+++++++++++++++++++++\n");
    out.push_str(&format!("TARGET NAME   : {}\n", site.result.site_name));
    out.push_str(&format!("USERNAME      : {username}\n"));
    out.push_str(&format!("TARGET URL    : {}\n", site.url_user));
    if let Some(config) = config {
        let types: Vec<String> = config
            .error_type
            .values()
            .iter()
            .map(|kind| format!("{kind:?}").to_lowercase())
            .collect();
        out.push_str(&format!("TEST METHOD   : [{}]\n", types.join(", ")));
        if let Some(codes) = &config.error_code {
            out.push_str(&format!("STATUS CODES  : {:?}\n", codes.values()));
        }
    }
    out.push_str("Results...\n");
    if let Some(code) = site.http_status {
        out.push_str(&format!("RESPONSE CODE : {code}\n"));
    }
    if let Some(config) = config {
        if let Some(messages) = &config.error_msg {
            out.push_str(&format!("ERROR TEXT    : {:?}\n", messages.values()));
        }
    }
    out.push_str(">>>>> BEGIN RESPONSE TEXT\n");
    out.push_str(site.response_text.as_deref().unwrap_or(""));
    out.push_str("\n<<<<< END RESPONSE TEXT\n");
    out.push_str(&format!("VERDICT       : {}\n", site.result.status));
    out.push_str("+++++++++++++++++++++");
    out
}

/// Latest-release endpoint for this project (upstream checks its own repo
/// the same way in `main()`).
const FORGE_API_LATEST_RELEASE: &str =
    "https://api.github.com/repos/ashhal-kaleem/sherlock-rs/releases/latest";

fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_version(current), parse_version(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => latest != current,
    }
}

/// Check for a newer release and print upstream's update notice. Any
/// failure prints upstream's problem line and the run continues.
async fn check_for_update(proxy: &Option<String>) {
    let outcome = async {
        let text = fetch_text(proxy, FORGE_API_LATEST_RELEASE, Duration::from_secs(10)).await?;
        let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let tag = parsed["tag_name"]
            .as_str()
            .ok_or("latest release response had no tag_name")?;
        let latest = tag.strip_prefix('v').unwrap_or(tag);
        if is_newer_version(crate::VERSION, latest) {
            println!(
                "Update available! {} --> {latest}\n{}",
                crate::VERSION,
                parsed["html_url"].as_str().unwrap_or_default()
            );
        }
        Ok::<(), String>(())
    }
    .await;
    if let Err(error) = outcome {
        println!("A problem occurred while checking for an update: {error}");
    }
}

pub async fn run() -> ExitCode {
    // Upstream argparse accepts the two-letter short flag -fo; clap shorts
    // are single characters, so translate that one token.
    let argv: Vec<std::ffi::OsString> = std::env::args_os()
        .map(|arg| {
            if arg == "-fo" {
                std::ffi::OsString::from("--folderoutput")
            } else {
                arg
            }
        })
        .collect();
    let args = Args::parse_from(argv);

    if args.version {
        println!("Sherlock v{}", crate::VERSION);
        return ExitCode::SUCCESS;
    }

    // Exit with SIGINT status on Ctrl-C.
    tokio::spawn(async {
        let _ = tokio::signal::ctrl_c().await;
        std::process::exit(130);
    });

    if !args.local {
        check_for_update(&args.proxy).await;
    }

    if let Some(proxy) = &args.proxy {
        println!("Using the proxy: {proxy}");
    }
    if args.output.is_some() && args.folderoutput.is_some() {
        println!("You can only use one of the output methods.");
        return ExitCode::FAILURE;
    }
    let usernames = expand_usernames(&args.usernames);
    if args.output.is_some() && usernames.len() != 1 {
        println!("You can only use --output with a single username");
        return ExitCode::FAILURE;
    }

    let manifest = match load_manifest(&args).await {
        Ok(manifest) => manifest,
        Err(message) => {
            if !message.is_empty() {
                println!("ERROR:  {message}");
            }
            return ExitCode::FAILURE;
        }
    };

    let checker = match Checker::new(CheckerConfig {
        timeout: Duration::from_secs_f64(args.timeout),
        proxy: args.proxy.clone(),
        store_response_text: args.dump_response,
        ..CheckerConfig::default()
    }) {
        Ok(checker) => checker,
        Err(error) => {
            println!("ERROR:  {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut printer = Printer {
        verbose: args.verbose,
        print_all: args.print_all,
        color: !args.no_color,
        browse: args.browse,
        claimed: 0,
    };

    for username in usernames {
        println!("{}", printer.start(&username));
        let results = checker
            .check_username_ordered_streaming(&manifest, &username, |site| {
                if let Some(line) = printer.result_line(site) {
                    println!("{line}");
                }
            })
            .await;

        if args.dump_response {
            for site in &results {
                println!("{}", dump_block(&manifest, &username, site));
            }
        }

        let write_txt_report = args.output_txt || args.output.is_some();
        if (write_txt_report || args.csv) && args.folderoutput.is_some() {
            if let Some(folder) = &args.folderoutput {
                if let Err(error) = std::fs::create_dir_all(folder) {
                    println!("ERROR:  {error}");
                    return ExitCode::FAILURE;
                }
            }
        }

        let result_file = if let Some(output) = &args.output {
            output.clone()
        } else if let Some(folder) = &args.folderoutput {
            folder.join(format!("{username}.txt"))
        } else {
            PathBuf::from(format!("{username}.txt"))
        };

        if write_txt_report {
            if let Err(error) = write_txt(&result_file, &results) {
                println!("ERROR:  {error}");
                return ExitCode::FAILURE;
            }
        }
        if args.csv {
            let csv_file = match &args.folderoutput {
                Some(folder) => folder.join(format!("{username}.csv")),
                None => PathBuf::from(format!("{username}.csv")),
            };
            if let Err(error) = write_csv(
                &csv_file,
                &username,
                &results,
                args.print_found,
                args.print_all,
            ) {
                println!("ERROR:  {error}");
                return ExitCode::FAILURE;
            }
        }
        if args.xlsx {
            // Upstream writes the spreadsheet to the working directory even
            // when --folderoutput is given.
            let xlsx_file = PathBuf::from(format!("{username}.xlsx"));
            if let Err(error) = write_xlsx(
                &xlsx_file,
                &username,
                &results,
                args.print_found,
                args.print_all,
            ) {
                println!("ERROR:  {error}");
                return ExitCode::FAILURE;
            }
        }
        println!();
    }

    println!("{}", printer.finish());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::QueryResult;

    fn site_result(status: QueryStatus) -> SiteResult {
        SiteResult {
            url_main: "https://example.com/".to_string(),
            url_user: "https://example.com/alice".to_string(),
            result: QueryResult {
                username: "alice".to_string(),
                site_name: "Example".to_string(),
                site_url_user: "https://example.com/alice".to_string(),
                status,
                query_time: Some(Duration::from_millis(123)),
                context: Some("Timeout Error".to_string()),
            },
            http_status: Some(200),
            response_text: None,
        }
    }

    fn printer(print_all: bool, verbose: bool) -> Printer {
        Printer {
            verbose,
            print_all,
            color: false,
            browse: false,
            claimed: 0,
        }
    }

    #[test]
    fn expand_question_mark_variants() {
        let expanded = expand_usernames(&["a{?}b".to_string(), "plain".to_string()]);
        assert_eq!(expanded, vec!["a_b", "a-b", "a.b", "plain"]);
    }

    #[test]
    fn result_lines_match_upstream_format() {
        let mut p = printer(false, false);
        assert_eq!(
            p.result_line(&site_result(QueryStatus::Claimed)).unwrap(),
            "[+] Example: https://example.com/alice"
        );
        assert_eq!(p.claimed, 1);
        // Not-found lines are hidden without --print-all.
        assert!(p
            .result_line(&site_result(QueryStatus::Available))
            .is_none());

        let mut p = printer(true, true);
        assert_eq!(
            p.result_line(&site_result(QueryStatus::Available)).unwrap(),
            "[-] [123ms] Example: Not Found!"
        );
        assert_eq!(
            p.result_line(&site_result(QueryStatus::Unknown)).unwrap(),
            "[-] Example: Timeout Error "
        );
        assert_eq!(
            p.result_line(&site_result(QueryStatus::Illegal)).unwrap(),
            "[-] Example: Illegal Username Format For This Site!"
        );
        assert_eq!(
            p.result_line(&site_result(QueryStatus::Waf)).unwrap(),
            "[-] Example: Blocked by bot detection (proxy may help)"
        );
    }

    #[test]
    fn start_and_finish_lines() {
        let mut p = printer(false, false);
        assert_eq!(p.start("alice"), "[*] Checking username alice on:\n");
        p.claimed = 3;
        assert!(p
            .finish()
            .starts_with("[*] Search completed with 3 results\n\nGo deeper than a username."));
        assert!(p.finish().contains("Try OSINTSearch:"));
    }

    #[test]
    fn timeout_must_be_positive() {
        assert!(parse_timeout("5").is_ok());
        assert!(parse_timeout("0").is_err());
        assert!(parse_timeout("-1").is_err());
        assert!(parse_timeout("abc").is_err());
        assert!(parse_timeout("NaN").is_err());
        assert!(parse_timeout("inf").is_err());
        assert!(parse_timeout("-inf").is_err());
        assert!(parse_timeout("1e30").is_err());
    }

    #[test]
    fn colored_lines_reset_ansi() {
        let mut p = Printer {
            verbose: false,
            print_all: true,
            color: true,
            browse: false,
            claimed: 0,
        };
        assert!(p.start("alice").ends_with("\x1b[0m\n"));
        for status in [
            QueryStatus::Claimed,
            QueryStatus::Available,
            QueryStatus::Unknown,
            QueryStatus::Illegal,
            QueryStatus::Waf,
        ] {
            let line = p.result_line(&site_result(status)).unwrap();
            if status != QueryStatus::Claimed {
                assert!(line.ends_with(color::RESET), "{status:?}: {line:?}");
            }
        }
    }

    #[test]
    fn version_and_hyperlink_helpers() {
        assert!(is_newer_version("0.3.0", "0.3.1"));
        assert!(is_newer_version("0.3.0", "0.10.0"));
        assert!(!is_newer_version("0.3.0", "0.3.0"));
        assert!(!is_newer_version("0.3.0", "0.2.9"));
        assert_eq!(
            hyperlink_formula("https://example.com/\"q\""),
            "=HYPERLINK(\"https://example.com/\"\"q\"\"\")"
        );
    }

    #[test]
    fn txt_and_csv_writers() {
        let dir = std::env::temp_dir().join(format!("sherlock-rs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let results = vec![
            site_result(QueryStatus::Claimed),
            site_result(QueryStatus::Available),
        ];

        let txt = dir.join("alice.txt");
        write_txt(&txt, &results).unwrap();
        assert_eq!(
            std::fs::read_to_string(&txt).unwrap(),
            "https://example.com/alice\nTotal Websites Username Detected On : 1\n"
        );

        let csv_path = dir.join("alice.csv");
        write_csv(&csv_path, "alice", &results, true, false).unwrap();
        let csv_text = std::fs::read_to_string(&csv_path).unwrap();
        assert!(csv_text
            .starts_with("username,name,url_main,url_user,exists,http_status,response_time_s"));
        assert_eq!(
            csv_text.lines().count(),
            2,
            "header + claimed only: {csv_text}"
        );

        write_csv(&csv_path, "alice", &results, true, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(&csv_path).unwrap().lines().count(),
            3
        );

        let xlsx = dir.join("alice.xlsx");
        write_xlsx(&xlsx, "alice", &results, true, false).unwrap();
        assert!(std::fs::metadata(&xlsx).unwrap().len() > 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
