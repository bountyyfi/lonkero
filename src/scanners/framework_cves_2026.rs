// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! Framework fingerprinting and 2026 advisory checks.
//!
//! Covers Next.js (version from the client bundle, Server Action enumeration, route discovery),
//! WordPress, Drupal, Ruby on Rails, Apache Tomcat, Spring Boot, FastAPI/Starlette and Laravel.
//!
//! The checks are non-destructive. They fingerprint the framework with several independent
//! signals (so hardening plugins that strip one signal do not hide the site), read the version
//! where the target leaks it, and compare it with the fixed releases from each advisory. Where
//! the version is hidden or a WAF blocks the probes, the result says so instead of guessing.
//! No exploit payloads are sent and no Server Action is invoked.
//!
//! CVE details come from third-party write-ups. Verify against the vendor advisory before
//! reporting a finding to a customer.

use crate::http_client::{HttpClient, HttpResponse};
use crate::types::{Confidence, Severity, Vulnerability};
use anyhow::Result;
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::debug;

pub struct FrameworkCves2026Scanner {
    http_client: Arc<HttpClient>,
}

type Ver = Vec<u32>;

fn parse_ver(s: &str) -> Ver {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// true when `v` < `fixed` (missing components count as 0)
fn ver_lt(v: &[u32], fixed: &[u32]) -> bool {
    for i in 0..v.len().max(fixed.len()) {
        let a = v.get(i).copied().unwrap_or(0);
        let b = fixed.get(i).copied().unwrap_or(0);
        if a != b {
            return a < b;
        }
    }
    false
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Status {
    /// older than the fix on a supported branch
    Affected,
    /// on a branch older than every fixed branch: upstream ships no fix, likely affected
    Unsupported,
    Fixed,
}

/// Decide whether `v` is affected. `fixed` lists the first fixed release of each supported
/// branch; a branch is the first `branch_len` components.
fn branch_status(v: &[u32], fixed: &[&[u32]], branch_len: usize) -> Status {
    let prefix = |x: &[u32]| -> Ver { (0..branch_len).map(|i| x.get(i).copied().unwrap_or(0)).collect() };
    let vb = prefix(v);
    let mut highest: Option<Ver> = None;
    for f in fixed {
        let fb = prefix(f);
        if fb == vb {
            return if ver_lt(v, f) { Status::Affected } else { Status::Fixed };
        }
        if highest.as_ref().map(|h| ver_lt(h, &fb)).unwrap_or(true) {
            highest = Some(fb);
        }
    }
    match highest {
        Some(h) if ver_lt(&vb, &h) => Status::Unsupported,
        _ => Status::Fixed,
    }
}

fn header<'a>(r: &'a HttpResponse, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// A response that is a WAF / hardening-plugin block page, not an answer from the application.
fn is_waf_block(r: &HttpResponse) -> bool {
    let b = r.body.to_lowercase();
    let server = header(r, "server").unwrap_or("").to_lowercase();
    let marker = b.contains("wordfence")
        || b.contains("sucuri")
        || b.contains("attention required")
        || b.contains("access denied")
        || b.contains("request blocked")
        || b.contains("incapsula")
        || b.contains("mod_security")
        || b.contains("you do not have permission")
        || header(r, "x-sucuri-id").is_some()
        || header(r, "cf-mitigated").is_some()
        || server.contains("sucuri");
    matches!(r.status_code, 403 | 406 | 418 | 429 | 503 | 999) && (marker || r.body.len() < 2000)
}

/// Most frequent value among regex captures.
fn most_common(re: &Regex, text: &str) -> Option<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for c in re.captures_iter(text) {
        *counts.entry(c[1].to_string()).or_default() += 1;
    }
    counts.into_iter().max_by_key(|(_, n)| *n).map(|(v, _)| v)
}

impl FrameworkCves2026Scanner {
    pub fn new(http_client: Arc<HttpClient>) -> Self {
        Self { http_client }
    }

    fn origin(target: &str) -> String {
        match url::Url::parse(target) {
            Ok(u) => format!(
                "{}://{}{}",
                u.scheme(),
                u.host_str().unwrap_or(""),
                u.port().map(|p| format!(":{}", p)).unwrap_or_default()
            ),
            Err(_) => target.trim_end_matches('/').to_string(),
        }
    }

    async fn get(&self, url: &str) -> Option<HttpResponse> {
        self.http_client.get(url).await.ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn finding(
        kind: &str,
        cve: &str,
        severity: Severity,
        confidence: Confidence,
        url: &str,
        description: String,
        evidence: String,
        cwe: &str,
        remediation: &str,
    ) -> Vulnerability {
        let cvss = match severity {
            Severity::Critical => 9.0,
            Severity::High => 7.5,
            Severity::Medium => 5.3,
            Severity::Low => 3.0,
            _ => 0.0,
        };
        Vulnerability {
            id: format!("fw2026_{}_{}", cve.to_lowercase().replace([' ', '/'], "_"), uuid::Uuid::new_v4().simple()),
            vuln_type: format!("{} - {}", kind, cve),
            severity,
            confidence,
            category: "Known Vulnerability".to_string(),
            url: url.to_string(),
            // distinct per CVE so the deduplicator keeps every advisory on the same URL
            parameter: Some(cve.to_string()),
            payload: cve.to_string(),
            description,
            evidence: Some(evidence),
            cwe: cwe.to_string(),
            cvss,
            verified: false,
            false_positive: false,
            remediation: remediation.to_string(),
            discovered_at: chrono::Utc::now().to_rfc3339(),
            ml_confidence: None,
            ml_data: None,
        }
    }

    /// Version-based finding with confidence derived from the branch status.
    #[allow(clippy::too_many_arguments)]
    fn version_finding(
        status: Status,
        product: &str,
        version: &str,
        kind: &str,
        cve: &str,
        severity: Severity,
        url: &str,
        fixed_text: &str,
        detail: &str,
        cwe: &str,
        how: &str,
    ) -> Option<Vulnerability> {
        let (confidence, note) = match status {
            Status::Fixed => return None,
            Status::Affected => (Confidence::Medium, ""),
            Status::Unsupported => (
                Confidence::Low,
                " This branch is older than every fixed branch, so upstream may not ship a fix for it; it is likely affected.",
            ),
        };
        Some(Self::finding(
            kind,
            cve,
            severity,
            confidence,
            url,
            format!(
                "{} {} is older than the fixed release ({}). {}{}",
                product, version, fixed_text, detail, note
            ),
            format!("Detected {} version {} via {}", product, version, how),
            cwe,
            &format!("Upgrade {} to {} or later.", product, fixed_text),
        ))
    }

    fn unknown_version(product: &str, url: &str, why: &str, cves: &str) -> Vulnerability {
        Self::finding(
            &format!("{} detected, version not determined", product),
            cves,
            Severity::Info,
            Confidence::Low,
            url,
            format!(
                "{} was fingerprinted but its version could not be read ({}). The advisories {} cannot be ruled in or out remotely; verify the deployed version.",
                product, why, cves
            ),
            format!("{} fingerprint present; version hidden or probes blocked", product),
            "CWE-200",
            "Check the deployed version against the vendor advisories.",
        )
    }

    pub async fn scan(&self, target: &str) -> Result<(Vec<Vulnerability>, usize)> {
        let base = Self::origin(target);
        let mut out = Vec::new();
        let mut tests = 1;
        let Some(home) = self.get(&base).await else {
            debug!("framework_cves_2026: {} unreachable", base);
            return Ok((out, tests));
        };
        // One unknown path: Tomcat / Spring / Rails error pages identify themselves here.
        tests += 1;
        let nonce = format!("{}/lonkero-{}", base, uuid::Uuid::new_v4().simple());
        let err404 = self.get(&nonce).await;

        let (v, t) = self.check_wordpress(&base, &home).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_drupal(&base, &home).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_rails(&base, &home, err404.as_ref()).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_tomcat(&base, &home, err404.as_ref()).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_spring(&base, err404.as_ref()).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_fastapi(&base, &home).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_laravel(&base, &home).await;
        out.extend(v);
        tests += t;
        let (v, t) = self.check_nextjs(&base, &home).await;
        out.extend(v);
        tests += t;
        Ok((out, tests))
    }

    // ------------------------------------------------------------------ WordPress

    async fn check_wordpress(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let hb = home.body.to_lowercase();

        // Detection: independent signals, so removing one (or renaming wp-content) does not hide the site.
        let mut signals: Vec<&str> = Vec::new();
        if hb.contains("/wp-content/") || hb.contains("/wp-includes/") {
            signals.push("wp-content/wp-includes paths");
        }
        if hb.contains("api.w.org") || header(home, "link").map(|l| l.contains("api.w.org")).unwrap_or(false) {
            signals.push("REST API discovery link (api.w.org)");
        }
        if hb.contains("name=\"generator\" content=\"wordpress") {
            signals.push("generator meta tag");
        }
        tests += 2;
        let wp_json = self.get(&format!("{}/wp-json/", base)).await;
        if let Some(r) = &wp_json {
            if r.status_code == 200 && r.body.contains("\"namespaces\"") && r.body.contains("wp/v2") {
                signals.push("/wp-json/ index");
            }
        }
        let login = self.get(&format!("{}/wp-login.php", base)).await;
        let mut waf_blocked = login.as_ref().map(is_waf_block).unwrap_or(false);
        if let Some(r) = &login {
            let b = r.body.to_lowercase();
            if r.status_code == 200 && (b.contains("user_login") || b.contains("wp-submit") || b.contains("wordpress")) {
                signals.push("wp-login.php");
            }
        }
        if signals.is_empty() {
            return (out, tests);
        }
        if let Some(r) = &wp_json {
            waf_blocked |= is_waf_block(r);
        }

        // Version: generator -> core asset ?ver= -> OPML -> feed -> readme
        let mut version: Option<(String, &str)> = None;
        if let Some(c) = Regex::new(r#"(?i)content=["']WordPress\s+(\d+(?:\.\d+){1,2})"#).unwrap().captures(&home.body) {
            version = Some((c[1].to_string(), "generator meta tag"));
        }
        if version.is_none() {
            // Core assets carry the core version as ?ver=; plugins/themes carry their own, so
            // only count files under wp-includes / wp-admin.
            let re = Regex::new(r#"/wp-(?:includes|admin)/[^"'\s>]*?\?(?:[^"'\s>]*&(?:amp;|#038;)?)?ver=(\d+\.\d+(?:\.\d+)?)"#).unwrap();
            if let Some(v) = most_common(&re, &home.body) {
                version = Some((v, "core asset ?ver= parameter"));
            }
        }
        if version.is_none() {
            tests += 3;
            if let Some(r) = self.get(&format!("{}/wp-links-opml.php", base)).await {
                if let Some(c) = Regex::new(r#"generator="WordPress/(\d+\.\d+(?:\.\d+)?)""#).unwrap().captures(&r.body) {
                    version = Some((c[1].to_string(), "wp-links-opml.php"));
                }
            }
            if version.is_none() {
                if let Some(r) = self.get(&format!("{}/feed/", base)).await {
                    if let Some(c) = Regex::new(r"wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)").unwrap().captures(&r.body) {
                        version = Some((c[1].to_string(), "RSS feed generator"));
                    }
                }
            }
            if version.is_none() {
                if let Some(r) = self.get(&format!("{}/readme.html", base)).await {
                    if let Some(c) = Regex::new(r"(?i)Version\s+(\d+\.\d+(?:\.\d+)?)").unwrap().captures(&r.body) {
                        version = Some((c[1].to_string(), "readme.html"));
                    }
                }
            }
        }

        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                // 4.7 .. 7.1.x are in scope; branches 4.7-7.0 only receive backports
                if !ver_lt(&pv, &[4, 7]) {
                    let latest = pv.first() == Some(&7) && pv.get(1) == Some(&1);
                    let conf = |_: ()| if latest { Confidence::Medium } else { Confidence::Low };
                    let note = if latest { "" } else { " Older branches received backports, so confirm the exact patched release for this branch." };
                    if ver_lt(&pv, &[7, 1, 4]) {
                        out.push(Self::finding(
                            "WordPress core upgrade race condition (RCE)",
                            "CVE-2026-119977",
                            Severity::High,
                            conf(()),
                            base,
                            format!("WordPress {} is older than 7.1.4. A race condition in core's update process can allow code execution while an upgrade runs. Reported as exploited in the wild (CISA KEV).{}", v, note),
                            format!("WordPress {} via {} (fixed 7.1.4 + branch backports)", v, how),
                            "CWE-362",
                            "Update to 7.1.4 or the latest security release of your branch; block web access to wp-content/upgrade.",
                        ));
                    }
                    if ver_lt(&pv, &[7, 1, 2]) {
                        out.push(Self::finding(
                            "WordPress core unauthenticated path traversal",
                            "CVE-2026-87902",
                            Severity::Critical,
                            conf(()),
                            base,
                            format!("WordPress {} is older than 7.1.2, which fixed an unauthenticated path traversal / file inclusion issue. Researchers disagree whether it is RCE on every install, but exploitation was seen within hours of the patch.{}", v, note),
                            format!("WordPress {} via {} (fixed 7.1.2 + branch backports)", v, how),
                            "CWE-22",
                            "Update to the latest WordPress security release for your branch.",
                        ));
                    }
                }
            }
            None => {
                let why = if waf_blocked {
                    "a WAF or hardening plugin is blocking the probes"
                } else {
                    "generator, ?ver=, OPML, feed and readme are all stripped"
                };
                out.push(Self::unknown_version("WordPress", base, why, "CVE-2026-119977 / CVE-2026-87902"));
            }
        }

        // Exposure that the upgrade race relies on
        tests += 1;
        let probe = format!("{}/wp-content/upgrade/", base);
        if let Some(r) = self.get(&probe).await {
            if r.status_code == 200 && r.body.to_lowercase().contains("index of") {
                out.push(Self::finding(
                    "WordPress upgrade directory listing exposed",
                    "CVE-2026-119977",
                    Severity::Medium,
                    Confidence::High,
                    &probe,
                    "wp-content/upgrade/ is directly browsable. The upgrade-time race condition uses files in this directory; blocking web access is the recommended interim mitigation.".to_string(),
                    format!("GET {} -> 200 with directory index", probe),
                    "CWE-548",
                    "Deny web access to wp-content/upgrade and disable directory indexing.",
                ));
            }
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Drupal

    async fn check_drupal(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let hb = home.body.to_lowercase();
        let mut signals = hb.contains("drupal-settings-json")
            || hb.contains("name=\"generator\" content=\"drupal")
            || hb.contains("data-drupal-selector")
            || hb.contains("/sites/default/files/")
            || header(home, "x-generator").map(|g| g.to_lowercase().contains("drupal")).unwrap_or(false)
            || header(home, "x-drupal-cache").is_some()
            || header(home, "x-drupal-dynamic-cache").is_some();
        tests += 1;
        let js = self.get(&format!("{}/core/misc/drupal.js", base)).await;
        if let Some(r) = &js {
            if r.status_code == 200 && r.body.contains("Drupal") {
                signals = true;
            }
        }
        if !signals {
            return (out, tests);
        }

        // Version: core assets carry ?v=<version>; CHANGELOG.txt on older sites
        let mut version: Option<(String, &str)> = None;
        let re = Regex::new(r#"/core/[^"'\s>]*\.(?:js|css)\?[^"'\s>]*?v=(\d+\.\d+\.\d+)"#).unwrap();
        if let Some(v) = most_common(&re, &home.body) {
            version = Some((v, "core asset ?v= parameter"));
        }
        if version.is_none() {
            tests += 1;
            if let Some(r) = self.get(&format!("{}/core/CHANGELOG.txt", base)).await {
                if r.status_code == 200 {
                    if let Some(c) = Regex::new(r"(?m)^Drupal (\d+\.\d+\.\d+),").unwrap().captures(&r.body) {
                        version = Some((c[1].to_string(), "core/CHANGELOG.txt"));
                    }
                }
            }
        }

        let fixed_017: &[&[u32]] = &[&[10, 6, 22], &[11, 3, 22], &[11, 4, 13]];
        let fixed_019: &[&[u32]] = &[&[10, 6, 23], &[11, 3, 23], &[11, 4, 14]];
        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, fixed_017, 2), "Drupal", v,
                    "Drupal core installer remote code execution (SA-CORE-2026-017)", "CVE-2026-132165",
                    Severity::Critical, base, "10.6.22 / 11.3.22 / 11.4.13",
                    "install.php lets an unauthenticated attacker reinstall a configured site; exploited in the wild.", "CWE-284", how,
                ) { out.push(f); }
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, fixed_019, 2), "Drupal", v,
                    "Drupal core installer access bypass (SA-CORE-2026-019)", "CVE-2026-136716",
                    Severity::High, base, "10.6.23 / 11.3.23 / 11.4.14",
                    "Site takeover in unusual or incomplete install states; exploited in the wild.", "CWE-284", how,
                ) { out.push(f); }
            }
            None => out.push(Self::unknown_version("Drupal", base, "no core ?v= parameter or CHANGELOG.txt", "CVE-2026-132165 / CVE-2026-136716")),
        }

        // Exposed installer is a direct finding regardless of version.
        for path in ["/core/install.php", "/install.php"] {
            tests += 1;
            let url = format!("{}{}", base, path);
            let Some(r) = self.get(&url).await else { continue };
            if r.status_code != 200 {
                continue;
            }
            let b = r.body.to_lowercase();
            let installer = b.contains("choose language")
                || b.contains("select an installation profile")
                || b.contains("verify requirements")
                || b.contains("set up database");
            let already = b.contains("already installed") || b.contains("site is already");
            if installer && !already {
                out.push(Self::finding(
                    "Drupal installer reachable on a live site",
                    "CVE-2026-132165 / CVE-2026-136716",
                    Severity::Critical,
                    Confidence::High,
                    &url,
                    "The Drupal installer answers with the installation wizard. SA-CORE-2026-017 and -019 abuse exactly this and are reported exploited in the wild. A live site must never serve the wizard.".to_string(),
                    format!("GET {} -> 200, installer markers present", url),
                    "CWE-284",
                    "Update Drupal core, block install.php at the web server, and treat the site as possibly compromised.",
                ));
                break;
            } else if installer && already {
                out.push(Self::finding(
                    "Drupal install.php reachable (already installed)",
                    "CVE-2026-132165",
                    Severity::Low,
                    Confidence::Medium,
                    &url,
                    "install.php answers on an installed site. Not exploitable alone, but it is the entry point of SA-CORE-2026-017/019.".to_string(),
                    format!("GET {} -> 200, 'already installed' message", url),
                    "CWE-284",
                    "Block install.php at the web server and update Drupal core.",
                ));
                break;
            }
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Rails

    async fn check_rails(&self, base: &str, home: &HttpResponse, err404: Option<&HttpResponse>) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let cookies = header(home, "set-cookie").unwrap_or("").to_lowercase();
        let mut signals = 0;
        if home.body.contains("name=\"csrf-param\" content=\"authenticity_token\"") {
            signals += 2;
        }
        if header(home, "x-request-id").is_some() && header(home, "x-runtime").is_some() {
            signals += 2;
        }
        if Regex::new(r"_[a-z0-9_]+_session=[A-Za-z0-9%_\-]{40,}").unwrap().is_match(&cookies) {
            signals += 1;
        }
        if header(home, "x-powered-by").map(|p| p.to_lowercase().contains("phusion passenger")).unwrap_or(false) {
            signals += 1;
        }
        if home.body.contains("/assets/application-") || home.body.contains("data-turbo") || home.body.contains("turbolinks") {
            signals += 1;
        }
        if err404.map(|r| r.body.contains("Routing Error") || r.body.contains("ActionController")).unwrap_or(false) {
            signals += 3;
        }
        if signals < 2 {
            return (out, tests);
        }

        // Version: dev info page, error page, exposed Gemfile.lock
        let mut version: Option<(String, String)> = None;
        let mut lock_url = String::new();
        if let Some(r) = err404 {
            if let Some(c) = Regex::new(r"Rails version:?\s*(?:</[^>]+>\s*<[^>]+>\s*)?(\d+\.\d+\.\d+(?:\.\d+)?)").unwrap().captures(&r.body) {
                version = Some((c[1].to_string(), "development error page".to_string()));
            }
        }
        if version.is_none() {
            tests += 2;
            if let Some(r) = self.get(&format!("{}/rails/info/properties", base)).await {
                if let Some(c) = Regex::new(r"Rails version[^0-9]{0,40}(\d+\.\d+\.\d+(?:\.\d+)?)").unwrap().captures(&r.body) {
                    version = Some((c[1].to_string(), "/rails/info/properties".to_string()));
                }
            }
            lock_url = format!("{}/Gemfile.lock", base);
            if version.is_none() {
                if let Some(r) = self.get(&lock_url).await {
                    if r.status_code == 200 {
                        if let Some(c) = Regex::new(r"(?m)^\s{4}rails \((\d+(?:\.\d+){1,3})\)").unwrap().captures(&r.body) {
                            version = Some((c[1].to_string(), "exposed Gemfile.lock".to_string()));
                            out.push(Self::finding(
                                "Gemfile.lock publicly readable",
                                "CWE-538",
                                Severity::Medium,
                                Confidence::High,
                                &lock_url,
                                "Gemfile.lock is served over HTTP and reveals every gem version.".to_string(),
                                format!("GET {} -> 200", lock_url),
                                "CWE-538",
                                "Serve only /public; do not expose application root files.",
                            ));
                        }
                    }
                }
            }
        }

        let url = if lock_url.is_empty() { base.to_string() } else { lock_url };
        let f66066: &[&[u32]] = &[&[7, 2, 3, 2], &[8, 0, 5, 1], &[8, 1, 3, 1]];
        let f_late: &[&[u32]] = &[&[8, 0, 5, 2], &[8, 1, 4, 1]];
        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                // 7.2 branch key is two components so 7.2.x and 8.x are handled separately
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, f66066, 2), "Rails", v,
                    "Rails Active Storage variant processing file read / RCE", "CVE-2026-66066",
                    Severity::Critical, &url, "7.2.3.2 / 8.0.5.1 / 8.1.3.1",
                    "Only apps using Active Storage image variants are exposed; libvips must be >= 8.13 after patching. A public Metasploit module exists.", "CWE-22", how,
                ) { out.push(f); }
                if pv.first() == Some(&8) {
                    if let Some(f) = Self::version_finding(
                        branch_status(&pv, f_late, 2), "Rails", v,
                        "Rails Active Storage upload file write / proxy session leak", "CVE-2026-122006 / CVE-2026-126077",
                        Severity::High, &url, "8.0.5.2 / 8.1.4.1",
                        "Crafted upload file write via ImageMagick (needs mini_magick) and session cookies attached to cacheable Active Storage proxy responses.", "CWE-434", how,
                    ) { out.push(f); }
                }
            }
            None => {
                tests += 2;
                let as_url = format!("{}/rails/active_storage/blobs/redirect/lonkero/x.png", base);
                let other = format!("{}/lonkero-{}", base, uuid::Uuid::new_v4().simple());
                if let (Some(a), Some(b)) = (self.get(&as_url).await, self.get(&other).await) {
                    let routed = a.status_code != b.status_code || a.body.len().abs_diff(b.body.len()) > 64;
                    if routed && a.status_code != 200 {
                        out.push(Self::unknown_version(
                            "Rails (Active Storage routes present)", &as_url,
                            "Rails never exposes its version remotely",
                            "CVE-2026-66066 / CVE-2026-122006 / CVE-2026-126077",
                        ));
                    }
                }
            }
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Tomcat

    async fn check_tomcat(&self, base: &str, home: &HttpResponse, err404: Option<&HttpResponse>) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let server = header(home, "server").unwrap_or("").to_lowercase();
        let from_404 = err404.map(|r| r.body.contains("Apache Tomcat")).unwrap_or(false);
        let jsession = header(home, "set-cookie").map(|c| c.contains("JSESSIONID")).unwrap_or(false)
            || home.body.contains(";jsessionid=");
        let coyote = server.contains("coyote") || server.contains("tomcat");

        // Manager and docs double as detection and version sources
        tests += 2;
        let manager_url = format!("{}/manager/html", base);
        let manager = self.get(&manager_url).await;
        let manager_hit = manager.as_ref().map(|r| {
            (r.status_code == 401 && header(r, "www-authenticate").map(|h| h.to_lowercase().contains("tomcat")).unwrap_or(false))
                || r.body.contains("Tomcat Web Application Manager")
                || (r.status_code == 403 && r.body.contains("Apache Tomcat"))
        }).unwrap_or(false);
        let docs = self.get(&format!("{}/docs/", base)).await;
        let docs_hit = docs.as_ref().map(|r| r.status_code == 200 && r.body.contains("Apache Tomcat")).unwrap_or(false);

        if !(from_404 || coyote || manager_hit || docs_hit || (jsession && (coyote || from_404))) {
            return (out, tests);
        }

        let mut version: Option<(String, &str)> = None;
        let re = Regex::new(r"Apache Tomcat/(\d+\.\d+\.\d+)").unwrap();
        for (r, how) in [(err404, "error page footer"), (manager.as_ref(), "manager error page")] {
            if version.is_none() {
                if let Some(c) = r.and_then(|r| re.captures(&r.body)) {
                    version = Some((c[1].to_string(), how));
                }
            }
        }
        if version.is_none() {
            if let Some(r) = &docs {
                if let Some(c) = Regex::new(r"Apache Tomcat[^<]{0,40}?Version (\d+\.\d+\.\d+)").unwrap().captures(&r.body) {
                    version = Some((c[1].to_string(), "/docs/ page"));
                }
            }
        }

        if manager_hit {
            out.push(Self::finding(
                "Tomcat Manager application reachable",
                "CWE-284",
                Severity::Medium,
                Confidence::High,
                &manager_url,
                "The Tomcat Manager answers from the internet. It allows deploying WAR files (code execution) to anyone who guesses or phishes the credentials.".to_string(),
                format!("GET {} -> {}", manager_url, manager.as_ref().map(|r| r.status_code).unwrap_or(0)),
                "CWE-284",
                "Restrict /manager and /host-manager to an admin network or remove them.",
            ));
        }

        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                let rules: [(&str, &str, Severity, &[&[u32]], &str, &str); 4] = [
                    ("Tomcat HTTP request/response smuggling", "CVE-2026-24880", Severity::High, &[&[9, 0, 116], &[10, 1, 52], &[11, 0, 20]], "9.0.116 / 10.1.52 / 11.0.20", "CWE-444"),
                    ("Tomcat WebSocket authentication bypass", "CVE-2026-76183", Severity::High, &[&[9, 0, 122], &[10, 1, 60], &[11, 0, 26]], "9.0.122 / 10.1.60 / 11.0.26", "CWE-287"),
                    ("Tomcat follow-up security fixes", "CVE-2026-101296", Severity::Medium, &[&[9, 0, 123], &[10, 1, 61], &[11, 0, 27]], "9.0.123 / 10.1.61 / 11.0.27", "CWE-287"),
                    ("Tomcat cluster authentication bypass (partial fix only until next release)", "CVE-2026-133325", Severity::High, &[&[9, 0, 125], &[10, 1, 63], &[11, 0, 30]], "9.0.125 / 10.1.63 / 11.0.30", "CWE-287"),
                ];
                for (kind, cve, sev, fixed, fixed_text, cwe) in rules {
                    let mut st = branch_status(&pv, fixed, 2);
                    // the cluster flaw only matters when clustering is enabled; never above Low confidence
                    let cluster = cve == "CVE-2026-133325";
                    if st == Status::Affected && cluster {
                        st = Status::Unsupported;
                    }
                    if let Some(f) = Self::version_finding(
                        st, "Apache Tomcat", v, kind, cve, sev, base, fixed_text,
                        if cluster { "Only relevant if clustering (EncryptInterceptor) is enabled; the sources found list the complete fix as not yet released." } else { "" },
                        cwe, how,
                    ) { out.push(f); }
                }
            }
            None => out.push(Self::unknown_version("Apache Tomcat", base, "ServerInfo is hidden", "CVE-2026-24880 / CVE-2026-76183 / CVE-2026-101296")),
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Spring Boot

    async fn check_spring(&self, base: &str, err404: Option<&HttpResponse>) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 1;
        let actuator_url = format!("{}/actuator", base);
        let actuator = self.get(&actuator_url).await;
        let actuator_hit = actuator.as_ref().map(|r| r.status_code == 200 && r.body.contains("\"_links\"")).unwrap_or(false);
        let json_err = err404.map(|r| {
            r.body.contains("\"timestamp\"") && r.body.contains("\"status\"") && r.body.contains("\"path\"") && r.body.contains("\"error\"")
        }).unwrap_or(false);
        let whitelabel = err404.map(|r| r.body.contains("Whitelabel Error Page")).unwrap_or(false);
        if !(actuator_hit || json_err || whitelabel) {
            return (out, tests);
        }

        // Version: boot jar names appear in /actuator/env, /actuator/info or error stack traces
        let mut version: Option<(String, String)> = None;
        let re = Regex::new(r"spring-boot(?:-autoconfigure|-starter-web)?-(\d+\.\d+\.\d+)\.jar").unwrap();
        if actuator_hit {
            for p in ["env", "info", "configprops"] {
                tests += 1;
                if let Some(r) = self.get(&format!("{}/actuator/{}", base, p)).await {
                    if let Some(c) = re.captures(&r.body) {
                        version = Some((c[1].to_string(), format!("/actuator/{}", p)));
                        break;
                    }
                }
            }
        }
        if version.is_none() {
            if let Some(c) = err404.and_then(|r| re.captures(&r.body)) {
                version = Some((c[1].to_string(), "error page".to_string()));
            }
        }

        if actuator_hit {
            out.push(Self::finding(
                "Spring Boot Actuator index exposed",
                "CWE-200",
                Severity::Medium,
                Confidence::High,
                &actuator_url,
                "The Actuator endpoint index is reachable without authentication. Several 2026 advisories (CVE-2026-22731, -40976, -59414) are Actuator authorization bypasses, so exposed Actuator endpoints deserve extra scrutiny.".to_string(),
                format!("GET {} -> 200 with _links", actuator_url),
                "CWE-200",
                "Expose only health, restrict the rest to an internal port or authenticated users.",
            ));
        }

        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                let (maj, min) = (pv.first().copied().unwrap_or(0), pv.get(1).copied().unwrap_or(0));
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, &[&[3, 5, 12], &[4, 0, 4]], 2), "Spring Boot", v,
                    "Spring Boot Actuator EndpointRequest matcher bypass", "CVE-2026-22731",
                    Severity::High, base, "3.5.12 / 4.0.4",
                    "Affects 3.4.0-3.4.14, 3.5.0-3.5.11 and 4.0.0-4.0.3.", "CWE-863", how,
                ) { if maj >= 3 && min >= 4 || maj == 4 { out.push(f); } }
                if maj == 4 && min == 0 {
                    if let Some(f) = Self::version_finding(
                        branch_status(&pv, &[&[4, 0, 6]], 2), "Spring Boot", v,
                        "Spring Boot 4.0 Actuator authorization bypass", "CVE-2026-40976",
                        Severity::Critical, base, "4.0.6", "Affects 4.0.0-4.0.5.", "CWE-863", how,
                    ) { out.push(f); }
                }
                if maj >= 2 {
                    if let Some(f) = Self::version_finding(
                        branch_status(&pv, &[&[4, 0, 10], &[4, 1, 3]], 2), "Spring Boot", v,
                        "Spring Boot Actuator trailing-slash / Cloud Foundry auth bypass", "CVE-2026-59414",
                        Severity::Critical, base, "4.0.10 / 4.1.3",
                        "Open-source fixes exist only on 4.x; 3.x and 2.7 are affected with fixes for enterprise support only.", "CWE-863", how,
                    ) { out.push(f); }
                }
            }
            None => out.push(Self::unknown_version("Spring Boot", base, "no spring-boot jar name in Actuator output or error pages", "CVE-2026-22731 / CVE-2026-40976 / CVE-2026-59414")),
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ FastAPI / Starlette

    async fn check_fastapi(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 2;
        let openapi_url = format!("{}/openapi.json", base);
        let openapi = self.get(&openapi_url).await;
        let docs = self.get(&format!("{}/docs", base)).await;
        let openapi_hit = openapi.as_ref().map(|r| {
            r.status_code == 200 && r.body.contains("\"openapi\"") && r.body.contains("\"paths\"")
        }).unwrap_or(false);
        let docs_fastapi = docs.as_ref().map(|r| {
            r.status_code == 200 && r.body.contains("swagger-ui") && (r.body.contains("/openapi.json") || r.body.contains("FastAPI"))
        }).unwrap_or(false);
        let server = header(home, "server").unwrap_or("").to_lowercase();
        let asgi = server.contains("uvicorn") || server.contains("hypercorn") || server.contains("granian");
        // FastAPI's validation errors have a recognisable shape
        tests += 1;
        let probe = self.get(&format!("{}/openapi.json?lonkero=1", base)).await;
        let _ = probe;
        if !(docs_fastapi || (openapi_hit && (asgi || docs_fastapi))) && !(asgi && openapi_hit) {
            return (out, tests);
        }
        if openapi_hit {
            out.push(Self::finding(
                "OpenAPI schema publicly exposed",
                "CWE-200",
                Severity::Low,
                Confidence::High,
                &openapi_url,
                "The full API schema is served without authentication, listing every route and parameter for an attacker.".to_string(),
                format!("GET {} -> 200", openapi_url),
                "CWE-200",
                "Disable /docs, /redoc and /openapi.json in production or require authentication.",
            ));
        }
        out.push(Self::finding(
            "FastAPI/Starlette detected, Starlette version not exposed",
            "CVE-2026-48710",
            Severity::Medium,
            Confidence::Low,
            base,
            "CVE-2026-48710 ('BadHost') lets a crafted Host header make request.url differ from the routed path in Starlette < 1.0.1, which bypasses path-based auth checks in FastAPI apps that read request.url. CISA lists it as exploited. Starlette's version is never exposed remotely; exploitability also depends on application code.".to_string(),
            "FastAPI fingerprint (/docs or /openapi.json); Starlette version unknown".to_string(),
            "CWE-290",
            "Confirm `pip show starlette` >= 1.0.1 in the deployed image, and do not authorize on request.url.path.",
        ));
        (out, tests)
    }

    // ------------------------------------------------------------------ Laravel

    async fn check_laravel(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let cookies = header(home, "set-cookie").unwrap_or("").to_lowercase();
        let signal = cookies.contains("laravel_session") || cookies.contains("xsrf-token") && home.body.contains("csrf-token");
        tests += 2;
        let mut version: Option<(String, String)> = None;
        let re = Regex::new(r#""name":\s*"laravel/framework",\s*"version":\s*"v?(\d+\.\d+\.\d+)""#).unwrap();
        let mut leaked = false;
        for p in ["/composer.lock", "/vendor/composer/installed.json"] {
            if let Some(r) = self.get(&format!("{}{}", base, p)).await {
                if r.status_code == 200 {
                    if let Some(c) = re.captures(&r.body) {
                        version = Some((c[1].to_string(), p.to_string()));
                        leaked = true;
                        out.push(Self::finding(
                            "Composer dependency file publicly readable",
                            "CWE-538",
                            Severity::Medium,
                            Confidence::High,
                            &format!("{}{}", base, p),
                            "Dependency versions are readable over HTTP, which gives attackers an exact patch-level target list.".to_string(),
                            format!("GET {}{} -> 200", base, p),
                            "CWE-538",
                            "Serve only the public/ directory.",
                        ));
                        break;
                    }
                }
            }
        }
        if !signal && !leaked {
            return (out, tests);
        }
        match &version {
            Some((v, how)) => {
                let pv = parse_ver(v);
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, &[&[12, 68, 0], &[13, 29, 0]], 1), "Laravel", v,
                    "Laravel TokenGuard authentication bypass", "CVE-2026-114509",
                    Severity::High, base, "12.68.0 / 13.29.0", "Rated critical (CVSS 4.0 9.2) by the CNA.", "CWE-287", how,
                ) { out.push(f); }
                if let Some(f) = Self::version_finding(
                    branch_status(&pv, &[&[12, 73, 0], &[13, 43, 0]], 1), "Laravel", v,
                    "Laravel validation / query-logic issues", "CVE-2026-142624 / CVE-2026-142637",
                    Severity::Medium, base, "12.73.0 / 13.43.0", "Validation bypass and query logic injection in database validation rules.", "CWE-20", how,
                ) { out.push(f); }
            }
            None => out.push(Self::unknown_version("Laravel", base, "composer.lock not exposed", "CVE-2026-114509 / CVE-2026-142624")),
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Next.js

    /// Fetch the page's `/_next/static/*.js` bundles (cap 14) so version, Server Action IDs and
    /// routes can be read from them.
    async fn next_scripts(&self, base: &str, home: &HttpResponse) -> Vec<String> {
        let re = Regex::new(r#"["'(](/_next/static/[^"'\s)>]+?\.js)"#).unwrap();
        let mut seen: Vec<String> = Vec::new();
        for c in re.captures_iter(&home.body) {
            let p = c[1].to_string();
            if !seen.contains(&p) {
                seen.push(p);
            }
        }
        // main/webpack bundles carry the version string, so fetch those first
        seen.sort_by_key(|p| !(p.contains("main") || p.contains("webpack") || p.contains("framework")));
        let mut bodies = Vec::new();
        for p in seen.into_iter().take(14) {
            if let Some(r) = self.get(&format!("{}{}", base, p)).await {
                if r.status_code == 200 {
                    bodies.push(r.body);
                }
            }
        }
        bodies
    }

    /// Next.js version from the client bundle (`window.next = { version: "15.5.9" }`).
    pub async fn nextjs_version(&self, target: &str) -> Option<String> {
        let base = Self::origin(target);
        let home = self.get(&base).await?;
        let scripts = self.next_scripts(&base, &home).await;
        Self::version_from_bundles(&scripts)
    }

    fn version_from_bundles(scripts: &[String]) -> Option<String> {
        let res = [
            Regex::new(r#"window\.next\s*=\s*\{\s*version\s*:\s*"(\d+\.\d+\.\d+[^"]*)""#).unwrap(),
            Regex::new(r#"version\s*:\s*"(\d+\.\d+\.\d+(?:-[a-z]+\.\d+)?)"\s*,\s*appDir"#).unwrap(),
            Regex::new(r#"next@(\d+\.\d+\.\d+)"#).unwrap(),
        ];
        for s in scripts {
            for re in &res {
                if let Some(c) = re.captures(s) {
                    return Some(c[1].to_string());
                }
            }
        }
        None
    }

    fn is_next(home: &HttpResponse) -> bool {
        home.body.contains("/_next/")
            || home.body.contains("__NEXT_DATA__")
            || home.body.contains("self.__next_f")
            || header(home, "x-powered-by").map(|p| p.to_lowercase().contains("next.js")).unwrap_or(false)
            || header(home, "x-nextjs-cache").is_some()
            || header(home, "x-nextjs-matched-path").is_some()
            || header(home, "x-nextjs-prerender").is_some()
            || header(home, "vary").map(|v| v.to_lowercase().contains("next-router-state-tree")).unwrap_or(false)
    }

    async fn check_nextjs(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        if !Self::is_next(home) {
            return (out, tests);
        }
        tests += 1;
        let scripts = self.next_scripts(base, home).await;
        tests += scripts.len();
        let version = Self::version_from_bundles(&scripts);

        match &version {
            Some(v) => {
                let pv = parse_ver(v);
                let fixed: &[&[u32]] = &[&[15, 5, 21], &[16, 2, 11]];
                let rules: [(&str, &str, Severity, &[&[u32]], &str, &str, &str); 4] = [
                    ("Next.js Server Actions SSRF", "CVE-2026-64649", Severity::High, fixed, "15.5.21 / 16.2.11",
                     "Only custom servers are affected; managed hosting and `next start` / standalone output pin the host.", "CWE-918"),
                    ("Next.js middleware/proxy bypass", "CVE-2026-64642", Severity::High, &[&[16, 2, 11]], "16.2.11",
                     "Only App Router builds made with Turbopack and a single config.i18n.locales entry are affected.", "CWE-287"),
                    ("Next.js Server Actions denial of service", "CVE-2026-64641", Severity::High, fixed, "15.5.21 / 16.2.11", "", "CWE-400"),
                    ("Next.js Server Action / cache endpoint ID exposure", "CVE-2026-64643", Severity::Medium, fixed, "15.5.21 / 16.2.11", "", "CWE-200"),
                ];
                for (kind, cve, sev, f, fixed_text, detail, cwe) in rules {
                    let mut st = branch_status(&pv, f, 1);
                    // the middleware bypass has no 15.x fix and does not apply to 15.x
                    if cve == "CVE-2026-64642" && pv.first() != Some(&16) {
                        st = Status::Fixed;
                    }
                    if let Some(x) = Self::version_finding(st, "Next.js", v, kind, cve, sev, base, fixed_text, detail, cwe, "client bundle (window.next.version)") {
                        out.push(x);
                    }
                }
                if pv.first() == Some(&16) {
                    if let Some(x) = Self::version_finding(
                        branch_status(&pv, &[&[16, 3, 6]], 2), "Next.js", v,
                        "Next.js remote code execution (single unconfirmed source)", "CVE-2026-94545",
                        Severity::Critical, base, "16.3.6",
                        "Only a secondary roundup lists this; confirm against the official Next.js advisory.", "CWE-94", "client bundle (window.next.version)",
                    ) {
                        out.push(x);
                    }
                }
            }
            None => out.push(Self::unknown_version("Next.js", base, "no window.next.version in the client bundles", "CVE-2026-64649 / CVE-2026-64642 / CVE-2026-64641 / CVE-2026-64643")),
        }

        // Server Action enumeration (read-only: IDs come from the client bundles, nothing is invoked)
        let id_re = Regex::new(r#"createServerReference\)?\(\s*["']([0-9a-f]{40,66})["']"#).unwrap();
        let ref_re = Regex::new(r#"\$ACTION_ID_([0-9a-f]{40,66})"#).unwrap();
        let mut ids: Vec<String> = Vec::new();
        for src in scripts.iter().chain(std::iter::once(&home.body)) {
            for re in [&id_re, &ref_re] {
                for c in re.captures_iter(src) {
                    let id = c[1].to_string();
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
        }
        // Does the app accept Server Action requests? An unknown ID gets a recognisable answer.
        tests += 1;
        let fake = "00".repeat(20);
        let headers = vec![
            ("Next-Action".to_string(), fake),
            ("Content-Type".to_string(), "text/plain;charset=UTF-8".to_string()),
        ];
        let actions_enabled = match self.http_client.post_with_headers(base, "[]", headers).await {
            Ok(r) => r.body.contains("Server action not found") || header(&r, "content-type").map(|c| c.contains("text/x-component")).unwrap_or(false),
            Err(_) => false,
        };
        if !ids.is_empty() || actions_enabled {
            let listed: Vec<String> = ids.iter().take(25).map(|i| format!("  {}", i)).collect();
            out.push(Self::finding(
                "Next.js Server Actions enumerated",
                "CVE-2026-64643",
                Severity::Info,
                Confidence::High,
                base,
                format!(
                    "{} Server Action ID(s) are readable from the public client bundles{}. Each ID is a callable endpoint; any action that does not authorize inside its own function is reachable by anyone. Nothing was invoked.",
                    ids.len(),
                    if actions_enabled { " and the server accepts Next-Action requests" } else { "" }
                ),
                format!("Action IDs:\n{}", if listed.is_empty() { "  (none found in bundles)".to_string() } else { listed.join("\n") }),
                "CWE-862",
                "Authorize inside every Server Action, not only in middleware or the page.",
            ));
        }
        (out, tests)
    }

    /// Find Next.js `_next/data` routes and `/api/*` routes that already carry query parameters,
    /// so the generic injection scanners (SQLi, XSS, ...) can test them like crawled pages.
    /// Returns `(url, parameter_names)`.
    pub async fn discover_nextjs_targets(&self, target: &str) -> Vec<(String, Vec<String>)> {
        let base = Self::origin(target);
        let Some(home) = self.get(&base).await else { return Vec::new() };
        if !Self::is_next(&home) {
            return Vec::new();
        }
        let mut found: Vec<(String, Vec<String>)> = Vec::new();
        let mut push = |url: String| {
            if let Some((_, q)) = url.split_once('?') {
                let names: Vec<String> = q
                    .split('&')
                    .filter_map(|p| p.split('=').next())
                    .filter(|n| !n.is_empty())
                    .map(|n| n.to_string())
                    .collect();
                if !names.is_empty() && !found.iter().any(|(u, _)| *u == url) {
                    found.push((url, names));
                }
            }
        };
        let build_id = Regex::new(r#""buildId"\s*:\s*"([^"]+)""#)
            .unwrap()
            .captures(&home.body)
            .map(|c| c[1].to_string())
            .or_else(|| {
                Regex::new(r"/_next/static/([A-Za-z0-9_-]{8,})/_buildManifest\.js")
                    .unwrap()
                    .captures(&home.body)
                    .map(|c| c[1].to_string())
            });
        let mut sources = vec![home.body.clone()];
        sources.extend(self.next_scripts(&base, &home).await);
        let api = Regex::new(r#"["'`](/api/[A-Za-z0-9_\-/.]+(?:\?[A-Za-z0-9_\-=&%.]+)?)["'`]"#).unwrap();
        for src in &sources {
            for c in api.captures_iter(src) {
                push(format!("{}{}", base, &c[1]));
            }
        }
        if let Some(id) = build_id {
            let data = Regex::new(&format!(
                r#"/_next/data/{}/[A-Za-z0-9_\-/.\[\]]+\.json(?:\?[A-Za-z0-9_\-=&%.]+)?"#,
                regex::escape(&id)
            ))
            .unwrap();
            for src in &sources {
                for m in data.find_iter(src) {
                    push(format!("{}{}", base, m.as_str()));
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(ver_lt(&parse_ver("7.1.3"), &[7, 1, 4]));
        assert!(!ver_lt(&parse_ver("7.1.4"), &[7, 1, 4]));
        assert!(ver_lt(&parse_ver("8.0.5"), &[8, 0, 5, 1]));
        assert!(!ver_lt(&parse_ver("8.1.4.1"), &[8, 1, 4, 1]));
    }

    #[test]
    fn branches() {
        let fixed: &[&[u32]] = &[&[9, 0, 122], &[10, 1, 60], &[11, 0, 26]];
        assert_eq!(branch_status(&[10, 1, 59], fixed, 2), Status::Affected);
        assert_eq!(branch_status(&[10, 1, 60], fixed, 2), Status::Fixed);
        assert_eq!(branch_status(&[8, 5, 99], fixed, 2), Status::Unsupported);
        assert_eq!(branch_status(&[10, 0, 27], fixed, 2), Status::Unsupported);
        assert_eq!(branch_status(&[11, 1, 0], fixed, 2), Status::Fixed);
        let next: &[&[u32]] = &[&[15, 5, 21], &[16, 2, 11]];
        assert_eq!(branch_status(&[15, 5, 9], next, 1), Status::Affected);
        assert_eq!(branch_status(&[14, 2, 3], next, 1), Status::Unsupported);
        assert_eq!(branch_status(&[16, 2, 11], next, 1), Status::Fixed);
    }

    #[test]
    fn next_version_from_bundle() {
        let js = vec![r#"...window.next={version:"15.1.0",appDir:!0};..."#.to_string()];
        assert_eq!(FrameworkCves2026Scanner::version_from_bundles(&js), Some("15.1.0".to_string()));
    }
}
