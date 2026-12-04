// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! Framework-aware checks for 2026 advisories in WordPress core, Drupal core and Ruby on Rails,
//! plus Next.js endpoint discovery (`/_next/data/<buildId>/*.json`, `/api/*`).
//!
//! These checks are non-destructive: they fingerprint the framework, read the version where the
//! target exposes it, and probe for the exposed surface an advisory depends on (an installer that
//! is still reachable, Active Storage routes, a readable `Gemfile.lock`). No exploit payloads are
//! sent. CVE details were taken from third-party write-ups; verify against the vendor advisory
//! before reporting a finding to a customer.

use crate::http_client::{HttpClient, HttpResponse};
use crate::types::{Confidence, Severity, Vulnerability};
use anyhow::Result;
use regex::Regex;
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

fn header<'a>(r: &'a HttpResponse, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

impl FrameworkCves2026Scanner {
    pub fn new(http_client: Arc<HttpClient>) -> Self {
        Self { http_client }
    }

    pub async fn scan(&self, target: &str) -> Result<(Vec<Vulnerability>, usize)> {
        let base = Self::origin(target);
        let mut vulns = Vec::new();
        let mut tests = 1;
        let home = match self.http_client.get(&base).await {
            Ok(r) => r,
            Err(e) => {
                debug!("framework_cves_2026: {} unreachable: {}", base, e);
                return Ok((vulns, tests));
            }
        };

        if Self::looks_like_wordpress(&home) {
            let (v, t) = self.check_wordpress(&base, &home).await;
            vulns.extend(v);
            tests += t;
        }
        if Self::looks_like_drupal(&home) {
            let (v, t) = self.check_drupal(&base, &home).await;
            vulns.extend(v);
            tests += t;
        }
        if Self::looks_like_rails(&home) {
            let (v, t) = self.check_rails(&base, &home).await;
            vulns.extend(v);
            tests += t;
        }
        Ok((vulns, tests))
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
            _ => 3.0,
        };
        Vulnerability {
            id: format!("fw2026_{}_{}", cve.to_lowercase(), uuid::Uuid::new_v4().simple()),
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

    // ------------------------------------------------------------------ WordPress

    fn looks_like_wordpress(r: &HttpResponse) -> bool {
        r.body.contains("/wp-content/")
            || r.body.contains("/wp-includes/")
            || r.body.to_lowercase().contains("name=\"generator\" content=\"wordpress")
    }

    async fn check_wordpress(&self, base: &str, home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        let mut version: Option<String> = None;
        let gen = Regex::new(r#"(?i)content=["']WordPress\s+(\d+(?:\.\d+){1,2})"#).unwrap();
        if let Some(c) = gen.captures(&home.body) {
            version = Some(c[1].to_string());
        }
        if version.is_none() {
            tests += 1;
            if let Ok(f) = self.http_client.get(&format!("{}/feed/", base)).await {
                let g = Regex::new(r"wordpress\.org/\?v=(\d+(?:\.\d+){1,2})").unwrap();
                if let Some(c) = g.captures(&f.body) {
                    version = Some(c[1].to_string());
                }
            }
        }

        if let Some(v) = &version {
            let pv = parse_ver(v);
            // CVE-2026-119977: upgrade-time race condition RCE, 4.7 - 7.1.3, fixed 7.1.4 (backports exist)
            if pv.len() >= 2 && !ver_lt(&pv, &[4, 7]) && ver_lt(&pv, &[7, 1, 4]) {
                let on_latest_branch = pv.first() == Some(&7) && pv.get(1) == Some(&1);
                out.push(Self::finding(
                    "WordPress core upgrade race condition (RCE)",
                    "CVE-2026-119977",
                    Severity::High,
                    if on_latest_branch { Confidence::Medium } else { Confidence::Low },
                    base,
                    format!(
                        "WordPress {} is older than 7.1.4. A race condition in core's update process can allow \
                         code execution while an upgrade is running. Reported as exploited in the wild (CISA KEV). \
                         {}",
                        v,
                        if on_latest_branch { "" } else { "Older branches received backports; confirm the exact patched release for this branch." }
                    ),
                    format!("Detected WordPress version: {} (fixed in 7.1.4 and branch backports)", v),
                    "CWE-362",
                    "Update to WordPress 7.1.4 or the latest security release for your branch; block web access to wp-content/upgrade.",
                ));
            }
            // CVE-2026-87902: unauthenticated path traversal / file inclusion, fixed 7.1.2 (+ backports)
            if pv.len() >= 2 && !ver_lt(&pv, &[4, 7]) && ver_lt(&pv, &[7, 1, 2]) {
                let on_latest_branch = pv.first() == Some(&7) && pv.get(1) == Some(&1);
                out.push(Self::finding(
                    "WordPress core unauthenticated path traversal",
                    "CVE-2026-87902",
                    Severity::Critical,
                    if on_latest_branch { Confidence::Medium } else { Confidence::Low },
                    base,
                    format!(
                        "WordPress {} is older than 7.1.2, which fixed an unauthenticated path traversal / file \
                         inclusion issue. Researchers disagree on whether it is RCE on every install, but exploitation \
                         attempts were seen within hours of the patch.",
                        v
                    ),
                    format!("Detected WordPress version: {} (fixed in 7.1.2 and branch backports)", v),
                    "CWE-22",
                    "Update to the latest WordPress security release for your branch.",
                ));
            }
        } else {
            debug!("WordPress detected but version hidden; skipping version rules");
        }

        // Mitigation surface for CVE-2026-119977: upgrade directory should not be web-readable.
        tests += 1;
        let probe = format!("{}/wp-content/upgrade/", base);
        if let Ok(r) = self.http_client.get(&probe).await {
            if r.status_code == 200 && r.body.to_lowercase().contains("index of") {
                out.push(Self::finding(
                    "WordPress upgrade directory listing exposed",
                    "CVE-2026-119977",
                    Severity::Medium,
                    Confidence::High,
                    &probe,
                    "wp-content/upgrade/ is directly browsable. The upgrade-time race condition relies on files in this directory; blocking web access is the recommended interim mitigation.".to_string(),
                    format!("GET {} -> 200 with directory index", probe),
                    "CWE-548",
                    "Deny web access to wp-content/upgrade and disable directory indexing.",
                ));
            }
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Drupal

    fn looks_like_drupal(r: &HttpResponse) -> bool {
        let b = r.body.to_lowercase();
        b.contains("drupal-settings-json")
            || b.contains("name=\"generator\" content=\"drupal")
            || header(r, "x-generator").map(|g| g.to_lowercase().contains("drupal")).unwrap_or(false)
            || header(r, "x-drupal-cache").is_some()
            || header(r, "x-drupal-dynamic-cache").is_some()
    }

    async fn check_drupal(&self, base: &str, _home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;
        // SA-CORE-2026-017 (CVE-2026-132165) and SA-CORE-2026-019 (CVE-2026-136716): both abuse
        // the installer on sites that are still reachable at install.php.
        for path in ["/core/install.php", "/core/install.php?rewrite=ok", "/install.php"] {
            tests += 1;
            let url = format!("{}{}", base, path);
            let Ok(r) = self.http_client.get(&url).await else { continue };
            if r.status_code != 200 {
                continue;
            }
            let b = r.body.to_lowercase();
            let installer = b.contains("choose language")
                || b.contains("select an installation profile")
                || b.contains("verify requirements")
                || b.contains("set up database")
                || b.contains("install site");
            let already = b.contains("already installed") || b.contains("site is already");
            if installer && !already {
                out.push(Self::finding(
                    "Drupal installer reachable on a live site",
                    "CVE-2026-132165 / CVE-2026-136716",
                    Severity::Critical,
                    Confidence::High,
                    &url,
                    "The Drupal installer responds with the installation wizard. SA-CORE-2026-017 (remote code execution via install.php on a configured site) and SA-CORE-2026-019 (installer access bypass in unusual install states) are both reported as exploited in the wild. A live site must never serve the wizard.".to_string(),
                    format!("GET {} -> 200, installer markers present", url),
                    "CWE-284",
                    "Update to Drupal 10.6.23 / 11.3.23 / 11.4.14 or later, block install.php at the web server, and treat the site as possibly compromised.",
                ));
                break;
            } else if installer && already {
                out.push(Self::finding(
                    "Drupal install.php reachable (already installed)",
                    "CVE-2026-132165",
                    Severity::Low,
                    Confidence::Medium,
                    &url,
                    "install.php answers on an installed site. This alone is not exploitable, but it is the entry point of SA-CORE-2026-017/019; confirm the site runs Drupal >= 10.6.23 / 11.3.23 / 11.4.14.".to_string(),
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

    fn looks_like_rails(r: &HttpResponse) -> bool {
        r.body.contains("name=\"csrf-param\" content=\"authenticity_token\"")
            || r.body.contains("name=\"csrf-token\"")
            || (header(r, "x-request-id").is_some() && header(r, "x-runtime").is_some())
            || header(r, "x-powered-by").map(|p| p.to_lowercase().contains("phusion passenger")).unwrap_or(false)
    }

    async fn check_rails(&self, base: &str, _home: &HttpResponse) -> (Vec<Vulnerability>, usize) {
        let mut out = Vec::new();
        let mut tests = 0;

        // 1. Exposed Gemfile.lock leaks the exact Rails version
        tests += 1;
        let lock_url = format!("{}/Gemfile.lock", base);
        let mut version: Option<String> = None;
        if let Ok(r) = self.http_client.get(&lock_url).await {
            if r.status_code == 200 {
                if let Some(c) = Regex::new(r"(?m)^\s{4}rails \((\d+(?:\.\d+){1,3})\)").unwrap().captures(&r.body) {
                    version = Some(c[1].to_string());
                }
            }
        }

        if let Some(v) = &version {
            let pv = parse_ver(v);
            let (a, b) = (pv.first().copied().unwrap_or(0), pv.get(1).copied().unwrap_or(0));
            let lt = |f: &[u32]| ver_lt(&pv, f);
            // CVE-2026-66066: Active Storage variant processing - arbitrary file read / possible RCE
            let hit_66066 = (a == 8 && b == 1 && lt(&[8, 1, 3, 1]))
                || (a == 8 && b == 0 && lt(&[8, 0, 5, 1]))
                || (a == 7 && lt(&[7, 2, 3, 2]))
                || a < 7;
            if hit_66066 {
                out.push(Self::finding(
                    "Rails Active Storage variant processing file read / RCE",
                    "CVE-2026-66066",
                    Severity::Critical,
                    Confidence::Medium,
                    &lock_url,
                    format!("Rails {} (from an exposed Gemfile.lock) predates the fix for CVE-2026-66066 (7.2.3.2 / 8.0.5.1 / 8.1.3.1). A public Metasploit module exists. Only apps using Active Storage image variants are exposed, and libvips must be >= 8.13 after patching.", v),
                    format!("Gemfile.lock lists rails ({})", v),
                    "CWE-22",
                    "Upgrade Rails to 7.2.3.2 / 8.0.5.1 / 8.1.3.1 or later, ensure libvips >= 8.13, and rotate secrets.",
                ));
            }
            // CVE-2026-122006 (ImageMagick file write) and CVE-2026-126077 (proxy-mode session leak)
            let late = (a == 8 && b == 1 && lt(&[8, 1, 4, 1])) || (a == 8 && b == 0 && lt(&[8, 0, 5, 2]));
            if late {
                out.push(Self::finding(
                    "Rails Active Storage upload file write / proxy session leak",
                    "CVE-2026-122006 / CVE-2026-126077",
                    Severity::High,
                    Confidence::Medium,
                    &lock_url,
                    format!("Rails {} predates 8.0.5.2 / 8.1.4.1, which fix a crafted-upload file write via ImageMagick (needs mini_magick) and session cookies attached to cacheable Active Storage proxy responses.", v),
                    format!("Gemfile.lock lists rails ({})", v),
                    "CWE-434",
                    "Upgrade Rails to 8.0.5.2 / 8.1.4.1 or later and mini_magick >= 5.1, or switch Active Storage to redirect mode.",
                ));
            }
            out.push(Self::finding(
                "Gemfile.lock publicly readable",
                "CWE-538",
                Severity::Medium,
                Confidence::High,
                &lock_url,
                "Gemfile.lock is served over HTTP and reveals every gem version, which makes targeted exploitation trivial.".to_string(),
                format!("GET {} -> 200", lock_url),
                "CWE-538",
                "Do not serve application root files; point the web server at /public only.",
            ));
        }

        // 2. Active Storage routes present: version unknown, so flag for manual verification.
        tests += 2;
        let nonce = format!("{}/lonkero-{}", base, uuid::Uuid::new_v4().simple());
        let as_url = format!("{}/rails/active_storage/blobs/redirect/lonkero/x.png", base);
        if let (Ok(a), Ok(b)) = (self.http_client.get(&as_url).await, self.http_client.get(&nonce).await) {
            let routed = a.status_code != b.status_code
                || a.body.len().abs_diff(b.body.len()) > 64
                || header(&a, "x-request-id").is_some() && header(&b, "x-request-id").is_none();
            if version.is_none() && routed && a.status_code != 200 {
                out.push(Self::finding(
                    "Rails Active Storage routes exposed (version unknown)",
                    "CVE-2026-66066",
                    Severity::Info,
                    Confidence::Low,
                    &as_url,
                    "Active Storage routes respond differently from an unknown path, so the app likely uses Active Storage. The Rails version is not exposed, so exposure to CVE-2026-66066 / 122006 / 126077 cannot be determined remotely. Confirm Rails >= 7.2.3.2 / 8.0.5.2 / 8.1.4.1 and libvips >= 8.13.".to_string(),
                    format!("GET {} -> {} (unknown path -> {})", as_url, a.status_code, b.status_code),
                    "CWE-200",
                    "Verify the Rails and libvips versions from the deployed Gemfile.lock.",
                ));
            }
        }
        (out, tests)
    }

    // ------------------------------------------------------------------ Next.js discovery

    /// Find Next.js `_next/data` routes and `/api/*` routes that already carry query parameters,
    /// so the generic injection scanners (SQLi, XSS, ...) can test them like crawled pages.
    /// Returns `(url, parameter_names)`.
    pub async fn discover_nextjs_targets(&self, target: &str) -> Vec<(String, Vec<String>)> {
        let base = Self::origin(target);
        let Ok(home) = self.http_client.get(&base).await else { return Vec::new() };
        if !home.body.contains("/_next/") && !home.body.contains("__NEXT_DATA__") {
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

        // buildId from __NEXT_DATA__ or the static asset path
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

        // /api/* references in HTML and in the first few script chunks
        let api = Regex::new(r#"["'`](/api/[A-Za-z0-9_\-/.]+(?:\?[A-Za-z0-9_\-=&%.]+)?)["'`]"#).unwrap();
        let mut sources = vec![home.body.clone()];
        let script = Regex::new(r#"src="(/_next/static/[^"]+\.js)""#).unwrap();
        for c in script.captures_iter(&home.body).take(8) {
            if let Ok(js) = self.http_client.get(&format!("{}{}", base, &c[1])).await {
                sources.push(js.body);
            }
        }
        for src in &sources {
            for c in api.captures_iter(src) {
                push(format!("{}{}", base, &c[1]));
            }
        }
        if let Some(id) = build_id {
            let data = Regex::new(&format!(r#"/_next/data/{}/[A-Za-z0-9_\-/.\[\]]+\.json(?:\?[A-Za-z0-9_\-=&%.]+)?"#, regex::escape(&id))).unwrap();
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
}
