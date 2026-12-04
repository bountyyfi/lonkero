// Passive page analysis for the web UI "Monitor" view.
//
// Ports the passive analyzers of the browser-assist extension to Rust: tech
// detection, security-header grade, CSP analysis, cookie audit, JWT analysis,
// secret patterns, endpoint discovery, comments, mixed content, source maps,
// open-redirect parameters. The page and its scripts are fetched server-side
// (no JS execution), so client-side-rendered content is only seen through the
// scripts that ship with it.

use base64::Engine;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const MAX_SCRIPTS: usize = 30;
const MAX_BODY: usize = 2_000_000;

struct SecretPat {
    name: &'static str,
    re: Regex,
    severity: &'static str,
}

fn sp(name: &'static str, pat: &str, severity: &'static str) -> SecretPat {
    SecretPat { name, re: Regex::new(pat).expect("secret pattern"), severity }
}

// Rust's regex has no look-ahead, so the extension's look-ahead based patterns are omitted.
static SECRETS: Lazy<Vec<SecretPat>> = Lazy::new(|| {
    vec![
        sp("AWS Access Key", r"AKIA[0-9A-Z]{16}", "high"),
        sp("AWS Secret Key", r#"(?i)aws_secret_access_key["'\s:=]+[A-Za-z0-9/+=]{40}"#, "critical"),
        sp("JWT Token", r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", "medium"),
        sp("Authorization Bearer", r#"(?i)authorization["'\s:=]+["']?Bearer\s+[a-zA-Z0-9_.-]{20,}"#, "high"),
        sp("Basic Auth Header", r#"(?i)authorization["'\s:=]+["']?Basic\s+[A-Za-z0-9+/=]{8,}"#, "high"),
        sp("X-API-Key Header", r#"(?i)x-api-key["'\s:=]+["']?[a-zA-Z0-9_.-]{16,}"#, "high"),
        sp("Google API Key", r"AIza[0-9A-Za-z_-]{35}", "high"),
        sp("Google OAuth Secret", r#"(?i)(?:client_secret|clientSecret)["'\s:=]+["']?[a-zA-Z0-9_-]{24}"#, "high"),
        sp("GitHub Token", r"gh[pousr]_[A-Za-z0-9_]{36,}", "critical"),
        sp("Stripe Secret Key", r"sk_live_[0-9a-zA-Z]{24,}", "critical"),
        sp("Stripe Test Key", r"sk_test_[0-9a-zA-Z]{24,}", "medium"),
        sp("Stripe Publishable Key", r"pk_live_[0-9a-zA-Z]{24,}", "info"),
        sp("Mapbox Secret", r"sk\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", "high"),
        sp("Private Key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "critical"),
        sp("Slack Token", r"xox[baprs]-[0-9]{10,}-[0-9a-zA-Z]{10,}", "high"),
        sp("Firebase URL", r"https?://[a-z0-9-]+\.firebaseio\.com", "info"),
        sp("Twilio API Key", r"SK[0-9a-fA-F]{32}", "high"),
        sp("SendGrid API Key", r"SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{22,}", "critical"),
        sp("Mailchimp API Key", r"[a-f0-9]{32}-us[0-9]{1,2}", "high"),
        sp("npm Token", r"npm_[a-zA-Z0-9]{36}", "critical"),
        sp("Discord Webhook", r"https://discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", "high"),
        sp("Shopify Token", r"shpat_[a-fA-F0-9]{32}", "critical"),
        sp("Square Access Token", r"sq0atp-[0-9A-Za-z_-]{22}", "high"),
        sp("OpenAI API Key", r"sk-[a-zA-Z0-9]{48}", "critical"),
        sp("OpenAI Project Key", r"sk-proj-[a-zA-Z0-9_-]{80,}", "critical"),
        sp("Anthropic API Key", r"sk-ant-[a-zA-Z0-9_-]{40,}", "critical"),
        sp("Azure Storage Key", r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{86,88};", "critical"),
        sp("Azure SAS Token", r"[?&]sig=[A-Za-z0-9%+/=]{43,}", "high"),
        sp("DigitalOcean Token", r"dop_v1_[a-f0-9]{64}", "critical"),
        sp("Sentry DSN", r"https://[a-f0-9]{32}@[a-z0-9.-]+\.sentry\.io/\d+", "low"),
        sp("Sentry Auth Token", r"sntrys_[a-zA-Z0-9_]{60,}", "high"),
        sp("PlanetScale Password", r"pscale_pw_[a-zA-Z0-9_-]{43}", "critical"),
        sp("Linear API Key", r"lin_api_[a-zA-Z0-9]{40}", "high"),
        sp("Airtable API Key", r"pat[a-zA-Z0-9]{14}\.[a-f0-9]{64}", "high"),
        sp("Contentful Token", r"CFPAT-[a-zA-Z0-9_-]{40,}", "high"),
        sp("MongoDB Connection", r#"mongodb(?:\+srv)?://[^\s"'<>{}`]+"#, "critical"),
        sp("Database Connection", r#"(?:postgres|mysql|mariadb)://[^\s"'<>{}`]+"#, "critical"),
        sp("Redis Connection", r#"rediss?://[^\s"'<>{}`]+"#, "high"),
        sp("Grafana API Key", r"eyJrIjoi[a-zA-Z0-9_-]{30,}", "high"),
        sp("Grafana Service Token", r"glsa_[a-zA-Z0-9_]{32,}", "high"),
        sp("Vault Token", r"hvs\.[a-zA-Z0-9_-]{24,}", "critical"),
        sp("Doppler Token", r"dp\.(?:st|ct|sa|scrt)\.[a-zA-Z0-9_-]{40,}", "critical"),
        sp("LaunchDarkly SDK Key", r"sdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "medium"),
        sp("HubSpot Private App Token", r"pat-(?:na1|eu1)-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "high"),
        sp("GitLab Token", r"glpat-[a-zA-Z0-9_-]{20}", "critical"),
        sp("Telegram Bot Token", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", "high"),
        sp("Mailgun API Key", r"key-[a-f0-9]{32}", "high"),
        sp("Braintree Access Token", r"access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}", "critical"),
        sp("Finnish HETU", r"\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{2}[-+A]\d{3}[0-9A-Y]\b", "high"),
        sp("Credit Card (contextual)", r#"(?i)(?:card|cc|pan|payment|credit)["'\s:=_-]*(?:number|num|no)?["'\s:=_-]*(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})"#, "high"),
        sp("API Key (generic)", r#"(?i)(?:api[_-]?key|apikey|api_secret)["'\s:=]+["']?[a-zA-Z0-9_-]{20,}"#, "medium"),
    ]
});

static RE_SCRIPT_SRC: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)<script[^>]*\ssrc\s*=\s*["']([^"']+)["']"#).unwrap());
static RE_INLINE_SCRIPT: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)<script(?:\s[^>]*)?>(.*?)</script>"#).unwrap());
static RE_COMMENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<!--(.*?)-->").unwrap());
static RE_FORM: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)<form([^>]*)>(.*?)</form>"#).unwrap());
static RE_ATTR: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)([a-zA-Z-]+)\s*=\s*["']([^"']*)["']"#).unwrap());
static RE_INPUT: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)<(?:input|textarea|select)([^>]*)>"#).unwrap());
static RE_HREF: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)(?:href|src|action)\s*=\s*["']([^"']+)["']"#).unwrap());
static RE_ENDPOINT: Lazy<Regex> = Lazy::new(|| Regex::new(r#"["'`]((?:https?:)?//[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./~%?=&]*|/(?:api|v\d+|rest|graphql|gql|auth|oauth|admin|internal|ajax)[A-Za-z0-9_\-./~%?=&{}$:]*)["'`]"#).unwrap());
static RE_SOURCEMAP: Lazy<Regex> = Lazy::new(|| Regex::new(r"//[#@]\s*sourceMappingURL=(\S+)").unwrap());
static RE_META_GEN: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']"#).unwrap());
static RE_CLOUD: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9.\-]+\.(?:s3[.\-][A-Za-z0-9.\-]*amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com|digitaloceanspaces\.com|r2\.cloudflarestorage\.com)").unwrap());
static RE_JWT: Lazy<Regex> = Lazy::new(|| Regex::new(r"eyJ[a-zA-Z0-9_-]{5,}\.eyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]*").unwrap());

fn sev_rank(s: &str) -> u8 {
    match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4 }
}

fn mask(v: &str) -> String {
    let c: Vec<char> = v.chars().collect();
    if c.len() <= 12 { return "*".repeat(c.len()); }
    let head: String = c[..6].iter().collect();
    let tail: String = c[c.len() - 4..].iter().collect();
    format!("{}…{} ({} chars)", head, tail, c.len())
}

fn b64url(s: &str) -> Option<Value> {
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&b).ok()
}

pub fn analyze_jwt(token: &str, source: &str) -> Option<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 { return None; }
    let header = b64url(parts[0])?;
    let payload = b64url(parts[1])?;
    let mut issues: Vec<Value> = Vec::new();
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if alg.eq_ignore_ascii_case("none") {
        issues.push(json!({"severity":"critical","issue":"alg=none – signature not verified"}));
    }
    if parts.len() < 3 || parts[2].is_empty() {
        issues.push(json!({"severity":"high","issue":"Token has no signature"}));
    }
    if alg.starts_with("HS") {
        issues.push(json!({"severity":"low","issue":"HMAC-signed – test for weak secret / RS256→HS256 confusion"}));
    }
    if header.get("jku").is_some() || header.get("x5u").is_some() {
        issues.push(json!({"severity":"high","issue":"jku/x5u header – key-URL injection candidate"}));
    }
    if header.get("kid").is_some() {
        issues.push(json!({"severity":"medium","issue":"kid header – test for injection / path traversal"}));
    }
    let now = chrono::Utc::now().timestamp();
    match payload.get("exp").and_then(|v| v.as_i64()) {
        None => issues.push(json!({"severity":"medium","issue":"No exp claim – token never expires"})),
        Some(e) if e < now => issues.push(json!({"severity":"info","issue":"Token already expired"})),
        Some(e) if payload.get("iat").and_then(|v| v.as_i64()).map(|i| e - i > 86400 * 30).unwrap_or(false) => {
            issues.push(json!({"severity":"low","issue":"Lifetime longer than 30 days"}))
        }
        _ => {}
    }
    for k in ["password", "pass", "secret", "ssn", "email", "role", "admin", "is_admin", "isAdmin"] {
        if payload.get(k).is_some() {
            issues.push(json!({"severity":"low","issue": format!("Claim '{}' present in payload", k)}));
        }
    }
    Some(json!({"source": source, "alg": alg, "header": header, "payload": payload, "issues": issues, "preview": mask(token)}))
}

pub fn parse_csp(csp: &str) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    for part in csp.split(';') {
        let mut it = part.split_whitespace();
        if let Some(n) = it.next() {
            m.insert(n.to_lowercase(), it.map(|s| s.to_string()).collect());
        }
    }
    m
}

const CSP_BYPASS: &[&str] = &[
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "raw.githubusercontent.com",
    "gist.githubusercontent.com", "ajax.googleapis.com", "accounts.google.com", "storage.googleapis.com",
    "s3.amazonaws.com", "docs.google.com", "translate.googleapis.com",
];

pub fn analyze_csp(csp: &str) -> Vec<Value> {
    let d = parse_csp(csp);
    let script = d.get("script-src").or_else(|| d.get("default-src")).cloned().unwrap_or_default();
    let has = |v: &str| script.iter().any(|s| s == v);
    let mut out = Vec::new();
    let mut add = |sev: &str, issue: String, desc: &str| out.push(json!({"severity": sev, "issue": issue, "description": desc}));
    if has("'unsafe-inline'") && !script.iter().any(|s| s.starts_with("'nonce-") || s.starts_with("'sha")) {
        add("high", "unsafe-inline in script-src (no nonce/hash)".into(), "Allows inline scripts and event handlers, defeating XSS protection");
    }
    if has("'unsafe-eval'") { add("high", "unsafe-eval in script-src".into(), "Allows eval()/Function() – enables code injection"); }
    if has("data:") { add("high", "data: URI in script-src".into(), "Trivial XSS bypass via data: scripts"); }
    if has("*") { add("critical", "Wildcard * in script-src".into(), "Scripts can load from ANY origin"); }
    for s in &script {
        let l = s.to_lowercase().replace("https://", "").replace("http://", "");
        if CSP_BYPASS.iter().any(|b| l == *b || l.ends_with(&format!("/{}", b))) {
            add("high", format!("CDN bypass: {}", s), "Host serves user-controlled content usable for CSP bypass");
        }
    }
    if !d.contains_key("object-src") && !d.contains_key("default-src") { add("medium", "Missing object-src".into(), "No object-src restriction"); }
    if !d.contains_key("base-uri") { add("medium", "Missing base-uri".into(), "<base> tag injection can redirect relative URLs"); }
    if !d.contains_key("frame-ancestors") { add("medium", "Missing frame-ancestors".into(), "Clickjacking not prevented by CSP"); }
    if !d.contains_key("default-src") { add("low", "Missing default-src".into(), "No fallback for uncovered directives"); }
    out
}

pub fn score_headers(h: &BTreeMap<String, String>, https: bool) -> Value {
    let mut score = 0i32;
    let mut checks: Vec<Value> = Vec::new();
    let mut chk = |name: &str, got: i32, max: i32, status: &str, value: Option<String>, detail: String| {
        score += got;
        checks.push(json!({"header": name, "score": got, "max": max, "status": status, "value": value, "detail": detail}));
    };
    match h.get("content-security-policy") {
        Some(csp) => {
            let iss = analyze_csp(csp);
            let crit = iss.iter().filter(|i| i["severity"] == "critical").count();
            let high = iss.iter().filter(|i| i["severity"] == "high").count();
            let list = iss.iter().take(5).filter_map(|i| i["issue"].as_str()).collect::<Vec<_>>().join(", ");
            let v = Some(csp.chars().take(160).collect::<String>());
            if crit == 0 && high == 0 { chk("CSP", 30, 30, "good", v, if list.is_empty() { "No critical issues".into() } else { list }) }
            else if crit == 0 { chk("CSP", 15, 30, "weak", v, list) }
            else { chk("CSP", 5, 30, "bad", v, list) }
        }
        None => chk("CSP", 0, 30, "missing", None, "No Content-Security-Policy – XSS easier to exploit".into()),
    }
    match (h.get("strict-transport-security"), https) {
        (Some(v), true) => {
            let mut s = 10; let mut d = Vec::new();
            let lv = v.to_lowercase();
            if lv.contains("includesubdomains") { s += 5 } else { d.push("Missing includeSubDomains") }
            if lv.contains("preload") { s += 5 } else { d.push("Missing preload") }
            if let Some(age) = lv.split("max-age=").nth(1).and_then(|x| x.split(';').next()).and_then(|x| x.trim().parse::<u64>().ok()) {
                if age < 31_536_000 { d.push("max-age < 1 year") }
            }
            chk("HSTS", s, 20, if s >= 15 { "good" } else { "weak" }, Some(v.clone()), if d.is_empty() { "Fully configured".into() } else { d.join(", ") });
        }
        (None, true) => chk("HSTS", 0, 20, "missing", None, "No Strict-Transport-Security – downgrade attacks possible".into()),
        _ => chk("HSTS", 0, 20, "missing", Some("Site served over HTTP".into()), "Not using HTTPS".into()),
    }
    if h.get("x-content-type-options").map(|v| v.eq_ignore_ascii_case("nosniff")).unwrap_or(false) {
        chk("X-Content-Type-Options", 10, 10, "good", h.get("x-content-type-options").cloned(), String::new());
    } else {
        chk("X-Content-Type-Options", 0, 10, "missing", None, "Missing nosniff – MIME sniffing possible".into());
    }
    let fa = h.get("content-security-policy").map(|c| c.contains("frame-ancestors")).unwrap_or(false);
    if h.contains_key("x-frame-options") || fa {
        chk("Clickjacking Protection", 10, 10, "good", h.get("x-frame-options").cloned().or(Some("CSP frame-ancestors".into())), String::new());
    } else {
        chk("Clickjacking Protection", 0, 10, "missing", None, "No X-Frame-Options or frame-ancestors".into());
    }
    for (key, label, pts, why) in [
        ("referrer-policy", "Referrer-Policy", 10, "Full URL leaked in Referer to external sites"),
        ("permissions-policy", "Permissions-Policy", 10, "Browser features not restricted"),
        ("cross-origin-opener-policy", "COOP", 5, "Window references leak cross-origin"),
        ("cross-origin-resource-policy", "CORP", 5, "Resources loadable cross-origin"),
    ] {
        match h.get(key).or_else(|| if key == "permissions-policy" { h.get("feature-policy") } else { None }) {
            Some(v) => chk(label, pts, pts, "good", Some(v.chars().take(160).collect()), String::new()),
            None => chk(label, 0, pts, "missing", None, why.into()),
        }
    }
    let grade = match score { 90.. => "A+", 75..=89 => "A", 60..=74 => "B", 45..=59 => "C", 25..=44 => "D", _ => "F" };
    json!({"score": score, "grade": grade, "checks": checks})
}

/// Parses one Set-Cookie header into an audit record.
fn audit_cookie(raw: &str, https: bool) -> Value {
    let mut it = raw.split(';');
    let (name, value) = it.next().unwrap_or("").split_once('=').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).unwrap_or_default();
    let attrs: Vec<String> = it.map(|a| a.trim().to_lowercase()).collect();
    let secure = attrs.iter().any(|a| a == "secure");
    let httponly = attrs.iter().any(|a| a == "httponly");
    let samesite = attrs.iter().find_map(|a| a.strip_prefix("samesite=")).map(|s| s.to_string());
    let sensitive = ["sess", "token", "auth", "jwt", "sid", "login", "csrf", "id"].iter().any(|k| name.to_lowercase().contains(k));
    let mut issues: Vec<Value> = Vec::new();
    let sev = if sensitive { "medium" } else { "low" };
    if !secure && https { issues.push(json!({"severity": sev, "issue": "Missing Secure flag"})); }
    if !httponly { issues.push(json!({"severity": sev, "issue": "Missing HttpOnly flag – readable by JavaScript"})); }
    match samesite.as_deref() {
        None => issues.push(json!({"severity":"low","issue":"Missing SameSite attribute"})),
        Some("none") if !secure => issues.push(json!({"severity":"medium","issue":"SameSite=None without Secure"})),
        _ => {}
    }
    if name.starts_with("__Host-") && (!secure || attrs.iter().any(|a| a.starts_with("domain="))) {
        issues.push(json!({"severity":"medium","issue":"__Host- prefix constraints violated"}));
    }
    json!({"name": name, "preview": mask(&value), "secure": secure, "httpOnly": httponly, "sameSite": samesite, "sensitive": sensitive, "issues": issues})
}

fn detect_tech(html: &str, scripts: &[String], headers: &BTreeMap<String, String>, host: &str) -> Vec<Value> {
    let mut t: Vec<(String, &str, String)> = Vec::new();
    let low = html.to_lowercase();
    let src = scripts.join(" ").to_lowercase();
    let has_src = |p: &str| src.contains(p) || low.contains(p);
    let mut add = |n: &str, c: &'static str, e: &str| t.push((n.to_string(), c, e.to_string()));
    if has_src("/wp-content/") || has_src("/wp-includes/") { add("WordPress", "cms", "wp-content / wp-includes paths"); }
    if low.contains("drupal.settings") || low.contains("data-drupal-selector") { add("Drupal", "cms", "Drupal markers"); }
    if has_src("cdn.shopify.com") || host.ends_with(".myshopify.com") { add("Shopify", "cms", "Shopify CDN"); }
    if has_src("wixstatic.com") { add("Wix", "cms", "Wix static"); }
    if has_src("squarespace") { add("Squarespace", "cms", "Squarespace CDN"); }
    if has_src("ctfassets.net") { add("Contentful", "cms", "Contentful assets"); }
    if low.contains("__next_data__") || low.contains("id=\"__next\"") || has_src("/_next/") { add("Next.js", "framework", "__NEXT_DATA__ / _next paths"); }
    if low.contains("__nuxt__") || has_src("/_nuxt/") { add("Nuxt.js", "framework", "__NUXT__ / _nuxt paths"); }
    if low.contains("data-reactroot") || low.contains("data-reactid") { add("React", "framework", "React root attribute"); }
    if low.contains("data-v-") || has_src("vue.") || has_src("vue@") { add("Vue.js", "framework", "Vue markers"); }
    if low.contains("ng-app") || low.contains("ng-controller") || low.contains("<app-root") || low.contains("ng-version") { add("Angular", "framework", "Angular markers"); }
    if low.contains("data-svelte") || has_src("svelte") { add("Svelte", "framework", "Svelte markers"); }
    if low.contains("astro-island") || low.contains("data-astro-cid") { add("Astro", "framework", "Astro islands"); }
    if low.contains("__requestverificationtoken") || low.contains("__viewstate") { add("ASP.NET", "framework", "ViewState / RequestVerificationToken"); }
    if low.contains("csrfmiddlewaretoken") { add("Django", "framework", "CSRF middleware token"); }
    if low.contains("csrf-token") && low.contains("rails") { add("Ruby on Rails", "framework", "Rails CSRF"); }
    if has_src("jquery") { add("jQuery", "library", "jQuery script"); }
    for (suffix, n) in [(".vercel.app","Vercel"),(".netlify.app","Netlify"),(".pages.dev","Cloudflare Pages"),(".herokuapp.com","Heroku"),(".azurewebsites.net","Azure"),(".github.io","GitHub Pages"),(".firebaseapp.com","Firebase"),(".web.app","Firebase")] {
        if host.ends_with(suffix) { add(n, "cloud", &format!("{} domain", suffix)); }
    }
    for (p, n) in [("google-analytics.com","Google Analytics"),("gtag/js","Google Analytics"),("googletagmanager.com/gtm","Google Tag Manager"),("hotjar.com","Hotjar"),("cdn.segment.com","Segment"),("cdn.amplitude.com","Amplitude"),("plausible.io","Plausible")] {
        if has_src(p) { add(n, "analytics", &format!("{} script", n)); }
    }
    if has_src("bootstrap") { add("Bootstrap", "css", "Bootstrap resources"); }
    if has_src("tailwind") || low.contains("class=\"tw-") { add("Tailwind CSS", "css", "Tailwind markers"); }
    if let Some(c) = RE_META_GEN.captures(html) { add(c[1].split_whitespace().next().unwrap_or(&c[1]), "cms", &format!("Generator: {}", &c[1])); }
    if let Some(s) = headers.get("server") { add(s.split('/').next().unwrap_or(s), "server", &format!("Server: {}", s)); }
    if let Some(s) = headers.get("x-powered-by") { add(s.split('/').next().unwrap_or(s), "server", &format!("X-Powered-By: {}", s)); }
    let mut seen = BTreeSet::new();
    t.into_iter().filter(|(n, _, _)| seen.insert(n.to_lowercase())).map(|(n, c, e)| json!({"name": n, "category": c, "evidence": e})).collect()
}

fn resolve(base: &url::Url, r: &str) -> Option<String> {
    let r = r.trim();
    if r.is_empty() || r.starts_with("javascript:") || r.starts_with("data:") || r.starts_with('#') || r.starts_with("mailto:") { return None; }
    base.join(r).ok().map(|u| u.to_string())
}

/// Fetch `target` and run every passive analyzer over it.
static CHROME: tokio::sync::OnceCell<std::sync::Arc<crate::parasite::ParasiteClient>> = tokio::sync::OnceCell::const_new();

struct Fetched {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    url: String,
}

pub async fn analyze(target: &str, cookie: Option<&str>, extra_headers: &[(String, String)], via_chrome: bool) -> Result<Value, String> {
    let base = url::Url::parse(target).map_err(|e| format!("invalid URL: {}", e))?;
    if base.scheme() != "http" && base.scheme() != "https" { return Err("only http/https URLs are supported".into()); }
    let https = base.scheme() == "https";
    let host = base.host_str().unwrap_or("").to_lowercase();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) Lonkero-Monitor")
        .build().map_err(|e| e.to_string())?;
    let chrome = if via_chrome {
        Some(CHROME.get_or_try_init(|| crate::parasite::ParasiteClient::new_chrome(None)).await.map_err(|e| format!("Chrome: {}", e))?.clone())
    } else { None };
    let fetch = |u: String| {
        let client = client.clone();
        let chrome = chrome.clone();
        let cookie = cookie.map(|c| c.to_string());
        let hdrs = extra_headers.to_vec();
        async move {
            if let Some(ch) = chrome {
                let mut h = std::collections::HashMap::new();
                if let Some(c) = cookie.filter(|c| !c.is_empty()) { h.insert("Cookie".to_string(), c); }
                for (k, v) in hdrs { h.insert(k, v); }
                let r = ch.request(&u, "GET", Some(h), None, 20000).await.map_err(|e| e.to_string())?;
                if let Some(e) = r.error { return Err(e); }
                let mut headers: Vec<(String, String)> = r.headers.into_iter().collect();
                headers.sort();
                Ok(Fetched { status: r.status, headers, body: r.body.chars().take(MAX_BODY).collect(), url: if r.url.is_empty() { u } else { r.url } })
            } else {
                let mut rq = client.get(&u);
                if let Some(c) = cookie.filter(|c| !c.is_empty()) { rq = rq.header("Cookie", c); }
                for (k, v) in hdrs { rq = rq.header(k.as_str(), v.as_str()); }
                let resp = rq.send().await.map_err(|e| e.to_string())?;
                let status = resp.status().as_u16();
                let url = resp.url().to_string();
                let headers = resp.headers().iter().map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string())).collect();
                let b = resp.bytes().await.map_err(|e| e.to_string())?;
                Ok(Fetched { status, headers, body: String::from_utf8_lossy(&b[..b.len().min(MAX_BODY)]).to_string(), url })
            }
        }
    };

    let mut requests: Vec<Value> = Vec::new();
    let t0 = Instant::now();
    let main = fetch(target.to_string()).await.map_err(|e| format!("fetch failed: {}", e))?;
    let status = main.status;
    let final_url = main.url.clone();
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut set_cookies: Vec<String> = Vec::new();
    for (k, val) in main.headers.iter() {
        let k = k.to_lowercase();
        if k == "set-cookie" { set_cookies.push(val.clone()); }
        headers.entry(k).and_modify(|e| { e.push_str(", "); e.push_str(val); }).or_insert(val.clone());
    }
    let html = main.body;
    requests.push(json!({"method":"GET","url":final_url,"status":status,"type":"document","size":html.len(),"ms":t0.elapsed().as_millis() as u64}));
    let page = url::Url::parse(&final_url).unwrap_or(base.clone());

    // scripts
    let script_urls: Vec<String> = RE_SCRIPT_SRC.captures_iter(&html).filter_map(|c| resolve(&page, &c[1])).collect::<BTreeSet<_>>().into_iter().collect();
    let mut corpus: Vec<(String, String)> = vec![(format!("{} (HTML)", final_url), html.clone())];
    for (i, c) in RE_INLINE_SCRIPT.captures_iter(&html).enumerate() {
        if !c[1].trim().is_empty() { corpus.push((format!("inline script #{}", i + 1), c[1].to_string())); }
    }
    let mut source_maps: Vec<Value> = Vec::new();
    for u in script_urls.iter().take(MAX_SCRIPTS) {
        let t = Instant::now();
        match fetch(u.clone()).await {
            Ok(r) => {
                let body = r.body;
                requests.push(json!({"method":"GET","url":u,"status":r.status,"type":"script","size":body.len(),"ms":t.elapsed().as_millis() as u64}));
                if let Some(m) = RE_SOURCEMAP.captures(&body) {
                    if !m[1].starts_with("data:") { source_maps.push(json!({"script": u, "map": resolve(&url::Url::parse(u).unwrap_or(page.clone()), &m[1]).unwrap_or(m[1].to_string())})); }
                }
                corpus.push((u.clone(), body));
            }
            Err(e) => requests.push(json!({"method":"GET","url":u,"status":0,"type":"script","error":e})),
        }
    }

    // secrets + JWTs
    let mut secrets: Vec<Value> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut jwts: Vec<Value> = Vec::new();
    let mut jwt_seen = BTreeSet::new();
    for (src, body) in &corpus {
        for p in SECRETS.iter() {
            for m in p.re.find_iter(body).take(5) {
                if seen.insert(format!("{}:{}", p.name, &m.as_str()[..m.as_str().len().min(24)])) {
                    secrets.push(json!({"type": p.name, "severity": p.severity, "source": src, "preview": mask(m.as_str())}));
                }
            }
        }
        for m in RE_JWT.find_iter(body).take(5) {
            if jwt_seen.insert(m.as_str().to_string()) {
                if let Some(j) = analyze_jwt(m.as_str(), src) { jwts.push(j); }
            }
        }
    }
    for c in &set_cookies {
        if let Some(m) = RE_JWT.find(c) {
            if jwt_seen.insert(m.as_str().to_string()) { if let Some(j) = analyze_jwt(m.as_str(), "Set-Cookie") { jwts.push(j); } }
        }
    }
    secrets.sort_by_key(|s| sev_rank(s["severity"].as_str().unwrap_or("info")));

    // endpoints
    let mut endpoints: BTreeMap<String, &'static str> = BTreeMap::new();
    for (_, body) in corpus.iter().skip(1) {
        for c in RE_ENDPOINT.captures_iter(body) {
            let e = c[1].to_string();
            let kind = if e.to_lowercase().contains("graphql") || e.contains("/gql") { "graphql" } else if e.contains("/api") || e.contains("/rest") || e.contains("/v1") || e.contains("/v2") { "api" } else if e.contains("/admin") { "admin" } else if e.contains("/auth") || e.contains("/oauth") { "auth" } else { "other" };
            endpoints.entry(e).or_insert(kind);
            if endpoints.len() > 400 { break; }
        }
    }
    let endpoints: Vec<Value> = endpoints.into_iter().map(|(u, k)| json!({"url": u, "kind": k})).collect();
    let mut cloud: BTreeSet<String> = BTreeSet::new();
    for (_, body) in &corpus { for m in RE_CLOUD.find_iter(body).take(20) { cloud.insert(m.as_str().to_string()); } }

    // comments, forms, mixed content, redirect params
    let comments: Vec<Value> = RE_COMMENT.captures_iter(&html).map(|c| c[1].trim().to_string())
        .filter(|c| c.len() > 8 && !c.starts_with("[if") && !c.starts_with('/'))
        .take(60).map(|c| {
            let l = c.to_lowercase();
            let interesting = ["todo","fixme","password","passwd","secret","token","api","key","admin","debug","internal","credential","hack","temp"].iter().any(|k| l.contains(k));
            json!({"text": c.chars().take(300).collect::<String>(), "interesting": interesting})
        }).collect();
    let mut forms: Vec<Value> = Vec::new();
    for f in RE_FORM.captures_iter(&html).take(40) {
        let attrs: BTreeMap<String, String> = RE_ATTR.captures_iter(&f[1]).map(|a| (a[1].to_lowercase(), a[2].to_string())).collect();
        let mut inputs: Vec<Value> = Vec::new();
        let mut has_csrf = false;
        for i in RE_INPUT.captures_iter(&f[2]) {
            let a: BTreeMap<String, String> = RE_ATTR.captures_iter(&i[1]).map(|a| (a[1].to_lowercase(), a[2].to_string())).collect();
            let name = a.get("name").cloned().unwrap_or_default();
            if name.to_lowercase().contains("csrf") || name.to_lowercase().contains("token") || name.starts_with("__Request") { has_csrf = true; }
            inputs.push(json!({"name": name, "type": a.get("type").cloned().unwrap_or("text".into())}));
        }
        let method = attrs.get("method").map(|m| m.to_uppercase()).unwrap_or("GET".into());
        let action = attrs.get("action").and_then(|a| resolve(&page, a)).unwrap_or(final_url.clone());
        let has_pw = inputs.iter().any(|i| i["type"] == "password");
        forms.push(json!({"action": action, "method": method, "inputs": inputs, "csrfToken": has_csrf, "password": has_pw,
            "insecure": https && action.starts_with("http://")}));
    }
    let mut mixed: BTreeSet<String> = BTreeSet::new();
    let mut redirects: Vec<Value> = Vec::new();
    for c in RE_HREF.captures_iter(&html) {
        let r = c[1].to_string();
        if https && r.starts_with("http://") { mixed.insert(r.clone()); }
        if let Some(u) = resolve(&page, &r).and_then(|u| url::Url::parse(&u).ok()) {
            for (k, v) in u.query_pairs() {
                if ["redirect","redirect_uri","return","returnurl","next","url","goto","dest","continue","callback"].contains(&k.to_lowercase().as_str()) {
                    redirects.push(json!({"param": k, "value": v, "url": u.to_string()}));
                }
            }
        }
    }

    // security-relevant header extras
    let mut findings: Vec<Value> = Vec::new();
    let mut f = |sev: &str, kind: &str, title: String, detail: String| findings.push(json!({"severity": sev, "kind": kind, "title": title, "detail": detail}));
    for s in &secrets { f(s["severity"].as_str().unwrap_or("info"), "secret", format!("{} exposed", s["type"].as_str().unwrap_or("")), format!("{} – {}", s["source"].as_str().unwrap_or(""), s["preview"].as_str().unwrap_or(""))); }
    let hs = score_headers(&headers, https);
    if let Some(a) = hs["checks"].as_array() {
        for c in a.iter().filter(|c| c["status"] != "good") {
            let sev = match c["header"].as_str().unwrap_or("") { "CSP" | "HSTS" => "medium", "COOP" | "CORP" | "Permissions-Policy" | "Referrer-Policy" => "low", _ => "low" };
            f(sev, "header", format!("{}: {}", c["header"].as_str().unwrap_or(""), c["status"].as_str().unwrap_or("")), c["detail"].as_str().unwrap_or("").to_string());
        }
    }
    let csp_issues = headers.get("content-security-policy").map(|c| analyze_csp(c)).unwrap_or_default();
    for i in &csp_issues { if i["severity"] != "low" { f(i["severity"].as_str().unwrap_or("low"), "csp", i["issue"].as_str().unwrap_or("").to_string(), i["description"].as_str().unwrap_or("").to_string()); } }
    let cookies: Vec<Value> = set_cookies.iter().map(|c| audit_cookie(c, https)).collect();
    for c in &cookies { for i in c["issues"].as_array().into_iter().flatten() { f(i["severity"].as_str().unwrap_or("low"), "cookie", format!("Cookie {}: {}", c["name"].as_str().unwrap_or(""), i["issue"].as_str().unwrap_or("")), String::new()); } }
    for j in &jwts { for i in j["issues"].as_array().into_iter().flatten() { if i["severity"] != "info" { f(i["severity"].as_str().unwrap_or("low"), "jwt", format!("JWT: {}", i["issue"].as_str().unwrap_or("")), j["source"].as_str().unwrap_or("").to_string()); } } }
    for m in &source_maps { f("medium", "sourcemap", "Source map exposed".into(), m["map"].as_str().unwrap_or("").to_string()); }
    for m in mixed.iter().take(20) { f("medium", "mixed-content", "Mixed content".into(), m.clone()); }
    for r in redirects.iter().take(10) { f("low", "open-redirect", format!("Redirect-style parameter '{}'", r["param"].as_str().unwrap_or("")), r["url"].as_str().unwrap_or("").to_string()); }
    for c in cloud.iter() { f("info", "cloud-storage", "Cloud storage bucket referenced".into(), c.clone()); }
    for c in comments.iter().filter(|c| c["interesting"] == true) { f("low", "comment", "Interesting HTML comment".into(), c["text"].as_str().unwrap_or("").to_string()); }
    for fm in &forms {
        if fm["method"] == "POST" && fm["csrfToken"] == false { f("medium", "form", "POST form without CSRF token".into(), fm["action"].as_str().unwrap_or("").to_string()); }
        if fm["insecure"] == true { f("high", "form", "Form submits over HTTP".into(), fm["action"].as_str().unwrap_or("").to_string()); }
    }
    findings.sort_by_key(|x| sev_rank(x["severity"].as_str().unwrap_or("info")));
    let mut counts = BTreeMap::new();
    for x in &findings { *counts.entry(x["severity"].as_str().unwrap_or("info").to_string()).or_insert(0u32) += 1; }

    let tech = detect_tech(&html, &script_urls, &headers, &host);
    Ok(json!({
        "url": final_url, "status": status, "host": host, "https": https, "analyzedAt": chrono::Utc::now().to_rfc3339(),
        "counts": counts, "findings": findings, "technologies": tech,
        "headers": { "raw": headers, "grade": hs["grade"], "score": hs["score"], "checks": hs["checks"], "csp": csp_issues },
        "cookies": cookies, "jwts": jwts, "secrets": secrets, "endpoints": endpoints, "cloudStorage": cloud,
        "forms": forms, "comments": comments, "sourceMaps": source_maps, "mixedContent": mixed, "redirectParams": redirects,
        "requests": requests,
        "via": if via_chrome { "chrome" } else { "http" },
        "limits": if via_chrome { "Fetched through a real Chrome (browser TLS + cookie jar); scripts are analysed statically. Browsers hide Set-Cookie from fetch(), so the cookie audit is empty in this mode." } else { "Server-side fetch: page and linked scripts are analysed statically; JavaScript is not executed." },
    }))
}
