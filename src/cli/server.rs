// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! `lonkero serve` - web UI with real-time scan streaming.
//!
//! A deliberately small HTTP/1.1 server built on tokio only (no extra
//! dependencies). Scans run through exactly the same `run_scan` pipeline as the
//! CLI, so the UI has the same scanners, phases and licence gating.
//!
//! ```text
//!   GET    /                              embedded single-page UI
//!   GET    /api/info                      version, licence, module list, parallelism
//!   GET    /api/modules                   scanner module ids (for only / skip)
//!   GET    /api/scans                     list scans (live + history)
//!   POST   /api/scans                     start a scan (queued, runs when a slot is free)
//!   GET    /api/scans/:id                 snapshot + findings + checks
//!   DELETE /api/scans/:id                 delete a finished scan from history
//!   GET    /api/scans/:id/events?after=N  Server-Sent Events (replay + live)
//!   POST   /api/scans/:id/cancel
//!   GET    /api/scans/:id/report?format=  json|html|markdown|sarif|csv|junit|pdf|xlsx
//!                                         (&triage=exclude drops false-positive / fixed)
//!   GET    /api/diff?base=ID&target=ID    new / resolved / unchanged findings
//!   POST   /api/monitor                   passive page analysis {url, cookie?, headers?}
//!   GET    /api/triage                    triage state per finding fingerprint
//!   PUT    /api/triage/:fingerprint       {status, note}
//!   GET    /api/presets                   saved scan presets (secrets masked)
//!   PUT    /api/presets/:name             save a preset
//!   DELETE /api/presets/:name
//! ```
//!
//! All `/api` routes require the access token (`Authorization: Bearer ..`
//! or `?token=..`, the latter because `EventSource` cannot set headers).

use anyhow::Result;
use lonkero_scanner::events::{self, ScanReporter};
use lonkero_scanner::license::LicenseStatus;
use lonkero_scanner::scanners::PayloadIntensity;
use lonkero_scanner::signing::ScanToken;
use lonkero_scanner::types::{ScanMode, ScanResults};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tracing::{error, info, warn};

use crate::OutputFormat;
use crate::SessionRecordingFormat;

const UI_HTML: &str = include_str!("ui.html");
const MAX_BODY: usize = 1024 * 1024;
/// Placeholder the UI sends instead of a saved secret; resolved server-side.
const SAVED_SECRET: &str = "__saved__";
const SECRET_KEYS: [&str; 5] = ["cookie", "token", "basicAuth", "authPassword", "adminPassword"];
const TRIAGE_STATUSES: [&str; 4] = ["open", "false_positive", "fixed", "accepted"];

/// Scan request as sent by the UI.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct StartScan {
    targets: Vec<String>,
    mode: Option<String>,
    crawl: Option<bool>,
    max_depth: Option<u32>,
    concurrency: Option<usize>,
    timeout: Option<u64>,
    subdomains: Option<bool>,
    dorks: Option<bool>,
    rate_limit: Option<u32>,
    no_rate_limit: Option<bool>,
    no_ml: Option<bool>,
    payload_intensity: Option<String>,
    user_agent: Option<String>,
    cookie: Option<String>,
    token: Option<String>,
    basic_auth: Option<String>,
    headers: Vec<String>,
    skip: Vec<String>,
    only: Vec<String>,
    auth_username: Option<String>,
    auth_password: Option<String>,
    auth_login_url: Option<String>,
    admin_username: Option<String>,
    admin_password: Option<String>,
    admin_login_url: Option<String>,
    multi_role: Option<bool>,
    browser_assist: Option<bool>,
    browser_assist_auth_type: Option<String>,
    browser_assist_scope: Vec<String>,
    /// Saved preset the `__saved__` secret placeholders refer to.
    preset: Option<String>,
    /// The operator must confirm they are authorised to test the target.
    confirm_authorized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct TriageEntry {
    status: String,
    note: String,
    updated_at: String,
}

struct Job {
    reporter: ScanReporter,
    req: StartScan,
}

struct AppState {
    token: String,
    scans: Mutex<Vec<ScanReporter>>,
    queue_tx: mpsc::UnboundedSender<Job>,
    license_status: LicenseStatus,
    scan_token: ScanToken,
    license_key: Option<String>,
    max_parallel: usize,
    /// Browser-Assist uses a fixed local port, so only one such scan may run at a time.
    browser_assist_lock: Arc<tokio::sync::Mutex<()>>,
    root: PathBuf,
    scans_dir: PathBuf,
    triage: Mutex<HashMap<String, TriageEntry>>,
    presets: Mutex<BTreeMap<String, Value>>,
    /// Average number of finished checks per phase (progress estimate), learned from past scans.
    phase_stats: Mutex<HashMap<String, f64>>,
}

/// Entry point for `lonkero serve`.
pub async fn run_server(
    bind: String,
    ui_token: Option<String>,
    license_key: Option<String>,
    max_parallel: usize,
) -> Result<()> {
    let token = ui_token.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let max_parallel = max_parallel.max(1);

    // Authorise once for all modules. The scan token is process-global, so every
    // scan started from the UI reuses this authorisation (same checks as the CLI).
    let requested = crate::determine_requested_modules(&[], &[]);
    let (license_status, scan_token) =
        crate::verify_license_before_scan(license_key.as_deref(), 1, requested).await?;

    let root = dirs::home_dir()
        .map(|h| h.join(".lonkero"))
        .unwrap_or_else(|| PathBuf::from(".lonkero"));
    let scans_dir = root.join("ui-scans");
    if let Err(e) = std::fs::create_dir_all(&scans_dir) {
        warn!("[UI] Could not create data dir {}: {}", scans_dir.display(), e);
    }

    let (queue_tx, mut queue_rx) = mpsc::unbounded_channel::<Job>();

    let state = Arc::new(AppState {
        token: token.clone(),
        scans: Mutex::new(load_history(&scans_dir)),
        queue_tx,
        license_status,
        scan_token,
        license_key,
        max_parallel,
        browser_assist_lock: Arc::new(tokio::sync::Mutex::new(())),
        triage: Mutex::new(load_json_file(&root.join("ui-triage.json"))),
        presets: Mutex::new(load_json_file(&root.join("ui-presets.json"))),
        phase_stats: Mutex::new(load_json_file(&root.join("ui-stats.json"))),
        root,
        scans_dir,
    });

    // Dispatcher: starts queued scans as parallel slots become free.
    {
        let st = Arc::clone(&state);
        let slots = Arc::new(Semaphore::new(max_parallel));
        tokio::spawn(async move {
            while let Some(job) = queue_rx.recv().await {
                let permit = match Arc::clone(&slots).acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let st2 = Arc::clone(&st);
                tokio::spawn(async move {
                    run_job(&st2, job).await;
                    drop(permit);
                });
            }
        });
    }

    let listener = TcpListener::bind(&bind).await?;
    let loopback = bind.starts_with("127.") || bind.starts_with("localhost") || bind.starts_with("[::1]");
    println!();
    println!("  Lonkero web UI  (up to {} scans in parallel)", max_parallel);
    println!("  ------------------------------------------------------------");
    println!("  Open:  http://{}/?token={}", bind, token);
    println!("  Keep the token secret: it grants control of the scanner.");
    if !loopback {
        println!("  WARNING: bound to a non-loopback address - traffic is NOT encrypted.");
        println!("           Put it behind a TLS reverse proxy or an SSH tunnel.");
    }
    println!("  ------------------------------------------------------------");
    println!();

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                error!("[UI] accept failed: {}", e);
                continue;
            }
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            handle_conn(st, stream).await;
        });
    }
}

// ----------------------------------------------------------------------
// Scan execution
// ----------------------------------------------------------------------

async fn run_job(state: &Arc<AppState>, job: Job) {
    let reporter = job.reporter.clone();
    let req = job.req;

    if reporter.is_cancelled() {
        if reporter.status() == "queued" {
            reporter.finish("cancelled", None);
            persist(state, &reporter);
        }
        return;
    }

    // Browser-Assist scans share a fixed local port: serialise them.
    let _ba_guard = if req.browser_assist.unwrap_or(false) {
        Some(Arc::clone(&state.browser_assist_lock).lock_owned().await)
    } else {
        None
    };
    if reporter.is_cancelled() {
        if reporter.status() == "queued" {
            reporter.finish("cancelled", None);
            persist(state, &reporter);
        }
        return;
    }

    if let Ok(stats) = state.phase_stats.lock() {
        reporter.set_expectations(stats.clone());
    }
    reporter.set_status("running");
    events::register(&reporter);
    reporter.emit("scan_started", reporter.snapshot());

    let ticker = {
        let r = reporter.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                iv.tick().await;
                r.emit_metrics();
            }
        })
    };

    let license_status = state.license_status.clone();
    let scan_token = state.scan_token.clone();
    let license_key = state.license_key.clone();
    let rep = reporter.clone();

    // run_scan's future is not required to be `Send` (it never needs to be in the CLI),
    // so drive it on this worker thread instead of spawning it. `events::scope` makes
    // logs / findings / test counts of this scan attributable when scans run in parallel.
    let outcome: std::result::Result<(), String> = tokio::task::block_in_place(move || {
        tokio::runtime::Handle::current().block_on(events::scope(rep.clone(), async move {
            let mode = parse_mode(req.mode.as_deref());
            let fut = crate::run_scan(
                req.targets.clone(),
                mode,
                None,
                OutputFormat::Json,
                req.subdomains.unwrap_or(false),
                req.dorks.unwrap_or(false),
                req.crawl.unwrap_or(true),
                req.max_depth.unwrap_or(3),
                req.concurrency.unwrap_or(50),
                req.timeout.unwrap_or(30),
                req.user_agent.clone(),
                req.cookie.clone(),
                req.token.clone(),
                req.basic_auth.clone(),
                req.auth_username.clone(),
                req.auth_password.clone(),
                req.auth_login_url.clone(),
                req.headers.clone(),
                req.skip.clone(),
                req.only.clone(),
                None,
                false,
                req.rate_limit.unwrap_or(100),
                req.no_rate_limit.unwrap_or(false),
                license_status,
                scan_token,
                req.admin_username.clone(),
                req.admin_password.clone(),
                req.admin_login_url.clone(),
                req.multi_role.unwrap_or(false),
                false,
                None,
                SessionRecordingFormat::Json,
                parse_intensity(req.payload_intensity.as_deref()),
                req.browser_assist.unwrap_or(false),
                parse_auth_type(req.browser_assist_auth_type.as_deref()),
                req.browser_assist_scope.clone(),
                None,
                license_key,
                req.no_ml.unwrap_or(false),
                Some(rep.clone()),
            );
            tokio::select! {
                res = fut => res.map_err(|e| e.to_string()),
                _ = rep.cancelled() => Err("cancelled".to_string()),
            }
        }))
    });

    ticker.abort();
    events::unregister(reporter.id());

    if reporter.is_cancelled() {
        reporter.log("warn", "Scan cancelled by user");
        reporter.finish("cancelled", None);
    } else {
        match outcome {
            Ok(()) => {
                if reporter.results().is_empty() {
                    reporter.finish(
                        "failed",
                        Some("Scan produced no results - see the live log for errors".to_string()),
                    );
                } else {
                    reporter.finish("completed", None);
                    learn_phase_stats(state, &reporter);
                }
            }
            Err(msg) => {
                reporter.log("error", &format!("Scan failed: {}", msg));
                reporter.finish("failed", Some(msg));
            }
        }
    }
    persist(state, &reporter);
}

fn parse_mode(mode: Option<&str>) -> ScanMode {
    match mode.unwrap_or("intelligent").to_lowercase().as_str() {
        "fast" => ScanMode::Fast,
        "normal" => ScanMode::Normal,
        "thorough" => ScanMode::Thorough,
        "insane" => ScanMode::Insane,
        _ => ScanMode::Intelligent,
    }
}

fn parse_intensity(v: Option<&str>) -> Option<PayloadIntensity> {
    match v.unwrap_or("auto").to_lowercase().as_str() {
        "minimal" => Some(PayloadIntensity::Minimal),
        "standard" => Some(PayloadIntensity::Standard),
        "extended" => Some(PayloadIntensity::Extended),
        "maximum" => Some(PayloadIntensity::Maximum),
        _ => None,
    }
}

fn parse_auth_type(v: Option<&str>) -> lonkero_scanner::browser_assist::AuthorizationType {
    use lonkero_scanner::browser_assist::AuthorizationType as A;
    match v.unwrap_or("self").to_lowercase().as_str() {
        "bug-bounty" => A::BugBounty,
        "pentest" => A::PentestEngagement,
        "internal-audit" => A::InternalAudit,
        "dev-testing" => A::DevTesting,
        _ => A::SelfAuthorized,
    }
}

/// Remember how many checks each phase ran, so the next scan's progress bar is accurate.
fn learn_phase_stats(state: &Arc<AppState>, reporter: &ScanReporter) {
    let counts = reporter.phase_module_counts();
    if counts.is_empty() {
        return;
    }
    if let Ok(mut stats) = state.phase_stats.lock() {
        for (phase, n) in counts {
            let n = n as f64;
            let entry = stats.entry(phase).or_insert(n);
            *entry = (*entry + n) / 2.0;
        }
        save_json_file(&state.root.join("ui-stats.json"), &*stats, false);
    }
}

// ----------------------------------------------------------------------
// Persistence
// ----------------------------------------------------------------------

fn load_json_file<T: serde::de::DeserializeOwned + Default>(path: &PathBuf) -> T {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Write a JSON file; `private` restricts it to the owner (credentials).
fn save_json_file<T: Serialize>(path: &PathBuf, value: &T, private: bool) {
    match serde_json::to_vec_pretty(value) {
        Ok(bytes) => {
            if let Err(e) = std::fs::write(path, bytes) {
                warn!("[UI] Could not write {}: {}", path.display(), e);
                return;
            }
            #[cfg(unix)]
            {
                if private {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = private;
            }
        }
        Err(e) => warn!("[UI] Could not serialize {}: {}", path.display(), e),
    }
}

fn persist(state: &Arc<AppState>, reporter: &ScanReporter) {
    let snap = reporter.snapshot();
    let doc = json!({
        "scanId": reporter.id(),
        "targets": reporter.targets(),
        "config": snap["config"],
        "status": snap["status"],
        "startedAt": snap["startedAt"],
        "finishedAt": snap["finishedAt"],
        "error": snap["error"],
        "modules": reporter.modules(),
        "dorks": reporter.dorks(),
        "results": reporter.results(),
    });
    save_json_file(&state.scans_dir.join(format!("{}.json", reporter.id())), &doc, false);
}

fn load_history(dir: &PathBuf) -> Vec<ScanReporter> {
    let mut out: Vec<(String, ScanReporter)> = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let doc: Value = match serde_json::from_slice(&bytes) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let id = match doc["scanId"].as_str() {
            Some(i) => i.to_string(),
            None => continue,
        };
        let targets: Vec<String> = doc["targets"]
            .as_array()
            .map(|a| a.iter().filter_map(|t| t.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let results: Vec<ScanResults> =
            serde_json::from_value(doc["results"].clone()).unwrap_or_default();
        let modules: Vec<Value> = doc["modules"].as_array().cloned().unwrap_or_default();
        let dorks: Vec<Value> = doc["dorks"].as_array().cloned().unwrap_or_default();
        let started = doc["startedAt"].as_str().unwrap_or("").to_string();
        let reporter = ScanReporter::new(&id, targets, doc["config"].clone());
        reporter.restore(
            doc["status"].as_str().unwrap_or("completed"),
            started.clone(),
            doc["finishedAt"].as_str().map(|s| s.to_string()),
            doc["error"].as_str().map(|s| s.to_string()),
            results,
            modules,
            dorks,
        );
        out.push((started, reporter));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.into_iter().map(|(_, r)| r).collect()
}

// ----------------------------------------------------------------------
// HTTP plumbing
// ----------------------------------------------------------------------

struct Req {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn find_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn url_decode(s: &str) -> String {
    urlencoding::decode(s)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| s.to_string())
}

async fn read_req(stream: &mut TcpStream) -> Option<Req> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subseq(&buf, b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }

    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    let (path, qs) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut query = HashMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(url_decode(k), url_decode(v));
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY {
        return None;
    }
    let mut body: Vec<u8> = buf[head_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(Req {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Internal Server Error",
    }
}

async fn send(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n{}\r\n",
        code,
        status_text(code),
        content_type,
        body.len(),
        extra
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn send_json(stream: &mut TcpStream, code: u16, value: &Value) {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let _ = send(stream, code, "application/json", &body, "").await;
}

fn token_ok(state: &AppState, req: &Req) -> bool {
    let supplied: String = if let Some(h) = req.headers.get("authorization") {
        h.strip_prefix("Bearer ").unwrap_or("").trim().to_string()
    } else {
        req.query.get("token").cloned().unwrap_or_default()
    };
    let a = supplied.as_bytes();
    let b = state.token.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn find_scan(state: &AppState, id: &str) -> Option<ScanReporter> {
    state
        .scans
        .lock()
        .ok()?
        .iter()
        .find(|r| r.id() == id)
        .cloned()
}

async fn handle_conn(state: Arc<AppState>, mut stream: TcpStream) {
    let req = match tokio::time::timeout(Duration::from_secs(15), read_req(&mut stream)).await {
        Ok(Some(r)) => r,
        _ => return,
    };

    // Static UI
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        let _ = send(&mut stream, 200, "text/html; charset=utf-8", UI_HTML.as_bytes(), "").await;
        return;
    }

    if !req.path.starts_with("/api/") {
        send_json(&mut stream, 404, &json!({"error": "not found"})).await;
        return;
    }
    if !token_ok(&state, &req) {
        send_json(&mut stream, 401, &json!({"error": "invalid or missing token"})).await;
        return;
    }

    let segments: Vec<&str> = req.path.trim_matches('/').split('/').collect();
    // segments[0] == "api"
    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["api", "health"]) => {
            send_json(&mut stream, 200, &json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})).await;
        }
        ("GET", ["api", "info"]) => {
            send_json(&mut stream, 200, &info_json(&state)).await;
        }
        ("GET", ["api", "modules"]) => {
            let mods: Vec<String> = lonkero_scanner::modules::ids::get_all_module_ids()
                .into_iter()
                .map(|s| s.to_string())
                .collect();
            send_json(&mut stream, 200, &json!({ "modules": mods })).await;
        }
        ("GET", ["api", "scans"]) => {
            let list: Vec<Value> = state
                .scans
                .lock()
                .map(|s| s.iter().rev().map(|r| r.snapshot()).collect())
                .unwrap_or_default();
            send_json(&mut stream, 200, &json!({ "scans": list })).await;
        }
        ("POST", ["api", "monitor"]) => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if url.is_empty() {
                send_json(&mut stream, 400, &json!({"error": "url required"})).await;
            } else if body.get("confirmAuthorized").and_then(|v| v.as_bool()) != Some(true) {
                send_json(&mut stream, 400, &json!({"error": "confirm that you are authorised to test this target"})).await;
            } else {
                let cookie = body.get("cookie").and_then(|v| v.as_str()).map(|s| s.to_string());
                let hdrs: Vec<(String, String)> = body.get("headers").and_then(|v| v.as_str()).unwrap_or("")
                    .lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
                match lonkero_scanner::monitor::analyze(&url, cookie.as_deref(), &hdrs, body.get("viaChrome").and_then(|v| v.as_bool()).unwrap_or(false)).await {
                    Ok(v) => send_json(&mut stream, 200, &v).await,
                    Err(e) => send_json(&mut stream, 502, &json!({"error": e})).await,
                }
            }
        }
        ("POST", ["api", "scans"]) => match create_scan(&state, &req.body) {
            Ok(v) => send_json(&mut stream, 202, &v).await,
            Err(e) => send_json(&mut stream, 400, &json!({ "error": e })).await,
        },
        ("GET", ["api", "scans", id]) => match find_scan(&state, id) {
            Some(r) => {
                let mut snap = r.snapshot();
                snap["findings"] = Value::Array(r.findings());
                snap["modules"] = Value::Array(r.modules());
                snap["dorks"] = Value::Array(r.dorks());
                send_json(&mut stream, 200, &snap).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("DELETE", ["api", "scans", id]) => match find_scan(&state, id) {
            Some(r) => {
                let status = r.status();
                if status == "running" || status == "queued" {
                    send_json(&mut stream, 409, &json!({"error": "cancel the scan before deleting it"})).await;
                } else {
                    if let Ok(mut scans) = state.scans.lock() {
                        scans.retain(|s| s.id() != r.id());
                    }
                    let _ = std::fs::remove_file(state.scans_dir.join(format!("{}.json", r.id())));
                    send_json(&mut stream, 200, &json!({"ok": true})).await;
                }
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("POST", ["api", "scans", id, "cancel"]) => match find_scan(&state, id) {
            Some(r) => {
                r.cancel();
                // A scan that is still queued has no worker to notice the flag yet.
                if r.status() == "queued" {
                    r.finish("cancelled", None);
                    persist(&state, &r);
                }
                send_json(&mut stream, 200, &json!({"ok": true})).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("GET", ["api", "scans", id, "events"]) => match find_scan(&state, id) {
            Some(r) => {
                let after: u64 = req
                    .query
                    .get("after")
                    .and_then(|v| v.parse().ok())
                    .or_else(|| req.headers.get("last-event-id").and_then(|v| v.parse().ok()))
                    .unwrap_or(0);
                stream_events(&mut stream, r, after).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("GET", ["api", "scans", id, "report"]) => match find_scan(&state, id) {
            Some(r) => {
                let format = req.query.get("format").map(|s| s.as_str()).unwrap_or("json");
                let exclude = req.query.get("triage").map(|s| s == "exclude").unwrap_or(false);
                serve_report(&mut stream, &state, &r, format, exclude).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("GET", ["api", "diff"]) => {
            let base = req.query.get("base").and_then(|id| find_scan(&state, id));
            let target = req.query.get("target").and_then(|id| find_scan(&state, id));
            match (base, target) {
                (Some(a), Some(b)) => send_json(&mut stream, 200, &diff_json(&a, &b)).await,
                _ => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
            }
        }
        ("GET", ["api", "triage"]) => {
            let map = state.triage.lock().map(|t| t.clone()).unwrap_or_default();
            send_json(&mut stream, 200, &json!({ "triage": map })).await;
        }
        ("PUT", ["api", "triage", fp]) => match set_triage(&state, fp, &req.body) {
            Ok(v) => send_json(&mut stream, 200, &v).await,
            Err(e) => send_json(&mut stream, 400, &json!({ "error": e })).await,
        },
        ("GET", ["api", "presets"]) => {
            let list: Vec<Value> = state
                .presets
                .lock()
                .map(|p| {
                    p.iter()
                        .map(|(name, settings)| json!({ "name": name, "settings": mask_secrets(settings) }))
                        .collect()
                })
                .unwrap_or_default();
            send_json(&mut stream, 200, &json!({ "presets": list })).await;
        }
        ("PUT", ["api", "presets", name]) => match save_preset(&state, &url_decode(name), &req.body) {
            Ok(v) => send_json(&mut stream, 200, &v).await,
            Err(e) => send_json(&mut stream, 400, &json!({ "error": e })).await,
        },
        ("DELETE", ["api", "presets", name]) => {
            let name = url_decode(name);
            let removed = match state.presets.lock() {
                Ok(mut p) => {
                    let r = p.remove(&name).is_some();
                    save_json_file(&state.root.join("ui-presets.json"), &*p, true);
                    r
                }
                Err(_) => false,
            };
            if removed {
                send_json(&mut stream, 200, &json!({"ok": true})).await;
            } else {
                send_json(&mut stream, 404, &json!({"error": "preset not found"})).await;
            }
        }
        _ => send_json(&mut stream, 404, &json!({"error": "not found"})).await,
    }
}

// ----------------------------------------------------------------------
// Handlers
// ----------------------------------------------------------------------

fn info_json(state: &AppState) -> Value {
    let all = lonkero_scanner::modules::ids::get_all_module_ids();
    let modules: Vec<Value> = all
        .iter()
        .map(|id| json!({ "id": id, "authorized": state.scan_token.is_module_authorized(id) }))
        .collect();
    let authorized = modules.iter().filter(|m| m["authorized"] == json!(true)).count();
    let (running, queued) = state
        .scans
        .lock()
        .map(|s| {
            (
                s.iter().filter(|r| r.status() == "running").count(),
                s.iter().filter(|r| r.status() == "queued").count(),
            )
        })
        .unwrap_or((0, 0));
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "license": state.scan_token.license_type.to_string(),
        "maxTargets": state.scan_token.max_targets,
        "modules": modules,
        "modulesAuthorized": authorized,
        "modulesTotal": all.len(),
        "maxParallel": state.max_parallel,
        "running": running,
        "queued": queued,
    })
}

fn mask_secrets(settings: &Value) -> Value {
    let mut out = settings.clone();
    if let Some(obj) = out.as_object_mut() {
        for key in SECRET_KEYS.iter() {
            if let Some(v) = obj.get_mut(*key) {
                if v.as_str().map(|s| !s.is_empty()).unwrap_or(false) {
                    *v = Value::String(SAVED_SECRET.to_string());
                }
            }
        }
    }
    out
}

fn save_preset(state: &Arc<AppState>, name: &str, body: &[u8]) -> std::result::Result<Value, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 60 {
        return Err("preset name must be 1-60 characters".to_string());
    }
    let mut settings: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid request: {}", e))?;
    let obj = settings
        .as_object_mut()
        .ok_or_else(|| "settings must be an object".to_string())?;
    // Never store one-off fields in a preset.
    obj.remove("confirmAuthorized");
    obj.remove("preset");

    let mut presets = state.presets.lock().map_err(|_| "internal error".to_string())?;
    let existing = presets.get(name).cloned();
    for key in SECRET_KEYS.iter() {
        let is_placeholder = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .map(|s| s == SAVED_SECRET)
            .unwrap_or(false);
        if is_placeholder {
            // Keep the secret that is already stored for this preset.
            match existing.as_ref().and_then(|e| e.get(*key)).cloned() {
                Some(old) => {
                    obj.insert((*key).to_string(), old);
                }
                None => {
                    obj.remove(*key);
                }
            }
        }
    }
    presets.insert(name.to_string(), settings);
    save_json_file(&state.root.join("ui-presets.json"), &*presets, true);
    Ok(json!({ "ok": true, "name": name }))
}

/// Replace `__saved__` placeholders in a scan request with the preset's stored secrets.
fn resolve_secrets(state: &AppState, req: &mut StartScan) -> std::result::Result<(), String> {
    let uses_placeholder = [
        &req.cookie,
        &req.token,
        &req.basic_auth,
        &req.auth_password,
        &req.admin_password,
    ]
    .iter()
    .any(|f| f.as_deref() == Some(SAVED_SECRET));
    if !uses_placeholder {
        return Ok(());
    }
    let name = req
        .preset
        .clone()
        .ok_or_else(|| "saved credentials need a preset".to_string())?;
    let preset = state
        .presets
        .lock()
        .map_err(|_| "internal error".to_string())?
        .get(&name)
        .cloned()
        .ok_or_else(|| format!("preset '{}' no longer exists", name))?;

    let pick = |key: &str| -> Option<String> {
        preset.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
    };
    if req.cookie.as_deref() == Some(SAVED_SECRET) {
        req.cookie = pick("cookie");
    }
    if req.token.as_deref() == Some(SAVED_SECRET) {
        req.token = pick("token");
    }
    if req.basic_auth.as_deref() == Some(SAVED_SECRET) {
        req.basic_auth = pick("basicAuth");
    }
    if req.auth_password.as_deref() == Some(SAVED_SECRET) {
        req.auth_password = pick("authPassword");
    }
    if req.admin_password.as_deref() == Some(SAVED_SECRET) {
        req.admin_password = pick("adminPassword");
    }
    Ok(())
}

fn set_triage(state: &Arc<AppState>, fingerprint: &str, body: &[u8]) -> std::result::Result<Value, String> {
    if fingerprint.is_empty() || fingerprint.len() > 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid fingerprint".to_string());
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("invalid request: {}", e))?;
    let status = v["status"].as_str().unwrap_or("open").to_string();
    if !TRIAGE_STATUSES.contains(&status.as_str()) {
        return Err("status must be open, false_positive, fixed or accepted".to_string());
    }
    let mut note = v["note"].as_str().unwrap_or("").to_string();
    note.truncate(2000);

    let mut triage = state.triage.lock().map_err(|_| "internal error".to_string())?;
    if status == "open" && note.is_empty() {
        triage.remove(fingerprint);
    } else {
        triage.insert(
            fingerprint.to_string(),
            TriageEntry {
                status,
                note,
                updated_at: chrono::Utc::now().to_rfc3339(),
            },
        );
    }
    save_json_file(&state.root.join("ui-triage.json"), &*triage, false);
    Ok(json!({ "ok": true, "entry": triage.get(fingerprint) }))
}

/// Compare two scans by finding fingerprint.
fn diff_json(base: &ScanReporter, target: &ScanReporter) -> Value {
    let fp = |v: &Value| v["fingerprint"].as_str().unwrap_or("").to_string();
    let base_findings = base.findings();
    let target_findings = target.findings();
    let base_set: HashSet<String> = base_findings.iter().map(|v| fp(v)).collect();
    let target_set: HashSet<String> = target_findings.iter().map(|v| fp(v)).collect();

    let new: Vec<Value> = target_findings
        .iter()
        .filter(|v| !base_set.contains(&fp(*v)))
        .cloned()
        .collect();
    let unchanged: Vec<Value> = target_findings
        .iter()
        .filter(|v| base_set.contains(&fp(*v)))
        .cloned()
        .collect();
    let resolved: Vec<Value> = base_findings
        .iter()
        .filter(|v| !target_set.contains(&fp(*v)))
        .cloned()
        .collect();
    json!({
        "base": base.snapshot(),
        "target": target.snapshot(),
        "counts": { "new": new.len(), "resolved": resolved.len(), "unchanged": unchanged.len() },
        "new": new,
        "resolved": resolved,
        "unchanged": unchanged,
    })
}

fn create_scan(state: &Arc<AppState>, body: &[u8]) -> std::result::Result<Value, String> {
    let mut req: StartScan =
        serde_json::from_slice(body).map_err(|e| format!("invalid request: {}", e))?;

    if !req.confirm_authorized {
        return Err("You must confirm you are authorised to test the target(s)".to_string());
    }
    resolve_secrets(state, &mut req)?;

    req.targets = req
        .targets
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if req.targets.is_empty() {
        return Err("at least one target URL is required".to_string());
    }
    if req.targets.len() > 50 {
        return Err("too many targets (max 50)".to_string());
    }
    for t in &req.targets {
        match url::Url::parse(t) {
            Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {}
            _ => return Err(format!("invalid target URL (http/https required): {}", t)),
        }
    }
    if req.browser_assist.unwrap_or(false) && !lonkero_scanner::license::has_feature("browser_extension") {
        return Err("Browser-Assist requires a paid license (Personal or higher)".to_string());
    }

    let id = format!("scan_{}", uuid::Uuid::new_v4());
    // Never echo credentials back to the UI / history - just note that they are set.
    let authenticated = req.cookie.is_some()
        || req.token.is_some()
        || req.basic_auth.is_some()
        || req.auth_username.is_some();
    let config = json!({
        "mode": req.mode.clone().unwrap_or_else(|| "intelligent".to_string()),
        "crawl": req.crawl.unwrap_or(true),
        "maxDepth": req.max_depth.unwrap_or(3),
        "concurrency": req.concurrency.unwrap_or(50),
        "timeout": req.timeout.unwrap_or(30),
        "subdomains": req.subdomains.unwrap_or(false),
        "dorks": req.dorks.unwrap_or(false),
        "payloadIntensity": req.payload_intensity.clone().unwrap_or_else(|| "auto".to_string()),
        "browserAssist": req.browser_assist.unwrap_or(false),
        "skip": req.skip,
        "only": req.only,
        "authenticated": authenticated,
        "multiRole": req.multi_role.unwrap_or(false),
        "preset": req.preset,
    });

    let reporter = ScanReporter::new(&id, req.targets.clone(), config);
    reporter.set_status("queued");
    if let Ok(mut scans) = state.scans.lock() {
        scans.push(reporter.clone());
    }
    state
        .queue_tx
        .send(Job {
            reporter: reporter.clone(),
            req,
        })
        .map_err(|_| "scan queue is closed".to_string())?;
    info!("[UI] Scan {} queued", id);
    Ok(reporter.snapshot())
}

async fn stream_events(stream: &mut TcpStream, reporter: ScanReporter, after: u64) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n";
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }

    let (backlog, mut rx) = reporter.subscribe_after(after);
    let mut last = after;
    let mut finished = false;
    for ev in backlog {
        if write_event(stream, &ev).await.is_err() {
            return;
        }
        last = ev.seq;
        if ev.kind == "scan_finished" {
            finished = true;
        }
    }
    if finished {
        return;
    }

    loop {
        match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
            Ok(Ok(ev)) => {
                if ev.seq <= last {
                    continue;
                }
                last = ev.seq;
                if write_event(stream, &ev).await.is_err() {
                    return;
                }
                if ev.kind == "scan_finished" {
                    return;
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                // Slow client: resync from the replay buffer.
                for ev in reporter.backlog_after(last) {
                    last = ev.seq;
                    if write_event(stream, &ev).await.is_err() {
                        return;
                    }
                    if ev.kind == "scan_finished" {
                        return;
                    }
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return,
            Err(_) => {
                // keep-alive comment (also detects closed connections)
                if stream.write_all(b": keepalive\n\n").await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn write_event(
    stream: &mut TcpStream,
    ev: &lonkero_scanner::events::ScanEvent,
) -> std::io::Result<()> {
    let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    let frame = format!("id: {}\nevent: scan\ndata: {}\n\n", ev.seq, data);
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await
}

async fn serve_report(
    stream: &mut TcpStream,
    state: &Arc<AppState>,
    reporter: &ScanReporter,
    format: &str,
    exclude_triaged: bool,
) {
    let mut results = reporter.results();
    if results.is_empty() {
        send_json(stream, 404, &json!({"error": "no results available yet"})).await;
        return;
    }
    if exclude_triaged {
        let hidden: HashSet<String> = state
            .triage
            .lock()
            .map(|t| {
                t.iter()
                    .filter(|(_, e)| e.status == "false_positive" || e.status == "fixed")
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for r in results.iter_mut() {
            r.vulnerabilities
                .retain(|v| !hidden.contains(&events::fingerprint(v)));
        }
    }
    let id = reporter.id().to_string();

    let generated: anyhow::Result<(Vec<u8>, &'static str, &'static str)> = match format {
        "json" => serde_json::to_vec_pretty(&results)
            .map(|b| (b, "application/json", "json"))
            .map_err(|e| anyhow::anyhow!(e)),
        "html" => crate::generate_html_report(&results)
            .map(|s| (s.into_bytes(), "text/html; charset=utf-8", "html")),
        "markdown" | "md" => crate::generate_markdown_report(&results)
            .map(|s| (s.into_bytes(), "text/markdown; charset=utf-8", "md")),
        "sarif" => crate::generate_sarif_report(&results)
            .map(|s| (s.into_bytes(), "application/json", "sarif")),
        "csv" => crate::generate_csv_report(&results)
            .map(|s| (s.into_bytes(), "text/csv; charset=utf-8", "csv")),
        "junit" => crate::generate_junit_report(&results)
            .map(|s| (s.into_bytes(), "application/xml", "xml")),
        "pdf" => crate::generate_pdf_report(&results).map(|b| (b, "application/pdf", "pdf")),
        "xlsx" => crate::generate_xlsx_report(&results).map(|b| {
            (
                b,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
            )
        }),
        other => Err(anyhow::anyhow!("unknown format: {}", other)),
    };

    match generated {
        Ok((bytes, ctype, ext)) => {
            let disp = format!(
                "Content-Disposition: attachment; filename=\"lonkero-{}.{}\"\r\n",
                id, ext
            );
            let _ = send(stream, 200, ctype, &bytes, &disp).await;
        }
        Err(e) => {
            send_json(stream, 400, &json!({ "error": e.to_string() })).await;
        }
    }
}
