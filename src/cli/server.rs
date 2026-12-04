// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! `lonkero serve` - web UI with real-time scan streaming.
//!
//! A deliberately small HTTP/1.1 server built on tokio only (no extra
//! dependencies):
//!
//! ```text
//!   GET  /                              embedded single-page UI
//!   GET  /api/health
//!   GET  /api/modules                   scanner module ids (for --only / --skip)
//!   GET  /api/scans                     list scans (live + history)
//!   POST /api/scans                     start a scan (queued, one runs at a time)
//!   GET  /api/scans/:id                 snapshot + findings
//!   GET  /api/scans/:id/events?after=N  Server-Sent Events (replay + live)
//!   POST /api/scans/:id/cancel
//!   GET  /api/scans/:id/report?format=  json|html|markdown|sarif|csv|junit|pdf|xlsx
//! ```
//!
//! All `/api` routes require the access token (`Authorization: Bearer ..`
//! or `?token=..`, the latter because `EventSource` cannot set headers).

use anyhow::Result;
use lonkero_scanner::events::{self, ScanReporter};
use lonkero_scanner::license::LicenseStatus;
use lonkero_scanner::signing::ScanToken;
use lonkero_scanner::types::{ScanMode, ScanResults};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::OutputFormat;
use crate::SessionRecordingFormat;

const UI_HTML: &str = include_str!("ui.html");
const MAX_BODY: usize = 1024 * 1024;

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
    rate_limit: Option<u32>,
    no_rate_limit: Option<bool>,
    no_ml: Option<bool>,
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
    /// The operator must confirm they are authorised to test the target.
    confirm_authorized: bool,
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
    data_dir: PathBuf,
}

/// Entry point for `lonkero serve`.
pub async fn run_server(
    bind: String,
    ui_token: Option<String>,
    license_key: Option<String>,
) -> Result<()> {
    let token = ui_token.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    // Authorise once for all modules. The scan token is process-global, so every
    // scan started from the UI reuses this authorisation (same checks as the CLI).
    let requested = crate::determine_requested_modules(&[], &[]);
    let (license_status, scan_token) =
        crate::verify_license_before_scan(license_key.as_deref(), 1, requested).await?;

    let data_dir = dirs::home_dir()
        .map(|h| h.join(".lonkero").join("ui-scans"))
        .unwrap_or_else(|| PathBuf::from(".lonkero-ui-scans"));
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        warn!("[UI] Could not create history dir {}: {}", data_dir.display(), e);
    }

    let (queue_tx, mut queue_rx) = mpsc::unbounded_channel::<Job>();

    let state = Arc::new(AppState {
        token: token.clone(),
        scans: Mutex::new(load_history(&data_dir)),
        queue_tx,
        license_status,
        scan_token,
        license_key,
        data_dir,
    });

    // Scan worker: scans run strictly one at a time (scan authorisation is process-global).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            while let Some(job) = queue_rx.recv().await {
                run_job(&st, job).await;
            }
        });
    }

    let listener = TcpListener::bind(&bind).await?;
    let loopback = bind.starts_with("127.") || bind.starts_with("localhost") || bind.starts_with("[::1]");
    println!();
    println!("  Lonkero web UI");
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
        reporter.finish("cancelled", None);
        persist(state, &reporter);
        return;
    }

    reporter.set_status("running");
    events::set_active(Some(reporter.clone()));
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
    // so drive it on this worker thread instead of spawning it.
    let outcome: std::result::Result<(), String> = tokio::task::block_in_place(move || {
        tokio::runtime::Handle::current().block_on(async move {
            let mode = parse_mode(req.mode.as_deref());
            let fut = crate::run_scan(
                req.targets.clone(),
                mode,
                None,
                OutputFormat::Json,
                req.subdomains.unwrap_or(false),
                false,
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
                None,
                false,
                lonkero_scanner::browser_assist::AuthorizationType::SelfAuthorized,
                Vec::new(),
                None,
                license_key,
                req.no_ml.unwrap_or(false),
                Some(rep.clone()),
            );
            tokio::select! {
                res = fut => res.map_err(|e| e.to_string()),
                _ = rep.cancelled() => Err("cancelled".to_string()),
            }
        })
    });

    ticker.abort();
    events::set_active(None);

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

// ----------------------------------------------------------------------
// History persistence
// ----------------------------------------------------------------------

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
        "results": reporter.results(),
    });
    let path = state.data_dir.join(format!("{}.json", reporter.id()));
    match serde_json::to_vec(&doc) {
        Ok(bytes) => {
            if let Err(e) = std::fs::write(&path, bytes) {
                warn!("[UI] Could not save scan history {}: {}", path.display(), e);
            }
        }
        Err(e) => warn!("[UI] Could not serialize scan history: {}", e),
    }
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
        let started = doc["startedAt"].as_str().unwrap_or("").to_string();
        let reporter = ScanReporter::new(&id, targets, doc["config"].clone());
        reporter.restore(
            doc["status"].as_str().unwrap_or("completed"),
            started.clone(),
            doc["finishedAt"].as_str().map(|s| s.to_string()),
            doc["error"].as_str().map(|s| s.to_string()),
            results,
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
        ("POST", ["api", "scans"]) => match create_scan(&state, &req.body) {
            Ok(v) => send_json(&mut stream, 202, &v).await,
            Err(e) => send_json(&mut stream, 400, &json!({ "error": e })).await,
        },
        ("GET", ["api", "scans", id]) => match find_scan(&state, id) {
            Some(r) => {
                let mut snap = r.snapshot();
                snap["findings"] = Value::Array(r.findings());
                send_json(&mut stream, 200, &snap).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        ("POST", ["api", "scans", id, "cancel"]) => match find_scan(&state, id) {
            Some(r) => {
                r.cancel();
                // A scan that is still queued never reaches the worker's cancel path
                // until its turn, so mark it right away.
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
                serve_report(&mut stream, &r, format).await;
            }
            None => send_json(&mut stream, 404, &json!({"error": "scan not found"})).await,
        },
        _ => send_json(&mut stream, 404, &json!({"error": "not found"})).await,
    }
}

fn create_scan(state: &Arc<AppState>, body: &[u8]) -> std::result::Result<Value, String> {
    let mut req: StartScan =
        serde_json::from_slice(body).map_err(|e| format!("invalid request: {}", e))?;

    if !req.confirm_authorized {
        return Err("You must confirm you are authorised to test the target(s)".to_string());
    }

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
        "skip": req.skip,
        "only": req.only,
        "authenticated": authenticated,
        "multiRole": req.multi_role.unwrap_or(false),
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

async fn serve_report(stream: &mut TcpStream, reporter: &ScanReporter, format: &str) {
    let results = reporter.results();
    if results.is_empty() {
        send_json(stream, 404, &json!({"error": "no results available yet"})).await;
        return;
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
