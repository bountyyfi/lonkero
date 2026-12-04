// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! Live scan event stream.
//!
//! A `ScanReporter` collects everything that happens during a scan (log lines,
//! phase changes, per-check progress, findings, final results) as sequenced
//! `ScanEvent`s. Events are kept in a bounded replay buffer and broadcast to
//! live subscribers (the web UI streams them over SSE).
//!
//! Several scans can run in parallel: each scan's future is wrapped in
//! `scope()` so log lines, findings and test counts are attributed to the right
//! reporter. Scanners do not need to know about the reporter:
//! - `UiLogLayer` turns the existing `info!` output into events,
//! - `VulnCollector` is a drop-in replacement for `Vec<Vulnerability>` that
//!   emits a `finding` event whenever a scanner adds results,
//! - `TestCounter` is a drop-in replacement for the `u64` test counter; every
//!   `total_tests += n` after a scanner returns marks that check as finished.

use crate::types::{ScanResults, Vulnerability};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{broadcast, Notify};

/// Maximum number of events kept for replay.
const BUFFER_CAP: usize = 50_000;
/// Broadcast channel capacity (slow subscribers resync from the buffer).
const CHANNEL_CAP: usize = 4096;

/// Relative weight of each scan phase for the overall progress estimate.
const PHASES: [(&str, f32); 10] = [
    ("0", 0.10),
    ("0.5", 0.05),
    ("1", 0.25),
    ("2", 0.05),
    ("3", 0.10),
    ("4", 0.10),
    ("5", 0.15),
    ("6", 0.05),
    ("7", 0.10),
    ("8", 0.05),
];

/// One sequenced event of a scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanEvent {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub data: Value,
}

/// One check (scanner module) of a scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ModuleRec {
    index: usize,
    label: String,
    phase: String,
    /// running | done | skipped
    status: String,
    started_at: String,
    ms: u64,
    tests: u64,
    findings: u64,
    #[serde(skip)]
    started: Option<Instant>,
}

#[derive(Default)]
struct State {
    status: String,
    phase: String,
    phase_key: String,
    progress: f32,
    current_module: String,
    modules: Vec<ModuleRec>,
    expected: HashMap<String, f64>,
    dorks: Vec<Value>,
    tests_run: u64,
    counts: BTreeMap<String, u64>,
    findings: Vec<Value>,
    seen: HashSet<String>,
    started_at: String,
    finished_at: Option<String>,
    error: Option<String>,
    results: Vec<ScanResults>,
}

struct Inner {
    scan_id: String,
    targets: Vec<String>,
    config: Value,
    seq: AtomicU64,
    tx: broadcast::Sender<ScanEvent>,
    buffer: Mutex<VecDeque<ScanEvent>>,
    state: Mutex<State>,
    cancelled: AtomicBool,
    cancel_notify: Notify,
}

/// Cheap-to-clone handle to the event stream and state of one scan.
#[derive(Clone)]
pub struct ScanReporter {
    inner: Arc<Inner>,
}

tokio::task_local! {
    static CURRENT: ScanReporter;
}

static ACTIVE: Mutex<Vec<ScanReporter>> = Mutex::new(Vec::new());

/// Register a running scan (fallback attribution for tasks spawned by scanners).
pub fn register(reporter: &ScanReporter) {
    if let Ok(mut g) = ACTIVE.lock() {
        g.push(reporter.clone());
    }
}

/// Remove a scan from the running set.
pub fn unregister(scan_id: &str) {
    if let Ok(mut g) = ACTIVE.lock() {
        g.retain(|r| r.id() != scan_id);
    }
}

/// Run `fut` with `reporter` as the current scan (used for parallel scans).
pub async fn scope<F: Future>(reporter: ScanReporter, fut: F) -> F::Output {
    CURRENT.scope(reporter, fut).await
}

/// The reporter of the scan the caller belongs to.
///
/// Inside `scope()` this is exact. In tasks spawned by scanners (which lose the
/// task-local) it falls back to the only running scan, if there is exactly one.
pub fn current() -> Option<ScanReporter> {
    if let Ok(r) = CURRENT.try_with(|r| r.clone()) {
        return Some(r);
    }
    let g = ACTIVE.lock().ok()?;
    if g.len() == 1 {
        g.first().cloned()
    } else {
        None
    }
}

/// Stable identity of a finding across scans: type + category + host:port/path + parameter.
pub fn fingerprint(v: &Vulnerability) -> String {
    let location = match url::Url::parse(&v.url) {
        Ok(u) => format!(
            "{}:{}{}",
            u.host_str().unwrap_or("").to_lowercase(),
            u.port_or_known_default().unwrap_or(0),
            u.path()
        ),
        Err(_) => v.url.clone(),
    };
    let key = format!(
        "{}|{}|{}|{}",
        v.vuln_type.to_lowercase(),
        v.category.to_lowercase(),
        location,
        v.parameter.clone().unwrap_or_default().to_lowercase()
    );
    let digest = Sha256::digest(key.as_bytes());
    hex::encode(&digest[..8])
}

/// A finding as JSON, including its `fingerprint`.
pub fn finding_value(v: &Vulnerability) -> Value {
    let mut val = serde_json::to_value(v).unwrap_or(Value::Null);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("fingerprint".to_string(), Value::String(fingerprint(v)));
    }
    val
}

fn phase_key(n: f32) -> String {
    if n.fract() == 0.0 {
        format!("{}", n as i64)
    } else {
        format!("{}", n)
    }
}

/// Overall progress estimate (0-97): phase weights plus progress inside the
/// current phase (finished checks vs. the count seen in earlier scans, or an
/// asymptotic estimate when there is no history). Never goes backwards.
fn compute_progress(st: &State) -> f32 {
    let mut before = 0.0f32;
    let mut weight = 0.0f32;
    let mut found = false;
    for (k, w) in PHASES.iter() {
        if *k == st.phase_key {
            weight = *w;
            found = true;
            break;
        }
        before += *w;
    }
    if !found {
        return st.progress;
    }
    let done = st
        .modules
        .iter()
        .filter(|m| m.phase == st.phase_key && m.status == "done")
        .count() as f32;
    let within = match st.expected.get(&st.phase_key) {
        Some(e) if *e > 0.0 => (done / *e as f32).min(0.98),
        _ => done / (done + 4.0),
    };
    let p = 2.0 + (before + weight * within) * 95.0;
    p.max(st.progress).min(97.0)
}

fn module_done_payload(m: &ModuleRec) -> Value {
    json!({ "index": m.index, "ms": m.ms, "tests": m.tests, "findings": m.findings })
}

impl ScanReporter {
    pub fn new(scan_id: &str, targets: Vec<String>, config: Value) -> Self {
        let (tx, _) = broadcast::channel(CHANNEL_CAP);
        let state = State {
            status: "queued".to_string(),
            started_at: chrono::Utc::now().to_rfc3339(),
            ..Default::default()
        };
        Self {
            inner: Arc::new(Inner {
                scan_id: scan_id.to_string(),
                targets,
                config,
                seq: AtomicU64::new(0),
                tx,
                buffer: Mutex::new(VecDeque::new()),
                state: Mutex::new(state),
                cancelled: AtomicBool::new(false),
                cancel_notify: Notify::new(),
            }),
        }
    }

    pub fn id(&self) -> &str {
        &self.inner.scan_id
    }

    pub fn targets(&self) -> &[String] {
        &self.inner.targets
    }

    // ------------------------------------------------------------------
    // Core emit / subscribe
    // ------------------------------------------------------------------

    /// Append an event to the replay buffer and broadcast it.
    pub fn emit(&self, kind: &str, data: Value) {
        let mut buf = match self.inner.buffer.lock() {
            Ok(b) => b,
            Err(_) => return,
        };
        let seq = self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ev = ScanEvent {
            seq,
            ts: chrono::Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            data,
        };
        buf.push_back(ev.clone());
        while buf.len() > BUFFER_CAP {
            buf.pop_front();
        }
        // Sending while holding the buffer lock keeps replay + live ordering consistent.
        let _ = self.inner.tx.send(ev);
    }

    /// Atomically get the backlog after `after` and a receiver for everything newer.
    pub fn subscribe_after(&self, after: u64) -> (Vec<ScanEvent>, broadcast::Receiver<ScanEvent>) {
        let buf = self.inner.buffer.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.tx.subscribe();
        let backlog: Vec<ScanEvent> = buf.iter().filter(|e| e.seq > after).cloned().collect();
        (backlog, rx)
    }

    /// Events with `seq > after` from the replay buffer.
    pub fn backlog_after(&self, after: u64) -> Vec<ScanEvent> {
        let buf = self.inner.buffer.lock().unwrap_or_else(|e| e.into_inner());
        buf.iter().filter(|e| e.seq > after).cloned().collect()
    }

    // ------------------------------------------------------------------
    // Logs, phases and checks
    // ------------------------------------------------------------------

    /// Record a log line. Phase and check progress are derived from the scanner
    /// log conventions ("Phase N: ..." and "  - Testing X").
    pub fn log(&self, level: &str, msg: &str) {
        if let Some(rest) = msg.strip_prefix("Phase ") {
            if let Some((num, name)) = rest.split_once(':') {
                if let Ok(n) = num.trim().parse::<f32>() {
                    self.phase_started(n, name.trim());
                }
            }
        } else if let Some(rest) = msg.strip_prefix("  - ") {
            let label = rest.trim();
            let starts = ["Testing", "Checking", "Scanning", "Running"];
            if starts.iter().any(|s| label.starts_with(s)) {
                self.module_start(label);
            } else if label.starts_with("Skipping") {
                self.module_skip(label);
            }
        }
        self.emit("log", json!({ "level": level, "msg": msg }));
    }

    fn phase_started(&self, n: f32, name: &str) {
        let key = phase_key(n);
        let mut closed: Option<Value> = None;
        let progress = {
            let mut st = match self.inner.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            // A check still marked running when the next phase begins is finished.
            if let Some(last) = st.modules.last_mut() {
                if last.status == "running" {
                    last.status = "done".to_string();
                    last.ms = last.started.map(|s| s.elapsed().as_millis() as u64).unwrap_or(0);
                    closed = Some(module_done_payload(last));
                }
            }
            st.phase = format!("Phase {}: {}", key, name);
            st.phase_key = key.clone();
            let p = compute_progress(&*st);
            st.progress = p;
            p
        };
        if let Some(c) = closed {
            self.emit("module_done", c);
        }
        self.emit(
            "phase",
            json!({ "number": n, "key": key, "name": name, "progress": progress }),
        );
    }

    fn module_start(&self, label: &str) {
        let mut closed: Option<Value> = None;
        let (idx, phase) = {
            let mut st = match self.inner.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            if let Some(last) = st.modules.last_mut() {
                if last.status == "running" {
                    last.status = "done".to_string();
                    last.ms = last.started.map(|s| s.elapsed().as_millis() as u64).unwrap_or(0);
                    closed = Some(module_done_payload(last));
                }
            }
            let idx = st.modules.len();
            let phase = st.phase_key.clone();
            st.modules.push(ModuleRec {
                index: idx,
                label: label.to_string(),
                phase: phase.clone(),
                status: "running".to_string(),
                started_at: chrono::Utc::now().to_rfc3339(),
                started: Some(Instant::now()),
                ..Default::default()
            });
            st.current_module = label.to_string();
            let p = compute_progress(&*st);
            st.progress = p;
            (idx, phase)
        };
        if let Some(c) = closed {
            self.emit("module_done", c);
        }
        self.emit(
            "module",
            json!({ "index": idx, "label": label, "phase": phase }),
        );
    }

    fn module_skip(&self, label: &str) {
        let (idx, phase) = {
            let mut st = match self.inner.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            let idx = st.modules.len();
            let phase = st.phase_key.clone();
            st.modules.push(ModuleRec {
                index: idx,
                label: label.to_string(),
                phase: phase.clone(),
                status: "skipped".to_string(),
                started_at: chrono::Utc::now().to_rfc3339(),
                ..Default::default()
            });
            (idx, phase)
        };
        self.emit(
            "module_skip",
            json!({ "index": idx, "label": label, "phase": phase }),
        );
    }

    /// A scanner returned `n` tests: the running check is finished.
    pub fn tests_done(&self, n: u64) {
        let mut done: Option<Value> = None;
        {
            let mut st = match self.inner.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            st.tests_run += n;
            let mut finished = false;
            if let Some(last) = st.modules.last_mut() {
                if last.status == "running" {
                    last.status = "done".to_string();
                    last.ms = last.started.map(|s| s.elapsed().as_millis() as u64).unwrap_or(0);
                    last.tests += n;
                    done = Some(module_done_payload(last));
                    finished = true;
                }
            }
            if finished {
                let p = compute_progress(&*st);
                st.progress = p;
            }
        }
        if let Some(d) = done {
            self.emit("module_done", d);
        }
    }

    /// Feed phase check-counts seen in earlier scans (improves the progress estimate).
    pub fn set_expectations(&self, expected: HashMap<String, f64>) {
        if let Ok(mut st) = self.inner.state.lock() {
            st.expected = expected;
        }
    }

    /// Number of finished checks per phase (for learning expectations).
    pub fn phase_module_counts(&self) -> HashMap<String, u64> {
        let mut out: HashMap<String, u64> = HashMap::new();
        if let Ok(st) = self.inner.state.lock() {
            for m in st.modules.iter().filter(|m| m.status == "done") {
                *out.entry(m.phase.clone()).or_insert(0) += 1;
            }
        }
        out
    }

    pub fn modules(&self) -> Vec<Value> {
        self.inner
            .state
            .lock()
            .map(|st| {
                st.modules
                    .iter()
                    .map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
                    .collect()
            })
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------
    // Findings, dorks, results
    // ------------------------------------------------------------------

    /// Emit a finding (de-duplicated by type/url/parameter while the scan runs).
    pub fn finding(&self, v: &Vulnerability) {
        let key = format!(
            "{}|{}|{}|{}",
            v.vuln_type,
            v.url,
            v.parameter.clone().unwrap_or_default(),
            v.category
        );
        let value = finding_value(v);
        {
            let mut st = match self.inner.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            if !st.seen.insert(key) {
                return;
            }
            *st.counts.entry(v.severity.to_string().to_lowercase()).or_insert(0) += 1;
            st.findings.push(value.clone());
            if let Some(last) = st.modules.last_mut() {
                if last.status == "running" {
                    last.findings += 1;
                }
            }
        }
        self.emit("finding", value);
    }

    /// Google-dork queries generated for a target (shown in the UI instead of stdout).
    pub fn add_dorks(&self, dorks: Value) {
        if let Ok(mut st) = self.inner.state.lock() {
            st.dorks.push(dorks.clone());
        }
        self.emit("dorks", dorks);
    }

    pub fn dorks(&self) -> Vec<Value> {
        self.inner
            .state
            .lock()
            .map(|s| s.dorks.clone())
            .unwrap_or_default()
    }

    /// Change scan status (queued / running / completed / failed / cancelled).
    pub fn set_status(&self, status: &str) {
        if let Ok(mut st) = self.inner.state.lock() {
            st.status = status.to_string();
            if status == "running" {
                st.started_at = chrono::Utc::now().to_rfc3339();
            }
        }
        self.emit("status", json!({ "status": status }));
    }

    /// Store the final (de-duplicated, signed) results and replace the live finding list.
    pub fn set_results(&self, results: Vec<ScanResults>) {
        let (findings, counts, tests) = Self::summarize(&results);
        if let Ok(mut st) = self.inner.state.lock() {
            st.findings = findings.clone();
            st.counts = counts.clone();
            st.tests_run = tests;
            st.results = results;
        }
        self.emit(
            "results",
            json!({ "findings": findings, "counts": counts, "testsRun": tests }),
        );
    }

    fn summarize(results: &[ScanResults]) -> (Vec<Value>, BTreeMap<String, u64>, u64) {
        let mut findings: Vec<Value> = Vec::new();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tests = 0u64;
        for r in results {
            tests += r.tests_run;
            for v in &r.vulnerabilities {
                *counts.entry(v.severity.to_string().to_lowercase()).or_insert(0) += 1;
                findings.push(finding_value(v));
            }
        }
        (findings, counts, tests)
    }

    pub fn results(&self) -> Vec<ScanResults> {
        self.inner
            .state
            .lock()
            .map(|s| s.results.clone())
            .unwrap_or_default()
    }

    pub fn findings(&self) -> Vec<Value> {
        self.inner
            .state
            .lock()
            .map(|s| s.findings.clone())
            .unwrap_or_default()
    }

    pub fn status(&self) -> String {
        self.inner
            .state
            .lock()
            .map(|s| s.status.clone())
            .unwrap_or_default()
    }

    /// Mark the scan finished and emit the terminal `scan_finished` event.
    pub fn finish(&self, status: &str, error: Option<String>) {
        let mut closed: Option<Value> = None;
        if let Ok(mut st) = self.inner.state.lock() {
            if let Some(last) = st.modules.last_mut() {
                if last.status == "running" {
                    last.status = "done".to_string();
                    last.ms = last.started.map(|s| s.elapsed().as_millis() as u64).unwrap_or(0);
                    closed = Some(module_done_payload(last));
                }
            }
            st.status = status.to_string();
            st.finished_at = Some(chrono::Utc::now().to_rfc3339());
            st.error = error;
            if status == "completed" {
                st.progress = 100.0;
            }
        }
        if let Some(c) = closed {
            self.emit("module_done", c);
        }
        self.emit("scan_finished", self.snapshot());
    }

    /// Periodic metrics tick (called once a second by the server while running).
    pub fn emit_metrics(&self) {
        let data = match self.inner.state.lock() {
            Ok(st) => json!({
                "modulesDone": st.modules.iter().filter(|m| m.status == "done").count(),
                "modulesStarted": st.modules.len(),
                "findings": st.findings.len(),
                "testsRun": st.tests_run,
                "progress": st.progress,
            }),
            Err(_) => return,
        };
        self.emit("metrics", data);
    }

    /// Current state as JSON (no findings / checks, see `findings()` / `modules()`).
    pub fn snapshot(&self) -> Value {
        let st = match self.inner.state.lock() {
            Ok(s) => s,
            Err(e) => e.into_inner(),
        };
        json!({
            "scanId": self.inner.scan_id,
            "targets": self.inner.targets,
            "config": self.inner.config,
            "status": st.status,
            "phase": st.phase,
            "progress": st.progress,
            "currentModule": st.current_module,
            "modulesDone": st.modules.iter().filter(|m| m.status == "done").count(),
            "modulesStarted": st.modules.len(),
            "testsRun": st.tests_run,
            "counts": st.counts,
            "findingsCount": st.findings.len(),
            "startedAt": st.started_at,
            "finishedAt": st.finished_at,
            "error": st.error,
            "lastSeq": self.inner.seq.load(Ordering::SeqCst),
        })
    }

    /// Rebuild a finished scan from disk (history).
    pub fn restore(
        &self,
        status: &str,
        started_at: String,
        finished_at: Option<String>,
        error: Option<String>,
        results: Vec<ScanResults>,
        modules: Vec<Value>,
        dorks: Vec<Value>,
    ) {
        let (findings, counts, tests) = Self::summarize(&results);
        let mods: Vec<ModuleRec> = modules
            .into_iter()
            .filter_map(|m| serde_json::from_value::<ModuleRec>(m).ok())
            .collect();
        if let Ok(mut st) = self.inner.state.lock() {
            st.status = status.to_string();
            st.started_at = started_at;
            st.finished_at = finished_at;
            st.error = error;
            st.findings = findings;
            st.counts = counts;
            st.tests_run = tests;
            st.results = results;
            st.modules = mods;
            st.dorks = dorks;
            st.progress = if status == "completed" { 100.0 } else { 0.0 };
        }
    }

    // ------------------------------------------------------------------
    // Cancellation
    // ------------------------------------------------------------------

    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        self.inner.cancel_notify.notify_one();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Resolves once `cancel()` has been called.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.inner.cancel_notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

// ----------------------------------------------------------------------
// Drop-in collectors used by the scan pipeline
// ----------------------------------------------------------------------

/// Drop-in replacement for `Vec<Vulnerability>` that streams findings to the
/// scan's reporter as scanners add them.
pub struct VulnCollector {
    items: Vec<Vulnerability>,
    reporter: Option<ScanReporter>,
}

/// Confidence gate: a finding that no scanner could verify must not be reported as CRITICAL.
/// Heuristic detections are capped at HIGH (and CVSS at 8.9) so triage effort goes to proven issues.
pub fn apply_confidence_gate(v: &mut Vulnerability) {
    use crate::types::Severity;
    if !v.verified && v.severity == Severity::Critical {
        v.severity = Severity::High;
        if v.cvss > 8.9 {
            v.cvss = 8.9;
        }
        v.description.push_str(" [Severity capped at HIGH: the finding is not verified.]");
    }
}

impl VulnCollector {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            reporter: current(),
        }
    }

    pub fn push(&mut self, mut v: Vulnerability) {
        apply_confidence_gate(&mut v);
        if let Some(r) = &self.reporter {
            r.finding(&v);
        }
        self.items.push(v);
    }

    pub fn extend<I: IntoIterator<Item = Vulnerability>>(&mut self, iter: I) {
        for v in iter {
            self.push(v);
        }
    }

    pub fn into_inner(self) -> Vec<Vulnerability> {
        self.items
    }
}

impl Default for VulnCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for VulnCollector {
    type Target = Vec<Vulnerability>;
    fn deref(&self) -> &Self::Target {
        &self.items
    }
}

impl<'a> IntoIterator for &'a VulnCollector {
    type Item = &'a Vulnerability;
    type IntoIter = std::slice::Iter<'a, Vulnerability>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

/// Drop-in replacement for the `u64` test counter. Each `+=` happens right after a
/// scanner returns, so it also marks the running check as finished in the UI.
pub struct TestCounter {
    total: u64,
    reporter: Option<ScanReporter>,
}

impl TestCounter {
    pub fn new() -> Self {
        Self {
            total: 0,
            reporter: current(),
        }
    }

    pub fn get(&self) -> u64 {
        self.total
    }
}

impl Default for TestCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::AddAssign<u64> for TestCounter {
    fn add_assign(&mut self, n: u64) {
        self.total += n;
        if let Some(r) = &self.reporter {
            r.tests_done(n);
        }
    }
}

impl std::fmt::Display for TestCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.total)
    }
}

// ----------------------------------------------------------------------
// tracing layer
// ----------------------------------------------------------------------

/// `tracing` layer that forwards log events to the current scan's reporter.
pub struct UiLogLayer;

struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{:?}", value);
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for UiLogLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        if let Some(reporter) = current() {
            let mut visitor = MessageVisitor {
                message: String::new(),
            };
            event.record(&mut visitor);
            if visitor.message.is_empty() {
                return;
            }
            let level = event.metadata().level().to_string().to_lowercase();
            reporter.log(&level, &visitor.message);
        }
    }
}
