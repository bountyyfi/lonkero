// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

//! Live scan event stream.
//!
//! A `ScanReporter` collects everything that happens during a scan (log lines,
//! phase changes, module progress, findings, final results) as sequenced
//! `ScanEvent`s. Events are kept in a bounded replay buffer and broadcast to
//! live subscribers (the web UI streams them over SSE).
//!
//! Scanners do not need to know about the reporter:
//! - a `tracing` layer (`UiLogLayer`) turns the existing `info!` output into events,
//! - `VulnCollector` is a drop-in replacement for `Vec<Vulnerability>` that
//!   emits a `finding` event whenever a scanner adds results.

use crate::types::{ScanResults, Vulnerability};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Notify};

/// Maximum number of events kept for replay.
const BUFFER_CAP: usize = 50_000;
/// Broadcast channel capacity (slow subscribers resync from the buffer).
const CHANNEL_CAP: usize = 4096;

/// One sequenced event of a scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanEvent {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub data: Value,
}

#[derive(Default)]
struct State {
    status: String,
    phase: String,
    progress: f32,
    current_module: String,
    modules_done: u64,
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

static ACTIVE: Mutex<Option<ScanReporter>> = Mutex::new(None);

/// Mark `reporter` as the scan currently running (scans are executed one at a time).
pub fn set_active(reporter: Option<ScanReporter>) {
    if let Ok(mut guard) = ACTIVE.lock() {
        *guard = reporter;
    }
}

/// The reporter of the scan currently running, if any.
pub fn current() -> Option<ScanReporter> {
    ACTIVE.lock().ok().and_then(|g| g.clone())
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
    // Typed helpers
    // ------------------------------------------------------------------

    /// Record a log line. Also derives phase / module progress from the
    /// existing scanner log conventions ("Phase N: ..." and "  - Testing X").
    pub fn log(&self, level: &str, msg: &str) {
        if let Some(rest) = msg.strip_prefix("Phase ") {
            if let Some((num, name)) = rest.split_once(':') {
                if let Ok(n) = num.trim().parse::<f32>() {
                    let pct = (5.0 + (n / 8.0) * 90.0).min(95.0);
                    if let Ok(mut st) = self.inner.state.lock() {
                        st.phase = format!("Phase {}: {}", num.trim(), name.trim());
                        if pct > st.progress {
                            st.progress = pct;
                        }
                    }
                    self.emit(
                        "phase",
                        json!({ "number": n, "name": name.trim(), "progress": pct }),
                    );
                }
            }
        } else if msg.starts_with("  - ") {
            let label = msg.trim().trim_start_matches("- ").trim().to_string();
            if let Ok(mut st) = self.inner.state.lock() {
                st.current_module = label.clone();
                st.modules_done += 1;
            }
            self.emit("module", json!({ "label": label }));
        }
        self.emit("log", json!({ "level": level, "msg": msg }));
    }

    /// Emit a finding (de-duplicated by type/url/parameter while the scan runs).
    pub fn finding(&self, v: &Vulnerability) {
        let key = format!(
            "{}|{}|{}|{}",
            v.vuln_type,
            v.url,
            v.parameter.clone().unwrap_or_default(),
            v.category
        );
        let value = serde_json::to_value(v).unwrap_or(Value::Null);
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
        }
        self.emit("finding", value);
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
        let mut findings: Vec<Value> = Vec::new();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tests = 0u64;
        for r in &results {
            tests += r.tests_run;
            for v in &r.vulnerabilities {
                *counts.entry(v.severity.to_string().to_lowercase()).or_insert(0) += 1;
                findings.push(serde_json::to_value(v).unwrap_or(Value::Null));
            }
        }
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
        if let Ok(mut st) = self.inner.state.lock() {
            st.status = status.to_string();
            st.finished_at = Some(chrono::Utc::now().to_rfc3339());
            st.error = error;
            if status == "completed" {
                st.progress = 100.0;
            }
        }
        self.emit("scan_finished", self.snapshot());
    }

    /// Periodic metrics tick (called once a second by the server while running).
    pub fn emit_metrics(&self) {
        let (modules, findings, progress) = match self.inner.state.lock() {
            Ok(st) => (st.modules_done, st.findings.len(), st.progress),
            Err(_) => return,
        };
        self.emit(
            "metrics",
            json!({ "modulesDone": modules, "findings": findings, "progress": progress }),
        );
    }

    /// Current state as JSON (no findings, see `findings()`).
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
            "modulesDone": st.modules_done,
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
    ) {
        let mut findings: Vec<Value> = Vec::new();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tests = 0u64;
        for r in &results {
            tests += r.tests_run;
            for v in &r.vulnerabilities {
                *counts.entry(v.severity.to_string().to_lowercase()).or_insert(0) += 1;
                findings.push(serde_json::to_value(v).unwrap_or(Value::Null));
            }
        }
        if let Ok(mut st) = self.inner.state.lock() {
            st.status = status.to_string();
            st.started_at = started_at;
            st.finished_at = finished_at;
            st.error = error;
            st.findings = findings;
            st.counts = counts;
            st.tests_run = tests;
            st.results = results;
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
// Vulnerability collector
// ----------------------------------------------------------------------

/// Drop-in replacement for `Vec<Vulnerability>` that streams findings to the
/// active reporter as scanners add them.
pub struct VulnCollector {
    items: Vec<Vulnerability>,
    reporter: Option<ScanReporter>,
}

impl VulnCollector {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            reporter: current(),
        }
    }

    pub fn push(&mut self, v: Vulnerability) {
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

// ----------------------------------------------------------------------
// tracing layer
// ----------------------------------------------------------------------

/// `tracing` layer that forwards log events to the active scan's reporter.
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
