// Copyright (c) 2026 Bountyy Oy. All rights reserved.
// This software is proprietary and confidential.

use anyhow::{Context, Result};
use moka::future::Cache;
use reqwest::Client;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

use crate::analysis::{
    ErrorType, IntelligenceBus, PatternType, ResponseAnalyzer, SecurityIndicator,
};
use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use crate::rate_limiter::AdaptiveRateLimiter;

/// Generate a randomized browser User-Agent that looks like a real browser
/// Each call generates unique version numbers - indistinguishable from real users
/// Scanner identification moved to From header (RFC 7231) to avoid WAF blocks
fn generate_user_agent() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Simple random based on time nanoseconds
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();

    // Random version components (realistic ranges)
    let chrome_major = 118 + (nanos % 12) as u8;      // 118-129
    let chrome_build = 5000 + (nanos / 7 % 1000);     // 5000-5999
    let chrome_patch = nanos / 13 % 200;              // 0-199
    let firefox_major = 115 + (nanos / 3 % 15) as u8; // 115-129
    let _safari_minor = (nanos / 11 % 5) as u8;        // 0-4
    let _edge_major = chrome_major;
    let macos_minor = 2 + (nanos / 17 % 4) as u8;     // 2-5

    // Pure browser User-Agents - no scanner identification (moved to From header)
    let variants: [fn(u32, u8, u32, u32, u8, u8) -> String; 10] = [
        // Chrome Windows
        |_, cm, cb, cp, _, _| format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36",
            cm, cb, cp
        ),
        // Chrome macOS
        |_, cm, cb, cp, mm, _| format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_{}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36",
            mm, cm, cb, cp
        ),
        // Chrome Linux
        |_, cm, cb, cp, _, _| format!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36",
            cm, cb, cp
        ),
        // Firefox Windows
        |_, _, _, _, _, fm| format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{}.0) Gecko/20100101 Firefox/{}.0",
            fm, fm
        ),
        // Firefox macOS
        |_, _, _, _, mm, fm| format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.{}; rv:{}.0) Gecko/20100101 Firefox/{}.0",
            mm, fm, fm
        ),
        // Firefox Linux
        |_, _, _, _, _, fm| format!(
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:{}.0) Gecko/20100101 Firefox/{}.0",
            fm, fm
        ),
        // Safari macOS
        |_, _, _, _, mm, sm| format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_{}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{} Safari/605.1.15",
            mm, sm
        ),
        // Edge Windows
        |_, cm, cb, cp, _, _| format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36 Edg/{}.0.{}.{}",
            cm, cb, cp, cm, cb, cp
        ),
        // Opera Windows
        |_, cm, cb, cp, _, _| format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36 OPR/{}.0.0.0",
            cm, cb, cp, cm - 12
        ),
        // Brave Windows
        |_, cm, cb, cp, _, _| format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36",
            cm, cb, cp
        ),
    ];

    let variant_idx = (nanos / 19) as usize % variants.len();
    variants[variant_idx](nanos, chrome_major, chrome_build, chrome_patch, macos_minor, firefox_major)
}

/// Get a browser User-Agent - generates unique one each time
fn get_browser_user_agent() -> String {
    generate_user_agent()
}

/// Maximum response body size (10MB) to prevent memory exhaustion
const MAX_BODY_SIZE: usize = 10 * 1024 * 1024;

/// Optimized connection pool settings for high throughput
const DEFAULT_POOL_IDLE_PER_HOST: usize = 32;
const DEFAULT_POOL_MAX_IDLE_TIMEOUT: u64 = 90;

#[derive(Clone)]
pub struct HttpClient {
    client: Arc<Client>,
    /// Same settings as `client` but never follows redirects
    client_no_redirect: Arc<Client>,
    timeout: Duration,
    max_retries: u32,
    rate_limiter: Option<Arc<AdaptiveRateLimiter>>,
    cache: Option<Arc<Cache<String, HttpResponse>>>,
    circuit_breaker: Option<Arc<CircuitBreaker>>,
    max_body_size: usize,
    /// Optional response analyzer for semantic understanding
    response_analyzer: Option<Arc<ResponseAnalyzer>>,
    /// Optional intelligence bus for broadcasting findings
    intelligence_bus: Option<Arc<IntelligenceBus>>,
    /// Optional real-browser transport (Browser-Assist): in-scope requests go through Chrome
    browser: Arc<std::sync::RwLock<Option<Arc<crate::browser_assist::BrowserAssistClient>>>>,
    /// Per-origin "catch-all" fingerprint (server answers 200 for any path)
    catchall: Arc<tokio::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::OnceCell<Option<CatchAll>>>>>>,
    /// URLs given as scan targets: never rewritten by the catch-all filter
    protected: Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
}

/// Fingerprint of a server's response to a non-existent path.
#[derive(Debug, Clone)]
pub struct CatchAll {
    len: usize,
    ctype: String,
}

impl HttpClient {
    pub fn new(timeout_secs: u64, max_retries: u32) -> Result<Self> {
        Self::with_config(timeout_secs, max_retries, false, false, 0, 0)
    }

    pub fn with_config(
        timeout_secs: u64,
        max_retries: u32,
        http2_enabled: bool,
        http2_adaptive_window: bool,
        _http2_max_concurrent_streams: usize,
        pool_max_idle_per_host: usize,
    ) -> Result<Self> {
        let pool_idle = if pool_max_idle_per_host > 0 {
            pool_max_idle_per_host
        } else {
            DEFAULT_POOL_IDLE_PER_HOST
        };

        // CRITICAL SECURITY: Certificate validation configuration
        // This setting controls whether the HTTP client accepts invalid/self-signed SSL certificates
        //
        // PRODUCTION: Must be false (default) - rejects invalid certificates
        // DEV/TESTING: Can be set to true via ACCEPT_INVALID_CERTS=true environment variable
        //              for testing against self-signed certificates only
        //
        // Security implications of setting to true:
        // - Disables certificate chain validation
        // - Allows man-in-the-middle (MITM) attacks
        // - Bypasses hostname verification
        // - Should NEVER be true in production environments
        let accept_invalid_certs = std::env::var("ACCEPT_INVALID_CERTS")
            .unwrap_or_else(|_| "false".to_string())
            .parse::<bool>()
            .unwrap_or(false); // Default to false for security

        // SECURITY WARNING: Alert when running in insecure mode
        if accept_invalid_certs {
            eprintln!("\n========================================");
            eprintln!("WARNING: INSECURE MODE ENABLED!");
            eprintln!("========================================");
            eprintln!("Certificate validation is DISABLED!");
            eprintln!("This makes the scanner vulnerable to MITM attacks.");
            eprintln!("NEVER use this in production environments.");
            eprintln!("Only for dev/testing with self-signed certificates.");
            eprintln!("========================================\n");
        }

        // Multi-layer identification headers - look like normal browser traffic
        // but allow identification if admin investigates their logs
        let mut default_headers = reqwest::header::HeaderMap::new();

        // Layer 1: From header (RFC 7231) - standard bot identification
        // Rarely blocked because legitimate crawlers use it
        default_headers.insert(
            reqwest::header::FROM,
            reqwest::header::HeaderValue::from_static("scanner@lonkero.bountyy.fi"),
        );

        // Layer 2: Accept-Language with Finnish locale hint
        // Looks completely normal, but hints at origin
        default_headers.insert(
            reqwest::header::ACCEPT_LANGUAGE,
            reqwest::header::HeaderValue::from_static("en-US,en;q=0.9,fi;q=0.8"),
        );

        // Layer 3: Standard browser headers for stealth
        default_headers.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"),
        );
        default_headers.insert(
            reqwest::header::ACCEPT_ENCODING,
            reqwest::header::HeaderValue::from_static("gzip, deflate, br"),
        );
        default_headers.insert(
            reqwest::header::DNT,
            reqwest::header::HeaderValue::from_static("1"),
        );
        default_headers.insert(
            reqwest::header::UPGRADE_INSECURE_REQUESTS,
            reqwest::header::HeaderValue::from_static("1"),
        );

        // Layer 4: Sec-Fetch headers (modern browsers send these)
        default_headers.insert(
            reqwest::header::HeaderName::from_static("sec-fetch-dest"),
            reqwest::header::HeaderValue::from_static("document"),
        );
        default_headers.insert(
            reqwest::header::HeaderName::from_static("sec-fetch-mode"),
            reqwest::header::HeaderValue::from_static("navigate"),
        );
        default_headers.insert(
            reqwest::header::HeaderName::from_static("sec-fetch-site"),
            reqwest::header::HeaderValue::from_static("none"),
        );
        default_headers.insert(
            reqwest::header::HeaderName::from_static("sec-fetch-user"),
            reqwest::header::HeaderValue::from_static("?1"),
        );

        // Two clients with identical settings: one follows redirects (normal scanning), the other
        // never does (redirect-sensitive checks need to see the 3xx and its Location header).
        let build_client = |policy: reqwest::redirect::Policy| -> Result<Client> {
            let mut client_builder = Client::builder()
                .timeout(Duration::from_secs(timeout_secs))
                .danger_accept_invalid_certs(accept_invalid_certs)
                .redirect(policy)
                .user_agent(get_browser_user_agent())
                .default_headers(default_headers.clone())
                .pool_max_idle_per_host(pool_idle)
                .pool_idle_timeout(Duration::from_secs(DEFAULT_POOL_MAX_IDLE_TIMEOUT))
                .tcp_keepalive(Duration::from_secs(60))
                .tcp_nodelay(true);
            if http2_enabled {
                client_builder = client_builder
                    .http2_adaptive_window(http2_adaptive_window)
                    .http2_keep_alive_interval(Duration::from_secs(10))
                    .http2_keep_alive_timeout(Duration::from_secs(20));
            }
            client_builder.build().context("Failed to create HTTP client")
        };
        let client = build_client(reqwest::redirect::Policy::limited(5))?;
        let client_no_redirect = build_client(reqwest::redirect::Policy::none())?;


        Ok(Self {
            client: Arc::new(client),
            client_no_redirect: Arc::new(client_no_redirect),
            timeout: Duration::from_secs(timeout_secs),
            max_retries,
            rate_limiter: None,
            cache: None,
            circuit_breaker: None,
            max_body_size: MAX_BODY_SIZE,
            response_analyzer: None,
            intelligence_bus: None,
            browser: Arc::new(std::sync::RwLock::new(None)),
            catchall: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            protected: Arc::new(std::sync::RwLock::new(std::collections::HashSet::new())),
        })
    }

    /// Route in-scope requests through the Browser-Assist Chrome (real browser TLS).
    pub fn set_browser(&self, browser: Option<Arc<crate::browser_assist::BrowserAssistClient>>) {
        if let Ok(mut g) = self.browser.write() {
            *g = browser;
        }
    }

    /// Try the browser transport. `None` means "use the normal client" (no browser,
    /// URL out of scope, or the browser request failed).
    async fn browser_request(
        &self,
        method: &str,
        url: &str,
        headers: Option<std::collections::HashMap<String, String>>,
        body: Option<String>,
    ) -> Option<Result<HttpResponse>> {
        let b = self.browser.read().ok()?.clone()?;
        if !b.is_connected() || !b.scope().is_in_scope(url) {
            return None;
        }
        match b.request(url, method, headers, body, self.timeout.as_millis() as u64).await {
            Ok(r) => Some(Ok(HttpResponse {
                status_code: r.status,
                body: r.body,
                headers: r.headers,
                duration_ms: r.duration,
            })),
            Err(e) => {
                tracing::debug!("[Browser-Assist] {} {} failed in browser ({}), using direct client", method, url, e);
                None
            }
        }
    }

    /// Mark a URL (a scan target) so the catch-all filter never rewrites it.
    pub fn protect_url(&self, url: &str) {
        if let Ok(mut g) = self.protected.write() {
            g.insert(url.trim_end_matches('/').to_string());
        }
    }

    fn body_type(resp: &HttpResponse) -> String {
        resp.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_lowercase())
            .unwrap_or_default()
    }

    /// Detect servers that answer 200 for any path (SPAs, soft-404 pages). Probed once per origin.
    async fn catch_all_for(&self, origin: &str) -> Option<CatchAll> {
        let cell = {
            let mut m = self.catchall.lock().await;
            m.entry(origin.to_string()).or_insert_with(|| Arc::new(tokio::sync::OnceCell::new())).clone()
        };
        cell.get_or_init(|| async {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            let mut seen: Vec<(usize, String)> = Vec::new();
            for i in 0..2u32 {
                let probe = format!("{}/lonkero-ca-{:x}{}", origin, seed, i);
                let r = match self.client.get(&probe).timeout(self.timeout).send().await {
                    Ok(r) => r,
                    Err(_) => return None,
                };
                if r.status().as_u16() != 200 {
                    return None;
                }
                let ctype = r
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.split(';').next().unwrap_or("").trim().to_lowercase())
                    .unwrap_or_default();
                let body = r.bytes().await.map(|b| b.len()).unwrap_or(0);
                seen.push((body, ctype));
            }
            let (a, b) = (&seen[0], &seen[1]);
            let tol = std::cmp::max(48, a.0 / 20);
            if a.0.abs_diff(b.0) <= tol && a.1 == b.1 {
                debug!("[catch-all] {} answers 200 for unknown paths ({} bytes); suppressing path-existence matches", origin, a.0);
                Some(CatchAll { len: (a.0 + b.0) / 2, ctype: a.1.clone() })
            } else {
                None
            }
        })
        .await
        .clone()
    }

    /// If `resp` is just the origin's catch-all page for some other path, turn it into a 404 so
    /// path-existence checks ("200 means the endpoint exists") do not fire on it.
    async fn soft404_filter(&self, url: &str, mut resp: HttpResponse) -> HttpResponse {
        if resp.status_code != 200 || resp.body.is_empty() {
            return resp;
        }
        let parsed = match url::Url::parse(url) {
            Ok(u) => u,
            Err(_) => return resp,
        };
        let path = parsed.path();
        if path.is_empty() || path == "/" {
            return resp;
        }
        let plain = url.split(['?', '#']).next().unwrap_or(url).trim_end_matches('/').to_string();
        if self.protected.read().map(|g| g.contains(&plain)).unwrap_or(false) {
            return resp;
        }
        let origin = parsed.origin().ascii_serialization();
        if let Some(ca) = self.catch_all_for(&origin).await {
            let tol = std::cmp::max(48, ca.len / 20);
            let same_type = ca.ctype.is_empty() || Self::body_type(&resp).is_empty() || Self::body_type(&resp) == ca.ctype;
            if same_type && resp.body.len().abs_diff(ca.len) <= tol {
                resp.status_code = 404;
                resp.body = String::new();
            }
        }
        resp
    }

    pub async fn get(&self, url: &str) -> Result<HttpResponse> {
        let r = self.get_raw(url).await?;
        Ok(self.soft404_filter(url, r).await)
    }

    pub async fn get_with_headers(&self, url: &str, headers: Vec<(String, String)>) -> Result<HttpResponse> {
        let r = self.get_with_headers_raw(url, headers).await?;
        Ok(self.soft404_filter(url, r).await)
    }

    pub async fn request_with_method(&self, method: &str, url: &str) -> Result<HttpResponse> {
        let r = self.request_with_method_raw(method, url).await?;
        if method.eq_ignore_ascii_case("GET") {
            Ok(self.soft404_filter(url, r).await)
        } else {
            Ok(r)
        }
    }

    /// GET without following redirects, so the caller sees the 3xx status and its `Location`
    /// header. Used by redirect-sensitive checks (open redirect, auth redirects).
    pub async fn get_no_follow(&self, url: &str) -> Result<HttpResponse> {
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }
        let started = std::time::Instant::now();
        let response = self
            .client_no_redirect
            .get(url)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("request to {} failed: {}", url, e))?;
        let status_code = response.status().as_u16();
        let mut headers = std::collections::HashMap::with_capacity(response.headers().len());
        for (k, v) in response.headers().iter() {
            if let Ok(value) = v.to_str() {
                headers.insert(k.as_str().to_string(), value.to_string());
            }
        }
        let bytes = response.bytes().await.unwrap_or_default();
        let take = bytes.len().min(self.max_body_size);
        Ok(HttpResponse {
            status_code,
            body: String::from_utf8_lossy(&bytes[..take]).to_string(),
            headers,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Set rate limiter for this client
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<AdaptiveRateLimiter>) -> Self {
        self.rate_limiter = Some(rate_limiter);
        self
    }

    /// Enable response caching
    pub fn with_cache(mut self, max_capacity: u64, ttl_secs: u64) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(Duration::from_secs(ttl_secs))
            .build();
        self.cache = Some(Arc::new(cache));
        self
    }

    /// Enable circuit breaker for fault tolerance
    pub fn with_circuit_breaker(mut self, config: CircuitBreakerConfig) -> Self {
        self.circuit_breaker = Some(Arc::new(CircuitBreaker::new(config)));
        self
    }

    /// Enable response intelligence analysis
    ///
    /// When enabled, every HTTP response will be analyzed for semantic meaning
    /// (SQL errors, stack traces, WAF detection, auth states, etc.) and findings
    /// will be broadcast to the IntelligenceBus for other scanners to consume.
    ///
    /// # Arguments
    /// * `response_analyzer` - The analyzer for extracting semantic meaning from responses
    /// * `intelligence_bus` - The bus for broadcasting findings to other scanners
    ///
    /// # Example
    /// ```ignore
    /// use std::sync::Arc;
    /// use lonkero::analysis::{ResponseAnalyzer, IntelligenceBus};
    /// use lonkero::http_client::HttpClient;
    ///
    /// let analyzer = Arc::new(ResponseAnalyzer::new());
    /// let bus = Arc::new(IntelligenceBus::new());
    /// let client = HttpClient::new(30, 3)?
    ///     .with_intelligence(analyzer, bus);
    /// ```
    pub fn with_intelligence(
        mut self,
        response_analyzer: Arc<ResponseAnalyzer>,
        intelligence_bus: Arc<IntelligenceBus>,
    ) -> Self {
        self.response_analyzer = Some(response_analyzer);
        self.intelligence_bus = Some(intelligence_bus);
        self
    }

    /// Set response analyzer without intelligence bus
    ///
    /// Useful when you want to analyze responses without broadcasting findings.
    pub fn with_response_analyzer(mut self, response_analyzer: Arc<ResponseAnalyzer>) -> Self {
        self.response_analyzer = Some(response_analyzer);
        self
    }

    /// Set intelligence bus
    ///
    /// Useful when adding a bus to a client that already has an analyzer.
    pub fn with_intelligence_bus(mut self, intelligence_bus: Arc<IntelligenceBus>) -> Self {
        self.intelligence_bus = Some(intelligence_bus);
        self
    }

    /// Analyze response for semantic meaning and broadcast findings
    ///
    /// This method performs non-blocking pattern matching on the response to detect:
    /// - SQL errors (with database type identification)
    /// - Stack traces (with framework detection)
    /// - WAF presence (with WAF type identification)
    /// - Authentication states
    /// - Sensitive data exposure
    ///
    /// Significant findings are broadcast to the IntelligenceBus for other scanners.
    async fn analyze_response_intelligence(&self, response: &HttpResponse) {
        let analyzer = match &self.response_analyzer {
            Some(a) => a,
            None => return,
        };

        // Perform semantic analysis
        let semantics = analyzer.analyze(response.status_code, &response.headers, &response.body);

        debug!(
            "Response analysis: type={:?}, auth={:?}, confidence={:.2}",
            semantics.response_type, semantics.auth_state, semantics.confidence
        );

        // Get the bus for broadcasting (if available)
        let bus = match &self.intelligence_bus {
            Some(b) => b,
            None => return,
        };

        // Broadcast WAF detection
        for indicator in &semantics.security_indicators {
            if let SecurityIndicator::WafPresent { waf_type } = indicator {
                debug!("WAF detected: {}", waf_type);
                bus.report_waf(waf_type, vec![]).await;
            }
        }

        // Broadcast SQL errors as vulnerability patterns
        if let Some(ref error_info) = semantics.error_info {
            if let ErrorType::Database { ref db_type } = error_info.error_type {
                let db_name = db_type.as_deref().unwrap_or("Unknown");
                debug!("SQL error detected: database type = {}", db_name);
                bus.report_vulnerability_pattern(
                    PatternType::SqlError,
                    &format!("Database type: {}", db_name),
                    None,
                )
                .await;
            }
        }

        // Broadcast stack trace detection
        if let Some(framework) = analyzer.has_stack_trace(&response.body) {
            debug!("Stack trace detected: framework = {}", framework);
            bus.report_vulnerability_pattern(
                PatternType::StackTrace,
                &format!("Framework: {}", framework),
                None,
            )
            .await;
        }

        // Broadcast debug mode detection
        if semantics
            .security_indicators
            .iter()
            .any(|i| matches!(i, SecurityIndicator::DebugMode))
        {
            debug!("Debug mode detected in response");
            bus.report_vulnerability_pattern(
                PatternType::DebugMode,
                "Debug mode appears to be enabled",
                None,
            )
            .await;
        }

        // Broadcast internal IP disclosure
        for exposure in &semantics.data_exposure {
            if matches!(
                exposure.exposure_type,
                crate::analysis::ExposureType::InternalIp
            ) {
                debug!("Internal IP disclosure detected");
                bus.report_vulnerability_pattern(
                    PatternType::InternalIp,
                    &format!("Internal IP exposed: {}", exposure.sample),
                    None,
                )
                .await;
            }
        }

        // Broadcast path disclosure
        for exposure in &semantics.data_exposure {
            if matches!(
                exposure.exposure_type,
                crate::analysis::ExposureType::FilePath
            ) {
                debug!("Path disclosure detected");
                bus.report_vulnerability_pattern(
                    PatternType::PathDisclosure,
                    &format!("File path exposed: {}", exposure.sample),
                    None,
                )
                .await;
            }
        }
    }

    /// Get the response analyzer if configured
    ///
    /// Returns a reference to the analyzer for external use when callers
    /// need to perform custom analysis or access analyzer methods directly.
    pub fn get_response_analyzer(&self) -> Option<&Arc<ResponseAnalyzer>> {
        self.response_analyzer.as_ref()
    }

    /// Get the intelligence bus if configured
    ///
    /// Returns a reference to the intelligence bus for external use when callers
    /// need to broadcast findings or subscribe to events directly.
    pub fn get_intelligence_bus(&self) -> Option<&Arc<IntelligenceBus>> {
        self.intelligence_bus.as_ref()
    }

    /// Analyze a response and return semantic information
    ///
    /// This is a public method that allows callers to get the full semantic
    /// analysis of a response without broadcasting to the intelligence bus.
    /// Useful for detailed analysis or when custom handling of findings is needed.
    ///
    /// Returns None if no response analyzer is configured.
    pub fn analyze_response(
        &self,
        response: &HttpResponse,
    ) -> Option<crate::analysis::ResponseSemantics> {
        self.response_analyzer.as_ref().map(|analyzer| {
            analyzer.analyze(response.status_code, &response.headers, &response.body)
        })
    }

    /// Send GET request with payload
    async fn get_raw(&self, url: &str) -> Result<HttpResponse> {
        // Periodic integrity verification (every 100 requests)
        let counter = crate::license::get_scan_counter();
        if counter > 0 && counter % 100 == 0 {
            if !crate::license::verify_rt_state() {
                return Err(anyhow::anyhow!("Request validation failed"));
            }
        }

        // Check circuit breaker first
        if let Some(cb) = &self.circuit_breaker {
            if !cb.is_request_allowed(url).await {
                return Err(anyhow::anyhow!("Circuit breaker is open for {}", url));
            }
        }

        // Check cache first
        if let Some(cache) = &self.cache {
            if let Some(cached_response) = cache.as_ref().get(url).await {
                return Ok(cached_response);
            }
        }

        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("GET", url, None, None).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            match self.client.get(url).send().await {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();

                    // Clone headers once and optimize header map creation
                    let headers_map = {
                        let headers = response.headers();
                        let mut map = std::collections::HashMap::with_capacity(headers.len());
                        for (k, v) in headers.iter() {
                            if let Ok(value_str) = v.to_str() {
                                map.insert(k.as_str().to_string(), value_str.to_string());
                            }
                        }
                        map
                    };

                    // Read body with size limit
                    let body_bytes = response.bytes().await.unwrap_or_default();
                    let body = if body_bytes.len() > self.max_body_size {
                        // Truncate oversized responses
                        String::from_utf8_lossy(&body_bytes[..self.max_body_size]).to_string()
                    } else {
                        String::from_utf8_lossy(&body_bytes).to_string()
                    };

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;

                            // Also record circuit breaker failure
                            if let Some(cb) = &self.circuit_breaker {
                                cb.record_failure(url).await;
                            }

                            // CRITICAL FIX: Set last_error before continuing to avoid unwrap panic
                            last_error = Some(anyhow::anyhow!("Rate limited (HTTP {})", status_code));

                            // Retry after backoff
                            attempts += 1;
                            if attempts <= self.max_retries {
                                tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                            }
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    // Record circuit breaker success
                    if let Some(cb) = &self.circuit_breaker {
                        if status.is_success() {
                            cb.record_success(url).await;
                        } else if status.is_server_error() {
                            cb.record_failure(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers_map,
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    // Store in cache if enabled
                    if let Some(cache) = &self.cache {
                        cache
                            .as_ref()
                            .insert(url.to_string(), http_response.clone())
                            .await;
                    }

                    return Ok(http_response);
                }
                Err(e) => {
                    // Record circuit breaker failure
                    if let Some(cb) = &self.circuit_breaker {
                        cb.record_failure(url).await;
                    }

                    last_error = Some(anyhow::anyhow!(e));
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("HTTP request failed after {} retries", self.max_retries)).into())
    }

    /// Send POST request with payload
    pub async fn post(&self, url: &str, body: String) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("POST", url, Some([("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())].into_iter().collect()), Some(body.clone())).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            match self
                .client
                .post(url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body.clone())
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let headers = response.headers().clone();
                    let body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            // Retry after backoff
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send PUT request with payload
    pub async fn put(&self, url: &str, body: &str) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("PUT", url, None, Some(body.to_string())).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            match self
                .client
                .put(url)
                .header("Content-Type", "text/plain")
                .body(body.to_string())
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let headers = response.headers().clone();
                    let body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send DELETE request
    pub async fn delete(&self, url: &str) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("DELETE", url, None, None).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            match self.client.delete(url).send().await {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let headers = response.headers().clone();
                    let body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send POST request with custom headers
    pub async fn post_with_headers(
        &self,
        url: &str,
        body: &str,
        headers: Vec<(String, String)>,
    ) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("POST", url, Some(headers.iter().cloned().collect()), Some(body.to_string())).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            let mut request_builder = self.client.post(url);

            // Add custom headers
            for (key, value) in &headers {
                request_builder = request_builder.header(key, value);
            }

            match request_builder.body(body.to_string()).send().await {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let response_headers = response.headers().clone();
                    let response_body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            // Retry after backoff
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body: response_body,
                        headers: response_headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send POST request with JSON payload
    pub async fn post_json(&self, url: &str, json: &serde_json::Value) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("POST", url, Some([("Content-Type".to_string(), "application/json".to_string())].into_iter().collect()), Some(json.to_string())).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;
        let body = json.to_string();

        while attempts <= self.max_retries {
            match self
                .client
                .post(url)
                .header("Content-Type", "application/json")
                .header("Accept", "*/*")
                .body(body.clone())
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let headers = response.headers().clone();
                    let body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send POST request with form-encoded data
    pub async fn post_form(&self, url: &str, form_data: &str) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("POST", url, Some([("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())].into_iter().collect()), Some(form_data.to_string())).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            match self
                .client
                .post(url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form_data.to_string())
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let headers = response.headers().clone();
                    let body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            // Retry after backoff
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body,
                        headers: headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send GET request with custom headers
    async fn get_with_headers_raw(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
    ) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request("GET", url, Some(headers.iter().cloned().collect()), None).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            let mut request_builder = self.client.get(url);

            // Add custom headers
            for (key, value) in &headers {
                request_builder = request_builder.header(key, value);
            }

            match request_builder.send().await {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let response_headers = response.headers().clone();
                    let response_body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            // Retry after backoff
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body: response_body,
                        headers: response_headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send request with custom HTTP method (e.g., PURGE, OPTIONS, PATCH)
    async fn request_with_method_raw(&self, method: &str, url: &str) -> Result<HttpResponse> {
        // Wait for rate limiter slot if enabled
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait_for_slot(url).await?;
        }

        if let Some(r) = self.browser_request(method, url, None, None).await {
            return r;
        }

        let mut attempts = 0;
        let mut last_error = None;

        while attempts <= self.max_retries {
            let http_method =
                reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);

            match self.client.request(http_method, url).send().await {
                Ok(response) => {
                    let status = response.status();
                    let status_code = status.as_u16();
                    let response_headers = response.headers().clone();
                    let response_body = response.text().await.unwrap_or_default();

                    // Handle rate limiting responses
                    if let Some(limiter) = &self.rate_limiter {
                        if status_code == 429 || status_code == 503 {
                            limiter.record_rate_limit(url, status_code).await;
                            attempts += 1;
                            continue;
                        } else if status.is_success() {
                            limiter.record_success(url).await;
                        }
                    }

                    let http_response = HttpResponse {
                        status_code,
                        body: response_body,
                        headers: response_headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect(),
                        duration_ms: 0,
                    };

                    // Analyze response for intelligence (non-blocking pattern matching)
                    self.analyze_response_intelligence(&http_response).await;

                    return Ok(http_response);
                }
                Err(e) => {
                    last_error = Some(e);
                    attempts += 1;
                    if attempts <= self.max_retries {
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }
                }
            }
        }

        Err(last_error
            .map(|e| e.into())
            .unwrap_or_else(|| anyhow::anyhow!("Max retries exceeded due to rate limiting")))
    }

    /// Send authenticated GET request using AuthSession
    pub async fn get_authenticated(
        &self,
        url: &str,
        auth: &crate::auth_context::AuthSession,
    ) -> Result<HttpResponse> {
        self.get_with_headers(url, auth.auth_headers()).await
    }

    /// Send authenticated POST request using AuthSession
    pub async fn post_authenticated(
        &self,
        url: &str,
        body: &str,
        auth: &crate::auth_context::AuthSession,
    ) -> Result<HttpResponse> {
        self.post_with_headers(url, body, auth.auth_headers()).await
    }

    /// Send authenticated POST request with content type using AuthSession
    pub async fn post_authenticated_with_content_type(
        &self,
        url: &str,
        body: &str,
        content_type: &str,
        auth: &crate::auth_context::AuthSession,
    ) -> Result<HttpResponse> {
        let mut headers = auth.auth_headers();
        headers.push(("Content-Type".to_string(), content_type.to_string()));
        self.post_with_headers(url, body, headers).await
    }
}

/// Type of WAF/CDN block detected
#[derive(Debug, Clone, PartialEq)]
pub enum BlockType {
    /// Cloudflare JavaScript challenge
    CloudflareChallenge,
    /// Cloudflare block page
    CloudflareBlock,
    /// Cloudflare rate limit
    CloudflareRateLimit,
    /// Akamai block
    Akamai,
    /// AWS WAF block
    AwsWaf,
    /// Imperva/Incapsula block
    Imperva,
    /// Sucuri firewall
    Sucuri,
    /// ModSecurity block
    ModSecurity,
    /// Barracuda WAF
    Barracuda,
    /// F5 BIG-IP ASM
    F5BigIp,
    /// Fortinet FortiWeb
    Fortinet,
    /// Generic 403 block
    Generic403,
    /// Generic captcha challenge
    Captcha,
    /// Unknown WAF
    Unknown,
}

impl std::fmt::Display for BlockType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockType::CloudflareChallenge => write!(f, "Cloudflare Challenge"),
            BlockType::CloudflareBlock => write!(f, "Cloudflare Block"),
            BlockType::CloudflareRateLimit => write!(f, "Cloudflare Rate Limit"),
            BlockType::Akamai => write!(f, "Akamai"),
            BlockType::AwsWaf => write!(f, "AWS WAF"),
            BlockType::Imperva => write!(f, "Imperva/Incapsula"),
            BlockType::Sucuri => write!(f, "Sucuri"),
            BlockType::ModSecurity => write!(f, "ModSecurity"),
            BlockType::Barracuda => write!(f, "Barracuda WAF"),
            BlockType::F5BigIp => write!(f, "F5 BIG-IP"),
            BlockType::Fortinet => write!(f, "Fortinet FortiWeb"),
            BlockType::Generic403 => write!(f, "Generic 403"),
            BlockType::Captcha => write!(f, "Captcha Challenge"),
            BlockType::Unknown => write!(f, "Unknown WAF"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: String,
    pub headers: std::collections::HashMap<String, String>,
    pub duration_ms: u64,
}

impl HttpResponse {
    pub fn contains(&self, pattern: &str) -> bool {
        self.body.contains(pattern)
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(&name.to_lowercase()).cloned()
    }

    /// Detect if this response is a WAF/CDN block page
    /// Returns Some(BlockType) if blocked, None if normal response
    pub fn detect_block(&self) -> Option<BlockType> {
        let body_lower = self.body.to_lowercase();
        let body_len = self.body.len();

        // === CLOUDFLARE ===
        // Challenge page (JavaScript challenge)
        if body_lower.contains("cf-browser-verification")
            || body_lower.contains("checking your browser")
            || body_lower.contains("cf_clearance")
            || body_lower.contains("cf-challenge-running")
            || body_lower.contains("jschl_vc")
            || body_lower.contains("jschl_answer")
        {
            return Some(BlockType::CloudflareChallenge);
        }

        // Cloudflare block page
        if (self.status_code == 403 || self.status_code == 503)
            && (body_lower.contains("cloudflare")
                || body_lower.contains("cf-ray")
                || self.headers.get("cf-ray").is_some()
                || self.headers.get("cf-cache-status").is_some())
        {
            if self.status_code == 429 || body_lower.contains("rate limit") {
                return Some(BlockType::CloudflareRateLimit);
            }
            return Some(BlockType::CloudflareBlock);
        }

        // === AKAMAI ===
        if body_lower.contains("akamai")
            || body_lower.contains("access denied")
                && self.headers.get("server").map(|s| s.contains("AkamaiGHost")).unwrap_or(false)
            || body_lower.contains("reference&#32telefonläche32;id")
        {
            return Some(BlockType::Akamai);
        }

        // === AWS WAF ===
        if body_lower.contains("aws waf")
            || (self.status_code == 403
                && self.headers.get("x-amzn-requestid").is_some())
            || body_lower.contains("request blocked")
                && body_lower.contains("aws")
        {
            return Some(BlockType::AwsWaf);
        }

        // === IMPERVA / INCAPSULA ===
        if body_lower.contains("incapsula")
            || body_lower.contains("imperva")
            || body_lower.contains("_incap_")
            || self.headers.get("x-iinfo").is_some()
            || body_lower.contains("visid_incap")
        {
            return Some(BlockType::Imperva);
        }

        // === SUCURI ===
        if body_lower.contains("sucuri")
            || body_lower.contains("sucuri cloudproxy")
            || self.headers.get("x-sucuri-id").is_some()
            || body_lower.contains("access denied - sucuri")
        {
            return Some(BlockType::Sucuri);
        }

        // === MODSECURITY ===
        if body_lower.contains("mod_security")
            || body_lower.contains("modsecurity")
            || body_lower.contains("naxsi")
            || (self.status_code == 403 && body_lower.contains("not acceptable"))
        {
            return Some(BlockType::ModSecurity);
        }

        // === BARRACUDA ===
        if body_lower.contains("barracuda")
            || self.headers.get("server").map(|s| s.to_lowercase().contains("barracuda")).unwrap_or(false)
        {
            return Some(BlockType::Barracuda);
        }

        // === F5 BIG-IP ===
        if body_lower.contains("big-ip")
            || body_lower.contains("f5 networks")
            || self.headers.get("server").map(|s| s.contains("BIG-IP")).unwrap_or(false)
            || body_lower.contains("the requested url was rejected")
        {
            return Some(BlockType::F5BigIp);
        }

        // === FORTINET ===
        if body_lower.contains("fortinet")
            || body_lower.contains("fortiweb")
            || body_lower.contains("fortigate")
        {
            return Some(BlockType::Fortinet);
        }

        // === GENERIC CAPTCHA ===
        if body_lower.contains("captcha")
            || body_lower.contains("recaptcha")
            || body_lower.contains("hcaptcha")
            || body_lower.contains("g-recaptcha")
            || body_lower.contains("challenge-form")
        {
            return Some(BlockType::Captcha);
        }

        // === GENERIC BLOCK DETECTION ===
        // Small 403 page is likely a block
        if self.status_code == 403 && body_len < 2000 {
            // Common block page phrases
            if body_lower.contains("access denied")
                || body_lower.contains("forbidden")
                || body_lower.contains("blocked")
                || body_lower.contains("not allowed")
                || body_lower.contains("permission denied")
            {
                return Some(BlockType::Generic403);
            }
        }

        // 406 Not Acceptable often indicates WAF
        if self.status_code == 406 {
            return Some(BlockType::Unknown);
        }

        // 429 rate limiting
        if self.status_code == 429 {
            return Some(BlockType::Unknown);
        }

        None
    }

    /// Check if response indicates we're being blocked/challenged
    pub fn is_blocked(&self) -> bool {
        self.detect_block().is_some()
    }

    /// Check if this looks like a legitimate response (not a block page)
    pub fn is_legitimate(&self) -> bool {
        !self.is_blocked()
    }
}
