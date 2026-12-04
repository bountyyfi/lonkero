#!/usr/bin/env python3
"""Lonkero regression suite.

Starts the two fixture apps and `lonkero serve`, scans both, and checks:
  * vulnerable app: every MUST finding is present (XFAIL entries are known gaps, reported only)
  * clean app: no CRITICAL, and none of the known false-positive classes

  python3 tests/regression/run.py [--binary target/debug/lonkero] [--timeout 900]
Licence: taken from LONKERO_LICENSE_KEY if set (otherwise the Free tier runs).
"""
import argparse, json, os, re, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apps

TOKEN = "regression-token"
PORTS = {"vuln": 9301, "clean": 9302, "ui": 7791}

# (label, regex over "type | parameter | url", must?)
VULN_EXPECT = [
    ("reflected XSS on /search",      r"xss.*(search|q\b)|cross-site scripting.*(search|q\b)", True),
    ("SQL injection on /item",        r"sql.?inj|sqli", True),
    ("open redirect on /redir",       r"open redirect|redirect", True),
    ("secret in /static/app.js",      r"aws|api key|secret|sensitive|credential", True),
    ("exposed .env",                  r"\.env|environment file|config.*expos", False),   # known gap if absent
]
# finding types that must never appear on the clean app
CLEAN_FORBIDDEN = [
    r"password reset token",
    r"blind server-side request forgery",
    r"employee info",
    r"oauth token endpoint",
    r"pprof",
    r"debug toolbar",
    r"directory listing",
    r"xmlrpc",
    r"wp-cron",
    r"registration race",
    r"cve-2025-5518\d - (rsc|react server components) (denial|rce)\s*$",
]

def api(path, method="GET", body=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORTS["ui"], path), method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=60))

def wait_up():
    for _ in range(60):
        try:
            api("/api/health"); return
        except Exception:
            time.sleep(0.5)
    raise SystemExit("lonkero serve did not start")

def scan(target, timeout):
    s = api("/api/scans", "POST", {"targets": [target], "mode": "fast", "crawl": True, "maxDepth": 2,
                                   "noRateLimit": True, "confirmAuthorized": True})
    sid = s["scanId"]; t0 = time.time()
    while time.time() - t0 < timeout:
        d = api("/api/scans/" + sid)
        if d["status"] not in ("running", "queued"):
            return d
        time.sleep(3)
    api("/api/scans/%s/cancel" % sid, "POST", {})
    raise SystemExit("scan of %s timed out" % target)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="target/debug/lonkero")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()

    servers = apps.start(PORTS["vuln"], PORTS["clean"])
    env = dict(os.environ)
    env["LONKERO_ALLOW_LOCAL_TARGETS"] = "1"   # fixtures live on loopback; the crawler blocks it by default
    proc = subprocess.Popen([a.binary, "serve", "--bind", "127.0.0.1:%d" % PORTS["ui"], "--ui-token", TOKEN],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    failures = []
    try:
        wait_up()
        info = api("/api/info")
        print("licence: %s (%s/%s modules)\n" % (info["license"], info["modulesAuthorized"], info["modulesTotal"]))

        # ---- vulnerable app
        d = scan("http://127.0.0.1:%d/" % PORTS["vuln"], a.timeout)
        rows = ["%s | %s | %s" % (f["type"], f.get("parameter") or "", f["url"]) for f in d["findings"]]
        print("vulnerable app: %d findings %s" % (len(rows), d.get("counts")))
        for label, rx, must in VULN_EXPECT:
            hit = any(re.search(rx, r, re.I) for r in rows)
            status = "PASS" if hit else ("FAIL" if must else "XFAIL (known gap)")
            print("  [%s] %s" % (status, label))
            if must and not hit:
                failures.append("vulnerable: missing " + label)

        # ---- clean app
        d = scan("http://127.0.0.1:%d/" % PORTS["clean"], a.timeout)
        print("\nclean app: %d findings %s" % (len(d["findings"]), d.get("counts")))
        for f in sorted(d["findings"], key=lambda f: str(f["severity"])):
            print("  %-8s %s | %s" % (str(f["severity"]).upper(), f["type"], f["url"].replace("http://127.0.0.1:%d" % PORTS["clean"], "")))
        crit = [f for f in d["findings"] if str(f["severity"]).upper() == "CRITICAL"]
        if crit:
            failures.append("clean: %d CRITICAL finding(s): %s" % (len(crit), ", ".join(f["type"] for f in crit)))
        for f in d["findings"]:
            for rx in CLEAN_FORBIDDEN:
                if re.search(rx, f["type"], re.I):
                    failures.append("clean: false positive class '%s' -> %s" % (rx, f["type"]))
        # gate: no unverified CRITICAL anywhere
        for scan_d in (d,):
            for f in scan_d["findings"]:
                if str(f["severity"]).upper() == "CRITICAL" and not f.get("verified"):
                    failures.append("gate: unverified CRITICAL " + f["type"])
    finally:
        proc.terminate()
        for s in servers:
            s.shutdown()

    print()
    if failures:
        print("REGRESSION FAILURES:")
        for f in failures: print("  -", f)
        sys.exit(1)
    print("all regression checks passed")

if __name__ == "__main__":
    main()
