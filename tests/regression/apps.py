#!/usr/bin/env python3
"""Two tiny HTTP apps for the Lonkero regression suite.

  vulnerable (default 9301)  – known issues the scanner is expected to find
  clean      (default 9302)  – hardened + deliberately "tempting": catch-all routes, placeholder
                               e-mails, token-looking JS keys, a URL parameter that echoes rejected
                               values. Nothing here is a vulnerability.
"""
import http.server, json, socketserver, sys, threading, urllib.parse

# ---------------------------------------------------------------- vulnerable
VULN_HOME = """<!doctype html><html><head><title>Vuln shop</title></head><body>
<h1>Vuln shop</h1>
<a href="/search?q=hello">search</a> <a href="/item?id=1">item</a> <a href="/redir?url=/home">go</a>
<form action="/search" method="get"><input name="q"><input type="submit"></form>
<script src="/static/app.js"></script></body></html>"""
VULN_JS = 'var cfg={api:"/api/items"};var aws_key="AKIAIOSFODNN7EXAMPLQ";\n'

class Vuln(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            self._send(200, VULN_HOME, extra={"Set-Cookie": "session=abc123; Path=/"})
        elif u.path == "/search":
            # reflected XSS: raw reflection, no encoding
            self._send(200, "<html><body>Results for: %s</body></html>" % q.get("q", [""])[0])
        elif u.path == "/item":
            i = q.get("id", ["1"])[0]
            if "'" in i or '"' in i:
                self._send(500, "You have an error in your SQL syntax; check the manual that corresponds "
                                "to your MySQL server version for the right syntax to use near '%s' at line 1" % i)
            else:
                self._send(200, "<html><body>Item %s</body></html>" % i)
        elif u.path == "/redir":
            self.send_response(302)
            self.send_header("Location", q.get("url", ["/"])[0])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif u.path == "/static/app.js":
            self._send(200, VULN_JS, "application/javascript")
        elif u.path == "/.env":
            self._send(200, "DB_HOST=db\nDB_PASSWORD=hunter2hunter2\nSECRET_KEY=s3cr3t-k3y-value-123456\n", "text/plain")
        else:
            self._send(404, "not found")
    do_POST = do_GET
    def log_message(self, *a): pass

# ---------------------------------------------------------------- clean
CLEAN_SHELL = """<!doctype html><html lang="en"><head><title>Acme</title>
<meta name="viewport" content="width=device-width"></head><body>
<div id="__next"><h1>Acme Oy</h1>
<form action="/contact" method="post">
  <input name="email" placeholder="email@company.com">
  <input name="nimi" placeholder="sahkoposti@yritys.fi">
  <input name="website" placeholder="https://example.com">
  <button>Send</button></form></div>
<script src="/_next/app.js"></script></body></html>"""
CLEAN_JS = ('var c={token:"abc123def456ghi789jkl012mno345",csrfToken:"x9y8z7w6v5u4t3s2r1q0p9o8"};'
            'var s="Reset password";var o={placeholder:"email@company.com"};'
            'var m="contact us: nimi@yritys.fi or someone@example.com";\n')
CLEAN_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

class Clean(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in CLEAN_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/_next/app.js":
            self._send(200, CLEAN_JS, "application/javascript")
        else:
            # SPA catch-all: every other path returns the same shell with 200
            self._send(200, CLEAN_SHELL)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = urllib.parse.parse_qs(self.rfile.read(n).decode(errors="ignore")) if n else {}
        w = (body.get("website") or [""])[0]
        if w and not (w.startswith("http://") or w.startswith("https://")):
            # validation error that ECHOES the rejected value (a classic source of "differs from baseline")
            self._send(400, "<html><body><p>Invalid URL: %s &mdash; callback oob metadata port protocol</p></body></html>"
                       % w.replace("<", "&lt;"))
        else:
            self._send(200, CLEAN_SHELL)
    def log_message(self, *a): pass

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def start(vuln_port=9301, clean_port=9302):
    servers = []
    for handler, port in ((Vuln, vuln_port), (Clean, clean_port)):
        s = Server(("127.0.0.1", port), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
    return servers

if __name__ == "__main__":
    vp = int(sys.argv[1]) if len(sys.argv) > 1 else 9301
    cp = int(sys.argv[2]) if len(sys.argv) > 2 else 9302
    start(vp, cp)
    print("vulnerable on %d, clean on %d" % (vp, cp), flush=True)
    threading.Event().wait()
