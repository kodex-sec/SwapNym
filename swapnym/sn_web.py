"""Web page of SwapNym.

Listens on 127.0.0.1 without an option to change that, because the page can
show every real name. From other machines it is reachable only through a
reverse proxy with https on the same host (--url).

Access needs either the token printed at the start (a cookie after the first
visit), so other users of the machine are kept out, or - on a server with
--users - a name and a password; then every user has names of their own.

Python standard library only; the page loads nothing from the internet.
"""
import hmac
import http.server
import json
import os
import secrets
import socketserver
import sys
import urllib.parse

import sn_engine
import sn_inventory
import sn_store
import sn_users

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "sn_web.html")
README = os.path.join(HERE, "..", "README.md")
PROJECT = "https://github.com/kodex-sec/SwapNym"   # shown under About
MAX_BODY = 20 * 1024 * 1024


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def handle_error(self, request, client_address):
        # no traceback: it could contain pasted text
        print("request failed: %s" % sys.exc_info()[0].__name__, file=sys.stderr)


def _api(store, name, data):
    if name == "mask":
        return sn_engine.mask(str(data.get("text", "")), store)
    if name == "restore":
        return sn_engine.restore(str(data.get("text", "")), store)
    if name == "names":
        # today of the server: the page counts the days with it, not with its own clock
        return {"rows": store.rows(), "path": store.path, "today": sn_store.today()}
    if name == "add":
        kind, new = data.get("kind"), 0
        if kind not in sn_store.MANUAL_KINDS:
            raise sn_store.StoreError("bad_kind", str(kind))
        values = [v.strip() for v in str(data.get("values", "")).splitlines() if v.strip()]
        for v in values:
            sn_store.normalize(kind, v)                 # all or nothing
        for v in values:
            new += store.add(kind, v)[1]
        return {"new": new, "found": len(values)}
    if name == "lookup":
        return {"row": store.find(str(data.get("value", "")))}
    if name == "pseudonym":
        real, fake, old = sn_engine.set_pseudonym(
            store, data.get("kind"), str(data.get("value", "")), str(data.get("fake", "")))
        return {"real": real, "fake": fake, "old": old}
    if name == "delete":                                # several at once: the ticked rows
        ids = data.get("ids")
        if not isinstance(ids, list) or not all(type(i) is int for i in ids):
            raise ValueError("ids")
        return {"deleted": store.delete(*ids)}
    if name == "ignore":
        store.ignore(str(data.get("value", "")))
        return {"ok": True}
    if name == "import":
        return sn_inventory.load(str(data.get("text", "")), store)
    return None


def handler_for(store, token, port, version, url="", accounts=None):
    """accounts (sn_users.Accounts): sign in with name and password, a store
    per user. Without it, the token opens the one store."""
    cookie = "swapnym_%d" % port                        # cookies ignore the port
    hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port}
    origins = {"http://" + h for h in hosts}
    public = urllib.parse.urlsplit(url).netloc.lower()
    if public:
        hosts.add(public)
        origins.add("https://" + public)
    open_api = {"login", "signup", "about"} if accounts else set()  # no session needed

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "SwapNym"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype="application/json", headers=()):
            if not isinstance(body, bytes):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in headers:
                self.send_header(k, v)
            if code >= 400:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _error(self, code, text, **more):
            self._send(code, json.dumps(dict(error=text, **more)))

        def _host_ok(self):
            # The Host check stops DNS rebinding from other web pages
            return self.headers.get("Host", "").lower() in hosts

        def _cookie(self):
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == cookie:
                    return v
            return ""

        def _who(self):
            """(store, user name) for this request, or None. The name is None
            with the token."""
            if not self._host_ok():
                return None
            given = self._cookie()
            if accounts:
                user = accounts.session(given)
                return (accounts.store(user[0]), user[1]) if user else None
            if given and hmac.compare_digest(given.encode(), token.encode()):
                return store, None
            return None

        def _set_cookie(self, value, max_age=None):
            secure = "; Secure" if self.headers["Host"].lower() == public else ""
            age = "; Max-Age=%d" % max_age if max_age is not None else ""
            return ("Set-Cookie", "%s=%s; HttpOnly; SameSite=Strict; Path=/%s%s" % (cookie, value, age, secure))

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path != "/":
                return self._error(404, "not_found")
            if not self._host_ok():
                # Someone in the browser with another name or the IP address: say
                # which address works. The name is in the certificate anyway.
                where = "https://%s/" % public if public else "the address that SwapNym printed at the start"
                return self._send(403, "SwapNym does not answer to this address. Open %s\n" % where, "text/plain")
            if not accounts:                            # with accounts the page asks for a sign-in
                given = (urllib.parse.parse_qs(u.query).get("token") or [""])[0]
                if given and hmac.compare_digest(given.encode(), token.encode()):
                    # token -> cookie, and out of the address bar
                    age = 2592000 if self.headers["Host"].lower() == public else None
                    return self._send(303, "", "text/plain", [("Location", "/"), self._set_cookie(token, age)])
                if not self._who():
                    return self._send(403, "Access denied - open the address with ?token=... that "
                                           "SwapNym printed at the start.\n", "text/plain")
            nonce = secrets.token_urlsafe(16)
            with open(PAGE, encoding="utf-8") as f:
                page = f.read().replace("%NONCE%", nonce).replace("%VERSION%", version)
            self._send(200, page, "text/html", [(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; connect-src 'self'; "
                "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                % (nonce, nonce))])

        def do_POST(self):
            name = self.path[5:] if self.path.startswith("/api/") else ""
            who = self._who()
            if not self._host_ok() or not (who or accounts):
                return self._error(403, "denied")
            if not who and name not in open_api:
                return self._error(401, "login")
            # a foreign page cannot send this type without a CORS preflight
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._error(415, "json_only")
            origin = self.headers.get("Origin")
            if origin and origin not in origins:
                return self._error(403, "denied")
            try:
                size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._error(411, "length")
            if size < 0 or size > MAX_BODY:
                return self._error(413, "too_large")
            try:
                data = json.loads(self.rfile.read(size).decode("utf-8"))
                if not isinstance(data, dict) or not name:
                    return self._error(404, "not_found")
                if name == "about":                     # version and README, nothing about the names
                    try:
                        with open(README, encoding="utf-8") as f:
                            readme = f.read()
                    except OSError:
                        readme = ""
                    return self._send(200, json.dumps({"version": version, "project": PROJECT,
                                                       "readme": readme, "users": bool(accounts)}))
                if name in ("login", "signup") and accounts:
                    user_id, user = (accounts.signup if name == "signup" else accounts.login)(
                        data.get("name", ""), str(data.get("password", "")))
                    session = accounts.open_session(user_id)
                    return self._send(200, json.dumps({"user": user, "users": True}), headers=[
                        self._set_cookie(session, sn_users.SESSION_SECONDS)])
                if name == "logout" and accounts:
                    accounts.close_session(self._cookie())
                    return self._send(200, json.dumps({"ok": True}), headers=[self._set_cookie("", 0)])
                if name == "delete_account" and accounts:
                    # the password once more, with the same brake as the sign-in
                    accounts.login(who[1], str(data.get("password", "")))
                    accounts.delete(who[1])
                    return self._send(200, json.dumps({"ok": True}), headers=[self._set_cookie("", 0)])
                if name == "me":
                    result = {"user": who[1], "users": bool(accounts)}
                else:
                    result = _api(who[0], name, data)
            except sn_store.StoreError as e:
                return self._error(400, e.code, value=e.value)
            except (ValueError, TypeError):
                return self._error(400, "bad_request")
            if result is None:
                return self._error(404, "not_found")
            self._send(200, json.dumps(result))

    return Handler


def make_server(store, port, version, token=None, url="", accounts=None):
    """Return (server, token). Port 0 picks a free one."""
    token = token or secrets.token_urlsafe(24)
    srv = _Server(("127.0.0.1", port), http.server.BaseHTTPRequestHandler)
    srv.RequestHandlerClass = handler_for(store, token, srv.server_address[1], version, url, accounts)
    return srv, token


def check_url(url):
    """Address behind a reverse proxy: https only, no path."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.netloc or u.path not in ("", "/") or u.query:
        raise ValueError("--url must look like https://swapnym.example.lan")
    return "https://" + u.netloc.lower()


def token_from(path):
    """Read the token from a file; create the file at the first start."""
    try:
        with open(path) as f:
            token = f.read().strip()
        if len(token) >= 24:
            return token
    except FileNotFoundError:
        pass
    token = secrets.token_urlsafe(24)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
    return token
