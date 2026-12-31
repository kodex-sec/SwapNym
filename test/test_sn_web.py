"""Tests for the web page: access control and no way to the outside."""
import ast
import glob
import io
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "swapnym")
sys.path.insert(0, SRC)

import sn_store  # noqa: E402
import sn_users  # noqa: E402
import sn_web  # noqa: E402


class Web(unittest.TestCase):
    def setUp(self):
        self.store = sn_store.Store(":memory:")
        self.srv, self.token = sn_web.make_server(self.store, 0, "test")
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.store.close)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.cookie = "swapnym_%d=%s" % (self.port, self.token)

    def req(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
            r = c.getresponse()
            return r.status, r.read().decode(), r
        finally:
            c.close()

    def api(self, name, data, **kw):
        h = dict(Cookie=self.cookie, Content_Type="application/json")
        h.update(kw)
        code, body, _ = self.req("POST", "/api/" + name, json.dumps(data), **h)
        return code, json.loads(body)

    def test_only_loopback(self):
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")

    def test_token(self):
        self.assertEqual(self.req("GET", "/")[0], 403)
        self.assertEqual(self.req("GET", "/?token=wrong")[0], 403)
        code, _, r = self.req("GET", "/?token=" + self.token)
        self.assertEqual((code, r.getheader("Location")), (303, "/"))
        self.assertIn("HttpOnly; SameSite=Strict", r.getheader("Set-Cookie"))
        code, body, r = self.req("GET", "/", Cookie=self.cookie)
        self.assertEqual(code, 200)
        self.assertNotIn(self.token, body)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))

    def test_wrong_name_in_the_browser(self):
        # another name or the IP address: refused, with a hint which address works
        code, body, r = self.req("GET", "/", Host="10.0.0.5", Cookie=self.cookie)
        self.assertEqual((code, r.getheader("Content-Type")), (403, "text/plain; charset=utf-8"))
        self.assertIn("does not answer to this address", body)
        self.assertNotIn(self.token, body)

    def test_foreign_pages_are_refused(self):
        self.assertEqual(self.api("names", {}, Cookie="x=1")[0], 403)
        self.assertEqual(self.api("names", {}, Host="evil.example")[0], 403)
        self.assertEqual(self.api("names", {}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.api("names", {}, Content_Type="text/plain")[0], 415)
        self.assertEqual(self.req("GET", "/api/names", Cookie=self.cookie)[0], 404)

    def test_flow(self):
        self.assertEqual(self.api("import", {"text": "graz-db1\n"})[1]["new"], 1)
        out = self.api("mask", {"text": "ssh graz-db1 <b>"})[1]
        self.assertEqual(out["text"], "ssh srv-001 <b>")
        self.assertEqual(self.api("restore", {"text": out["text"]})[1]["text"], "ssh graz-db1 <b>")
        self.assertEqual(self.api("add", {"kind": "host", "values": "ok1\nnot ok"})[0], 400)
        self.assertEqual(len(self.api("names", {})[1]["rows"]), 1)
        r = self.api("names", {})[1]                    # the page counts days with the server's today
        self.assertEqual((r["today"], r["rows"][0]["used"]), (sn_store.today(), sn_store.today()))
        self.assertEqual(self.api("add", {"kind": "secret", "values": "x"})[0], 400)
        self.assertEqual(self.api("nothing", {})[0], 404)
        self.assertEqual(self.req("POST", "/api/mask", "{", Cookie=self.cookie, Content_Type="application/json")[0], 400)

    def test_about(self):
        code, r = self.api("about", {})
        self.assertEqual((code, r["version"], r["users"]), (200, "test", False))
        self.assertTrue(r["project"].startswith("https://github.com/"))
        self.assertIn("# SwapNym", r["readme"])
        self.assertEqual(self.api("about", {}, Cookie="")[0], 403)          # the token is needed

    def test_own_pseudonym(self):
        self.assertIsNone(self.api("lookup", {"value": "srv1"})[1]["row"])
        self.assertEqual(self.api("pseudonym", {"kind": "host", "value": "SRV1", "fake": "web-a"}),
                         (200, {"real": "srv1", "fake": "web-a", "old": None}))
        self.assertEqual(self.api("lookup", {"value": "Srv1"})[1]["row"]["fake"], "web-a")
        self.assertEqual(self.api("mask", {"text": "[root@srv1 ~]#"})[1]["text"], "[root@web-a ~]#")
        self.assertEqual(self.api("restore", {"text": "on web-a"})[1]["text"], "on srv1")
        self.assertEqual(self.api("pseudonym", {"kind": "host", "value": "srv2", "fake": "web-a"}),
                         (400, {"error": "fake_taken", "value": "web-a"}))
        self.assertEqual(self.api("pseudonym", {"kind": ["host"], "value": "srv2", "fake": "x1"})[0], 400)

    def test_delete_several(self):
        self.api("add", {"kind": "host", "values": "srv1\nsrv2\nsrv3"})
        self.api("add", {"kind": "org", "values": "acme"})
        rows = self.api("names", {})[1]["rows"]
        hosts = [r["id"] for r in rows if r["kind"] == "host"]
        # a row that is gone already is not counted
        self.assertEqual(self.api("delete", {"ids": hosts + [9999]}), (200, {"deleted": 3}))
        self.assertEqual([r["real"] for r in self.api("names", {})[1]["rows"]], ["acme"])
        self.assertEqual(self.api("delete", {"ids": []}), (200, {"deleted": 0}))
        for bad in ({}, {"ids": 1}, {"ids": ["1"]}, {"ids": [True]}, {"ids": [1.5]}):
            self.assertEqual(self.api("delete", bad), (400, {"error": "bad_request"}), bad)
        self.assertEqual(len(self.api("names", {})[1]["rows"]), 1)


class BehindProxy(Web):
    """The same checks again with a public https address."""

    def setUp(self):
        super().setUp()
        self.srv.RequestHandlerClass = sn_web.handler_for(
            self.store, self.token, self.port, "test", "https://names.example.lan")

    def test_public_name(self):
        code, _, r = self.req("GET", "/?token=" + self.token, Host="names.example.lan")
        self.assertEqual(code, 303)
        self.assertIn("; Secure", r.getheader("Set-Cookie"))
        self.assertEqual(self.api("names", {}, Host="names.example.lan", Origin="https://names.example.lan")[0], 200)
        self.assertEqual(self.api("names", {}, Host="names.example.lan", Origin="http://names.example.lan")[0], 403)
        self.assertEqual(self.api("names", {}, Host="names.example.lan", Cookie="")[0], 403)

    def test_wrong_name_names_the_right_one(self):
        code, body, _ = self.req("GET", "/", Host="srv1.example.lan")
        self.assertEqual((code, body), (403, "SwapNym does not answer to this address. Open https://names.example.lan/\n"))

    def test_url_and_token_file(self):
        for bad in ("http://names.example.lan", "names.example.lan", "https://names.example.lan/x"):
            self.assertRaises(ValueError, sn_web.check_url, bad)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "token")
            self.assertEqual(sn_web.token_from(p), sn_web.token_from(p))
            if os.name != "nt":
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)


class Users(unittest.TestCase):
    """Server with --users: sign in, own names per user, no token."""

    def setUp(self):
        sn_users.ITERATIONS = 1000                      # fast tests; the real value is 600000
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.accounts = sn_users.Accounts(self.dir.name)
        self.addCleanup(self.accounts.close)
        self.srv, _ = sn_web.make_server(None, 0, "test", accounts=self.accounts)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def api(self, name, data, session=""):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request("POST", "/api/" + name, json.dumps(data), {
                "Content-Type": "application/json", "Cookie": "swapnym_%d=%s" % (self.port, session)})
            r = c.getresponse()
            cookie = re.search(r"swapnym_\d+=([^;]*)", r.getheader("Set-Cookie") or "")
            return r.status, json.loads(r.read().decode()), cookie.group(1) if cookie else None
        finally:
            c.close()

    def test_page_without_token(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", "/")
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        self.assertIn('id="p-login"', r.read().decode())
        c.close()
        self.assertEqual(self.api("names", {})[:2], (401, {"error": "login"}))
        self.assertEqual(self.api("me", {}, "made-up")[0], 401)
        code, r, _ = self.api("about", {})                       # also on the sign-in page
        self.assertEqual((code, r["users"]), (200, True))

    def test_own_names_per_user(self):
        code, r, anna = self.api("signup", {"name": "Anna", "password": "geheim-123"})
        self.assertEqual((code, r), (200, {"user": "anna", "users": True}))
        _, _, ben = self.api("signup", {"name": "ben", "password": "auch-geheim"})
        self.assertEqual(self.api("me", {}, anna)[1], {"user": "anna", "users": True})
        self.api("add", {"kind": "host", "values": "graz-db1"}, anna)
        self.assertEqual(self.api("mask", {"text": "graz-db1"}, anna)[1]["text"], "srv-001")
        self.assertEqual(self.api("mask", {"text": "graz-db1"}, ben)[1]["text"], "graz-db1")
        self.assertEqual(self.api("restore", {"text": "srv-001"}, ben)[1]["text"], "srv-001")
        self.assertEqual(len(self.api("names", {}, ben)[1]["rows"]), 0)
        # sign out: the session is gone, signing in again opens the same names
        code, _, cleared = self.api("logout", {}, anna)
        self.assertEqual((code, cleared), (200, ""))
        self.assertEqual(self.api("names", {}, anna)[0], 401)
        _, _, again = self.api("login", {"name": " ANNA ", "password": "geheim-123"})
        self.assertEqual(self.api("restore", {"text": "srv-001"}, again)[1]["text"], "graz-db1")
        if os.name != "nt":
            for f in ("accounts.db", os.path.join("users", "1.db")):
                self.assertEqual(os.stat(os.path.join(self.dir.name, f)).st_mode & 0o777, 0o600)
        with open(os.path.join(self.dir.name, "accounts.db"), "rb") as f:
            raw = f.read()
        self.assertNotIn(b"geheim", raw)
        self.assertNotIn(again.encode(), raw)                   # sessions only as hashes

    def test_refused(self):
        self.api("signup", {"name": "anna", "password": "geheim-123"})
        for data, code in [({"name": "anna", "password": "anderes-pw"}, "name_taken"),
                           ({"name": "x", "password": "geheim-123"}, "bad_name"),
                           ({"name": "../etc", "password": "geheim-123"}, "bad_name"),
                           ({"name": "carl", "password": "kurz"}, "bad_password")]:
            self.assertEqual(self.api("signup", data)[1]["error"], code, data)
        self.assertEqual(self.api("login", {"name": "nobody", "password": "geheim-123"})[1]["error"], "bad_login")
        for _ in range(5):
            self.assertEqual(self.api("login", {"name": "anna", "password": "falsch-123"})[1]["error"], "bad_login")
        # now even the right password has to wait
        self.assertEqual(self.api("login", {"name": "anna", "password": "geheim-123"})[1]["error"], "wait")

    def test_new_password_by_administrator(self):
        _, _, session = self.api("signup", {"name": "anna", "password": "geheim-123"})
        self.api("add", {"kind": "host", "values": "graz-db1"}, session)
        self.assertFalse(self.accounts.set_password("anna", "neu-und-lang"))
        self.assertEqual(self.api("names", {}, session)[0], 401)       # signed out everywhere
        self.assertEqual(self.api("login", {"name": "anna", "password": "geheim-123"})[1]["error"], "bad_login")
        _, _, session = self.api("login", {"name": "anna", "password": "neu-und-lang"})
        self.assertEqual(len(self.api("names", {}, session)[1]["rows"]), 1)  # names kept
        self.assertTrue(self.accounts.set_password("ben", "fuer-ben-123"))

    def test_delete_own_account(self):
        _, _, session = self.api("signup", {"name": "anna", "password": "geheim-123"})
        self.api("add", {"kind": "host", "values": "graz-db1"}, session)
        path = os.path.join(self.dir.name, "users", "1.db")
        self.assertTrue(os.path.exists(path))
        self.assertEqual(self.api("delete_account", {"password": "falsch-123"}, session)[1]["error"], "bad_login")
        self.assertEqual(self.api("delete_account", {"password": "geheim-123"})[0], 401)   # needs the session
        code, _, cleared = self.api("delete_account", {"password": "geheim-123"}, session)
        self.assertEqual((code, cleared), (200, ""))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.api("names", {}, session)[0], 401)
        self.assertEqual(self.api("login", {"name": "anna", "password": "geheim-123"})[1]["error"], "bad_login")
        # the name is free again, with a new id and no names
        _, _, session = self.api("signup", {"name": "anna", "password": "neu-anfangen"})
        self.assertEqual(self.api("names", {}, session)[1]["rows"], [])
        self.assertTrue(os.path.exists(os.path.join(self.dir.name, "users", "2.db")))

    def test_ids_are_never_reused(self):
        for n in ("anna", "ben"):
            self.accounts.set_password(n, "geheim-123")
        self.accounts.store(2).add("host", "bens-host1")
        self.assertTrue(self.accounts.delete("ben"))
        self.assertFalse(self.accounts.delete("ben"))
        _, _, session = self.api("signup", {"name": "carl", "password": "geheim-123"})
        self.assertEqual(self.accounts.session(session)[0], 3)
        self.assertEqual(self.api("names", {}, session)[1]["rows"], [])

    def test_user_command(self):
        import swapnym
        db = os.path.join(self.dir.name, "swapnym.db")
        with mock.patch("getpass.getpass", return_value="vom-admin-1"), mock.patch("sys.stdout"):
            swapnym.main(["user", "Carl", "--db", db])
        self.assertEqual(self.api("login", {"name": "carl", "password": "vom-admin-1"})[0], 200)
        with mock.patch("getpass.getpass", side_effect=["eins-1234", "zwei-1234"]), self.assertRaises(SystemExit):
            swapnym.main(["user", "carl", "--db", db])
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            swapnym.main(["user", "--db", db])
        self.assertTrue(out.getvalue().startswith("carl "))
        # delete: only after the name was typed again
        with mock.patch("builtins.input", return_value="nein"), self.assertRaises(SystemExit):
            swapnym.main(["user", "carl", "--delete", "--db", db])
        self.assertEqual(self.api("login", {"name": "carl", "password": "vom-admin-1"})[0], 200)
        with mock.patch("builtins.input", return_value="Carl"), mock.patch("sys.stdout"):
            swapnym.main(["user", "carl", "--delete", "--db", db])
        self.assertEqual(self.api("login", {"name": "carl", "password": "vom-admin-1"})[1]["error"], "bad_login")


class Examples(unittest.TestCase):
    """examples/: what install.sh installs and what the README shows."""

    def read(self, *path):
        with open(os.path.join(SRC, "..", *path), encoding="utf-8") as f:
            return f.read()

    def test_nginx_and_service_fit_together(self):
        nginx, unit = self.read("examples", "nginx.conf"), self.read("examples", "swapnym.service")
        port = re.search(r"--port (\d+)", unit).group(1)
        self.assertIn("proxy_pass http://127.0.0.1:%s;" % port, nginx)
        self.assertIn("server_name swapnym.example.lan;", nginx)
        self.assertIn("--url https://swapnym.example.lan", unit)
        self.assertIn("--users", unit)
        self.assertIn("proxy_set_header Host $host;", nginx)          # SwapNym checks the name
        size = int(re.search(r"client_max_body_size (\d+)m;", nginx).group(1))
        self.assertGreater(size * 1024 * 1024, sn_web.MAX_BODY)

    def test_apache_fits_too(self):
        apache, unit = self.read("examples", "apache.conf"), self.read("examples", "swapnym.service")
        port = re.search(r"--port (\d+)", unit).group(1)
        self.assertIn("ProxyPass / http://127.0.0.1:%s/ " % port, apache)
        self.assertIn("ProxyPassReverse / http://127.0.0.1:%s/" % port, apache)
        self.assertIn("ProxyPreserveHost On", apache)                  # SwapNym checks the name
        self.assertEqual(re.findall(r"ServerName (\S+)", apache), ["swapnym.example.lan"] * 2)
        self.assertGreater(int(re.search(r"LimitRequestBody (\d+)", apache).group(1)), sn_web.MAX_BODY)
        self.assertIn("CustomLog /dev/null", apache)

    def test_install_uses_them(self):
        install = self.read("scripts", "install.sh")
        self.assertIn('"$APP/examples/swapnym.service" > "$UNIT"', install)
        self.assertIn('"$APP/examples/nginx.conf" > "$VHOST"', install)
        # install.sh copies what the service needs
        for part in ("swapnym", "demo", "examples", "LICENSE", "README.md"):
            self.assertIn('"$SRC/%s"' % part, install)


class NoOutsideContact(unittest.TestCase):
    def test_no_client_modules(self):
        bad = {"urllib.request", "http.client", "socket", "ssl", "ftplib", "smtplib", "requests", "subprocess", "asyncio"}
        for path in glob.glob(os.path.join(SRC, "*.py")):
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                names = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                    [n.module] if isinstance(n, ast.ImportFrom) else []
                self.assertFalse(bad & set(names), path)

    def test_page_knows_the_size_limit(self):
        with open(os.path.join(SRC, "sn_web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const MAX_BODY = %d * 1024 * 1024;" % (sn_web.MAX_BODY // 1024 // 1024), page)

    def test_page_loads_nothing(self):
        with open(os.path.join(SRC, "sn_web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertEqual(re.findall(r"https?://[^\s\"'<]+|\bsrc=|@import|url\(", page), [])


class Look(unittest.TestCase):
    """Light or dark, the fields side by side or one below the other."""

    def setUp(self):
        with open(os.path.join(SRC, "sn_web.html"), encoding="utf-8") as f:
            self.page = f.read()

    def colours(self, selector):
        start = self.page.index(selector)
        block = self.page[start:self.page.index("}", start)]
        return sorted(re.findall(r"(--[\w-]+|color-scheme):\s*([^;]+);", block))

    def test_dark_colours_are_the_same_twice(self):
        system = self.colours(":root:not([data-theme=light]) {")
        chosen = self.colours(":root[data-theme=dark] {")
        self.assertGreater(len(system), 20)
        self.assertEqual(system, chosen)
        # every colour of the light palette has a dark one
        light = {k for k, _ in self.colours(":root {")}
        self.assertEqual(light, {k for k, _ in system} | {"--mono", "--sans"})

    def test_choice_is_set_before_the_styles(self):
        head = self.page[:self.page.index("<style")]
        self.assertIn('localStorage.getItem("swapnym-theme")', head)
        self.assertIn('localStorage.getItem("swapnym-layout")', head)
        self.assertIn('<script nonce="%NONCE%">', head)

    def rules(self, media, prefix=""):
        """Selector (without prefix) -> declarations, in one media block."""
        start = self.page.index(media)
        block = self.page[start:self.page.index("\n}\n", start)]
        return {sel.replace(prefix, "").strip(): sorted(d.strip() for d in body.split(";") if d.strip())
                for sel, body in re.findall(r"\n  ([^{}\n]+?)\s*\{([^}]*)\}", block)}

    def test_rows_look_like_a_narrow_window(self):
        chosen = self.rules("@media (width > 900px)", ":root[data-layout=rows]")
        narrow = self.rules("@media (max-width: 900px)")
        for sel in (".rail", ".rail::before", "button.go", "button.go .arrow",
                    "button.go:not([aria-disabled=true]):hover .arrow"):
            self.assertEqual(chosen[sel], narrow[sel], sel)
        self.assertIn("button.layout", "".join(narrow))     # no button where it changes nothing


if __name__ == "__main__":
    unittest.main()
