"""Persistent mapping between real values and pseudonyms (SQLite).

The database holds every real name in clear text. It is kept outside of the
project directory and is readable only by its owner.

Secrets (passwords, tokens, keys) never reach this module.
"""
import os
import re
import sqlite3
import sys
import threading
import time

# kind -> pattern of the pseudonym. "org" has no separator and a fixed end, so
# it can be restored even when it is glued to other text (org001coRootCA.pem).
FORMATS = {
    "host": "srv-%03d",
    "domain": "dom-%02d.example",
    "org": "org%03dco",
    "user": "user-%03d",
    "group": "grp-%03d",
    "word": "word-%03d",
    "email": "mail-%03d@mail.example",
    "mac": None,
    "ip6": None,
    "net": None,
}
# Kinds a user can enter by hand.
MANUAL_KINDS = ("host", "domain", "org", "user", "group", "word", "net")
# Kinds that can get a pseudonym chosen by the user.
OWN_KINDS = ("host", "domain", "org", "user", "group", "word")
# Shape of the automatic pseudonyms. An own pseudonym must not look like one,
# or a later automatic one could get the same name.
_AUTO = re.compile(r"(?:srv|user|grp|word)-+\d+|dom-+\d+\.example|mail-+\d+@mail\.example|org\d+co", re.I)
_COLS = ("id", "kind", "real", "fake", "source", "fqdn_only", "created", "used")
DAY = 86400


def today():
    """Start of the current day (UTC) in seconds. Dates are kept to the day
    only: the file does not tell when exactly a text was masked."""
    return int(time.time()) // DAY * DAY

_HOST = re.compile(r"^[a-z0-9]([a-z0-9_-]*[a-z0-9])?$")
_DOMAIN = re.compile(r"^([a-z0-9]([a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$")
_NET = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


class StoreError(ValueError):
    """Invalid input; `code` is translated by the web page."""

    def __init__(self, code, value=""):
        super().__init__("%s: %s" % (code, value) if value else code)
        self.code = code
        self.value = value


def default_path():
    """Database path in the per-user data directory of the platform."""
    if os.environ.get("SWAPNYM_DB"):
        return os.path.expanduser(os.environ["SWAPNYM_DB"])
    home = os.path.expanduser("~")
    if sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support", "SwapNym")
    elif os.name == "nt":
        base = os.path.join(os.environ.get("APPDATA") or home, "SwapNym")
    else:
        base = os.path.join(os.environ.get("XDG_DATA_HOME")
                            or os.path.join(home, ".local", "share"), "swapnym")
    return os.path.join(base, "swapnym.db")


def git_root(path):
    """Top directory of the git work tree that contains path, or None."""
    d = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def normalize(kind, value, shortest=2):
    """Canonical form of a value; raises StoreError if it does not fit."""
    value = value.strip()
    if kind not in FORMATS:
        raise StoreError("bad_kind", kind)
    if kind in ("host", "domain", "email", "mac", "ip6"):
        value = value.lower()
    if kind == "domain":
        value = value.strip(".")
    if len(value) < shortest or len(value) > 253 or "\n" in value:
        raise StoreError("bad_length", value[:40])
    if kind == "host" and not _HOST.match(value):
        raise StoreError("bad_host", value)
    if kind == "host" and value.isdigit():
        raise StoreError("bad_host", value)
    if kind == "domain" and not _DOMAIN.match(value):
        raise StoreError("bad_domain", value)
    if kind == "net":
        value = re.sub(r"(\.0)?/24$", "", value)
        m = _NET.match(value)
        if not m or any(int(x) > 255 for x in m.groups()):
            raise StoreError("bad_net", value)
    if kind in ("org", "user", "group", "word") and not re.search(r"[^\W\d_]", value):
        raise StoreError("bad_word", value)
    return value


def private_file(path):
    """Create path (and its directory) readable only by its owner, before
    SQLite opens it."""
    if path == ":memory:":
        return
    d = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    if os.name != "nt":
        os.chmod(path, 0o600)


class Store:
    def __init__(self, path=None):
        self.path = path or default_path()
        self.lock = threading.RLock()
        private_file(self.path)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript("""
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS mapping (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                real TEXT NOT NULL,
                key TEXT NOT NULL UNIQUE,
                fake TEXT NOT NULL UNIQUE,
                source TEXT NOT NULL,
                fqdn_only INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS counter (
                kind TEXT PRIMARY KEY, n INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS ignored (key TEXT PRIMARY KEY);
        """)
        # Files of older versions have no day of last use. Their names start
        # with today, or all of them would look unused at once.
        if "used" not in {r[1] for r in self.db.execute("PRAGMA table_info(mapping)")}:
            self.db.execute("ALTER TABLE mapping ADD COLUMN used INTEGER NOT NULL DEFAULT 0")
        self.db.execute("UPDATE mapping SET used = ? WHERE used = 0", (today(),))
        self.db.commit()

    def close(self):
        with self.lock:
            self.db.close()

    def wipe(self):
        """Overwrite every name in the file (secure_delete, VACUUM) and close
        it. The caller removes the file."""
        with self.lock:
            with self.db:
                for table in ("mapping", "counter", "ignored"):
                    self.db.execute("DELETE FROM " + table)
            self.db.execute("VACUUM")
            self.db.close()

    def _next(self, kind):
        # Numbers are never reused: a deleted pseudonym must not turn up again
        # for another value.
        row = self.db.execute("SELECT n FROM counter WHERE kind = ?", (kind,)).fetchone()
        n = (row[0] if row else 0) + 1
        self.db.execute("INSERT OR REPLACE INTO counter VALUES (?, ?)", (kind, n))
        return n

    def _fake(self, kind):
        n = self._next(kind)
        if kind == "net":
            # 198.18.0.0/15 is reserved for benchmarks (RFC 2544): 512 networks,
            # then 240.0.0.0/4 (reserved)
            if n < 512:
                return "198.%d.%d" % (18 + n // 256, n % 256)
            n -= 512
            return "%d.%d.%d" % (240 + n // 65536, n // 256 % 256, n % 256)
        if kind == "ip6":
            return "2001:db8::%x" % n
        if kind == "mac":
            return "02:ff:00:%02x:%02x:%02x" % (n >> 16 & 255, n >> 8 & 255, n & 255)
        return FORMATS[kind] % n

    def add(self, kind, value, source="manual", fqdn_only=False):
        """Return (pseudonym, created). A known value keeps its pseudonym and
        counts as used today (found in a text again, or imported again)."""
        value = normalize(kind, value, 1 if fqdn_only else 2)
        key = value.lower()
        day = today()
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT fake, fqdn_only, used FROM mapping WHERE key = ?", (key,)).fetchone()
            if row:
                if row[1] and not fqdn_only:
                    self.db.execute("UPDATE mapping SET fqdn_only = 0, source = ? "
                                    "WHERE key = ?", (source, key))
                if row[2] < day:
                    self.db.execute("UPDATE mapping SET used = ? WHERE key = ?", (day, key))
                return row[0], False
            fake = self._fake(kind)
            self.db.execute(
                "INSERT INTO mapping (kind, real, key, fake, source, fqdn_only, created, used) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (kind, value, key, fake, source, int(fqdn_only), day, day))
            self.db.execute("DELETE FROM ignored WHERE key = ?", (key,))
            return fake, True

    def set_fake(self, kind, value, fake):
        """Give value a pseudonym chosen by the user. Return (real, fake, old
        pseudonym or None). Older texts with the old one cannot be restored."""
        if kind not in OWN_KINDS:
            raise StoreError("bad_kind", str(kind))
        value, fake = normalize(kind, value), normalize(kind, fake)
        key = value.lower()
        if fake.lower() == key:
            raise StoreError("fake_same", fake)
        with self.lock, self.db:
            row = self.db.execute("SELECT id, fake, kind FROM mapping WHERE key = ?", (key,)).fetchone()
            if row and row[2] not in OWN_KINDS:             # e-mail, MAC, address: fixed format
                raise StoreError("bad_kind", row[2])
            old = row[1] if row and row[1] != fake else None
            if not row or old:
                if _AUTO.fullmatch(fake):
                    raise StoreError("fake_auto", fake)
                for other_key, other_fake in self.db.execute(
                        "SELECT key, fake FROM mapping WHERE key != ?", (key,)):
                    if fake.lower() in (other_key, other_fake.lower()):
                        raise StoreError("fake_taken", fake)
            if row:
                # chosen by hand: replaced everywhere, not only in front of a domain
                self.db.execute("UPDATE mapping SET kind = ?, real = ?, fake = ?, source = 'manual', "
                                "fqdn_only = 0, used = ? WHERE id = ?", (kind, value, fake, today(), row[0]))
            else:
                self.db.execute(
                    "INSERT INTO mapping (kind, real, key, fake, source, fqdn_only, created, used) "
                    "VALUES (?, ?, ?, ?, 'manual', 0, ?, ?)", (kind, value, key, fake, today(), today()))
                self.db.execute("DELETE FROM ignored WHERE key = ?", (key,))
            return value, fake, old

    def find(self, value):
        """Row of a known value, or None."""
        key = value.strip().lower()
        with self.lock:
            r = self.db.execute("SELECT %s FROM mapping WHERE key IN (?, ?)" % ", ".join(_COLS),
                                (key, key.strip("."))).fetchone()
        return dict(zip(_COLS, r)) if r else None

    def rows(self):
        with self.lock:
            cur = self.db.execute("SELECT %s FROM mapping ORDER BY kind, id" % ", ".join(_COLS))
            return [dict(zip(_COLS, r)) for r in cur]

    def touch(self, row_ids):
        """Rows that were replaced in a text or restored: used today."""
        if not row_ids:
            return
        day = today()
        with self.lock, self.db:
            self.db.executemany("UPDATE mapping SET used = ? WHERE id = ? AND used < ?",
                                [(day, int(i), day) for i in set(row_ids)])

    def delete(self, *row_ids):
        """Delete rows by id, all in one transaction; return how many there were."""
        with self.lock, self.db:
            return sum(self.db.execute("DELETE FROM mapping WHERE id = ?", (int(i),)).rowcount
                       for i in row_ids)

    def ignore(self, value):
        with self.lock, self.db:
            self.db.execute("INSERT OR IGNORE INTO ignored VALUES (?)", (value.lower(),))

    def ignored(self):
        with self.lock:
            return {r[0] for r in self.db.execute("SELECT key FROM ignored")}
