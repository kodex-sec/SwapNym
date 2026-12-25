"""User accounts for a shared server (--users).

Every user signs in with a name and a password and has a database of their
own: nobody sees the names of the others. The password only opens the door,
it does not encrypt anything (that would need a crypto library).

Passwords are stored as salted PBKDF2 hashes, sessions only as hashes of the
cookie, so a copy of accounts.db opens nothing.
"""
import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import threading
import time

from sn_store import Store, StoreError, private_file

ITERATIONS = 600000                     # PBKDF2-SHA256 (OWASP 2023)
SESSION_SECONDS = 30 * 86400
MIN_PASSWORD = 8
_NAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{1,63}$")


def _hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def _key(session):
    return hashlib.sha256(session.encode("utf-8")).digest()


def normalize_name(name):
    name = str(name).strip().lower()
    if not _NAME.match(name):
        raise StoreError("bad_name", name[:64])
    return name


def _check_password(password):
    if not MIN_PASSWORD <= len(password) <= 1024:
        raise StoreError("bad_password")


class Accounts:
    def __init__(self, base=None, on_new=None):
        """base: directory for accounts.db and users/<id>.db; None keeps
        everything in memory (demo). on_new(store) fills a new user's store."""
        self.base, self.on_new = base, on_new
        self.lock = threading.RLock()
        self.stores = {}
        self.failed = {}                                # name -> (count, blocked until)
        path = os.path.join(base, "accounts.db") if base else ":memory:"
        private_file(path)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                salt BLOB NOT NULL,
                hash BLOB NOT NULL,
                iterations INTEGER NOT NULL,
                created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (
                key BLOB PRIMARY KEY,
                user INTEGER NOT NULL,
                expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS last_id (n INTEGER NOT NULL);
        """)
        self.db.commit()

    def _path(self, user_id):
        return os.path.join(self.base, "users", "%d.db" % user_id)

    def _insert(self, name, salt, digest):
        """New account. An id is never used twice, so a new account can never
        get the file of a deleted one."""
        top = max(self.db.execute("SELECT coalesce(max(n), 0) FROM last_id").fetchone()[0],
                  self.db.execute("SELECT coalesce(max(id), 0) FROM users").fetchone()[0])
        self.db.execute("DELETE FROM last_id")
        self.db.execute("INSERT INTO last_id VALUES (?)", (top + 1,))
        self.db.execute("INSERT INTO users (id, name, salt, hash, iterations, created) VALUES (?, ?, ?, ?, ?, ?)",
                        (top + 1, name, salt, digest, ITERATIONS, int(time.time())))
        return top + 1

    def close(self):
        with self.lock:
            for s in self.stores.values():
                s.close()
            self.db.close()

    def signup(self, name, password):
        """Create an account. Return (id, name)."""
        name = normalize_name(name)
        _check_password(password)
        salt = secrets.token_bytes(16)
        digest = _hash(password, salt, ITERATIONS)      # slow: outside of the lock
        with self.lock, self.db:
            try:
                return self._insert(name, salt, digest), name
            except sqlite3.IntegrityError:                  # rolled back, last_id too
                raise StoreError("name_taken", name)

    def login(self, name, password):
        """Return (id, name). After 5 wrong passwords for a name, every further
        try has to wait longer: 5 s, 10 s, 20 s ... up to 15 minutes."""
        name = str(name).strip().lower()
        now = time.time()
        with self.lock:
            count, until = self.failed.get(name, (0, 0))
            row = self.db.execute("SELECT id, salt, hash, iterations FROM users WHERE name = ?",
                                  (name,)).fetchone()
        if until > now:
            raise StoreError("wait", "%d s" % math.ceil(until - now))
        # an unknown name costs the same time as a wrong password
        salt, stored, iterations = row[1:] if row else (b"\0" * 16, b"", ITERATIONS)
        if hmac.compare_digest(_hash(password, salt, iterations), stored) and row:
            with self.lock:
                self.failed.pop(name, None)
            return row[0], name
        count += 1
        with self.lock:
            if len(self.failed) > 10000:                # names made up by the thousand
                self.failed.clear()
            self.failed[name] = (count, now + min(900, 5 * 2 ** (count - 5)) if count >= 5 else 0)
        raise StoreError("bad_login")

    def set_password(self, name, password):
        """For the administrator: set a new password, create the account if
        needed. Signs the user out everywhere. Return True for a new account."""
        name = normalize_name(name)
        _check_password(password)
        salt = secrets.token_bytes(16)
        digest = _hash(password, salt, ITERATIONS)
        with self.lock, self.db:
            row = self.db.execute("SELECT id FROM users WHERE name = ?", (name,)).fetchone()
            if row:
                self.db.execute("UPDATE users SET salt = ?, hash = ?, iterations = ? WHERE id = ?",
                                (salt, digest, ITERATIONS, row[0]))
                self.db.execute("DELETE FROM sessions WHERE user = ?", (row[0],))
            else:
                self._insert(name, salt, digest)
            self.failed.pop(name, None)
        return row is None

    def names(self):
        """[(name, created)] of all accounts, for the administrator."""
        with self.lock:
            return self.db.execute("SELECT name, created FROM users ORDER BY name").fetchall()

    def delete(self, name):
        """Delete an account for good: password, sessions and all its names.
        Return False for an unknown name."""
        name = str(name).strip().lower()
        with self.lock:
            row = self.db.execute("SELECT id FROM users WHERE name = ?", (name,)).fetchone()
            if not row:
                return False
            user_id = row[0]
            store = self.stores.pop(user_id, None)
            if self.base:
                path = self._path(user_id)
                if store is None and os.path.exists(path):
                    store = Store(path)
                if store:
                    store.wipe()
                for p in (path, path + "-journal", path + "-wal", path + "-shm"):
                    if os.path.exists(p):
                        os.remove(p)
            elif store:
                store.close()
            with self.db:
                self.db.execute("DELETE FROM sessions WHERE user = ?", (user_id,))
                self.db.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self.failed.pop(name, None)
        return True

    def open_session(self, user_id):
        """Return a new random session key for the cookie."""
        session, now = secrets.token_urlsafe(32), int(time.time())
        with self.lock, self.db:
            self.db.execute("DELETE FROM sessions WHERE expires < ?", (now,))
            self.db.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                            (_key(session), user_id, now + SESSION_SECONDS))
        return session

    def session(self, session):
        """(id, name) of the user of a valid session, or None."""
        if not session:
            return None
        with self.lock:
            return self.db.execute(
                "SELECT u.id, u.name FROM sessions s JOIN users u ON u.id = s.user "
                "WHERE s.key = ? AND s.expires > ?", (_key(session), int(time.time()))).fetchone()

    def close_session(self, session):
        with self.lock, self.db:
            self.db.execute("DELETE FROM sessions WHERE key = ?", (_key(session or ""),))

    def store(self, user_id):
        """The database of one user, opened once."""
        with self.lock:
            s = self.stores.get(user_id)
            if s is None:
                path = self._path(user_id) if self.base else ":memory:"
                new = path == ":memory:" or not os.path.exists(path)
                s = self.stores[user_id] = Store(path)
                if new and self.on_new:
                    self.on_new(s)
            return s
