#!/usr/bin/env python3
"""SwapNym - swap real names for pseudonyms before a text goes to an AI,
and put them back into the answer.

  swapnym.py                     start the page in the browser
  swapnym.py mask < app.log      replace, result on stdout
  swapnym.py restore < reply     put the real values back
  swapnym.py import FILE         read names from an inventory or a list
  swapnym.py web --users         server: every user signs in, own names
  swapnym.py user NAME           set a password for NAME (--users)
  swapnym.py user                list the accounts
  swapnym.py user NAME --delete  delete an account with all its names

Listens on this computer only. Python standard library, no dependencies.
"""
import argparse
import getpass
import os
import sys
import threading
import time
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sn_engine  # noqa: E402
import sn_inventory  # noqa: E402
import sn_store  # noqa: E402
import sn_users  # noqa: E402
import sn_web  # noqa: E402

__version__ = "0.1.0"
DEMO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "demo")


def _read(path):
    if path == "-":
        return sys.stdin.buffer.read().decode("utf-8", "replace")
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


def _demo(store):
    sn_inventory.load(_read(os.path.join(DEMO, "inventory.yml")), store)
    store.add("org", "Acme")


def _user(args, base):
    """Without a name: list the accounts. With --delete: delete one after the
    name was typed again. Otherwise set the password; asks twice."""
    if args.file == "-":
        accounts = sn_users.Accounts(base)
        try:
            for name, created in accounts.names():
                print("%-30s since %s" % (name, time.strftime("%Y-%m-%d", time.localtime(created))))
        finally:
            accounts.close()
        return
    if args.delete:
        name = args.file.strip().lower()
        accounts = sn_users.Accounts(base)
        try:
            if name not in {n for n, _ in accounts.names()}:
                sys.exit("%s: no such user" % name)
            answer = input("Delete %s with password and all names for good? Type the name again: " % name)
            if answer.strip().lower() != name:
                sys.exit("not deleted")
            accounts.delete(name)
        finally:
            accounts.close()
        print("%s: deleted" % name)
        return
    try:
        name = sn_users.normalize_name(args.file)
        password = getpass.getpass("New password for %s: " % name)
        if password != getpass.getpass("Again: "):
            sys.exit("the passwords differ")
        accounts = sn_users.Accounts(base)
        try:
            new = accounts.set_password(name, password)
        finally:
            accounts.close()
    except sn_store.StoreError as e:
        sys.exit({"bad_name": "a name has 2 to 64 letters, digits or . _ @ -",
                  "bad_password": "a password needs at least %d characters" % sn_users.MIN_PASSWORD}.get(e.code, e.code))
    print("%s: %s" % (name, "account created" if new else "new password, signed out everywhere"))


def _web(args, store, base):
    accounts = None
    try:
        public = sn_web.check_url(args.url) if args.url else ""
        token = sn_web.token_from(args.token_file) if args.token_file and not args.users else None
        if args.users:
            accounts = sn_users.Accounts(base, _demo if args.demo else None)
        srv, token = sn_web.make_server(store, args.port, __version__, token, public, accounts)
    except ValueError as e:
        sys.exit(str(e))
    except OSError as e:
        if e.filename:
            sys.exit("%s: %s" % (e.filename, e.strerror))
        sys.exit("cannot listen on 127.0.0.1:%d: %s (try --port)" % (args.port, e.strerror))
    address = public or "http://127.0.0.1:%d" % srv.server_address[1]
    url = address + "/" if accounts else "%s/?token=%s" % (address, token)
    if accounts:
        print("SwapNym %s - every user signs in, names are stored in %s" % (
            __version__, os.path.join(base, "users") if base else "memory"))
        print("Open %s/" % address)
    elif args.token_file:                               # keep the token out of the journal
        print("SwapNym %s - names are stored in %s" % (__version__, store.path))
        print("Open %s/?token=... (token: %s)" % (address, args.token_file))
    else:
        print("SwapNym %s - names are stored in %s" % (__version__, store.path))
        print("Open %s" % url)
    print("Stop with Ctrl+C", flush=True)
    if not args.no_browser:
        threading.Timer(0.3, webbrowser.open, (url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        srv.server_close()
        if accounts:
            accounts.close()


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="swapnym.py", description="Swap real names for pseudonyms before a text goes to an AI, "
                                       "and put them back into the answer.")
    ap.add_argument("command", nargs="?", choices=["web", "mask", "restore", "import", "user"], default="web")
    ap.add_argument("file", nargs="?", default="-", help="input file (default: stdin), user name for 'user'")
    ap.add_argument("--db", help="database file (default: %s)" % sn_store.default_path().replace("%", "%%"))
    ap.add_argument("--port", type=int, default=8790, help="port of the web page (default: 8790)")
    ap.add_argument("--no-browser", action="store_true", help="only print the address")
    ap.add_argument("--url", help="https address of the reverse proxy in front of SwapNym")
    ap.add_argument("--token-file", help="keep the access token in this file (for a service)")
    ap.add_argument("--users", action="store_true",
                    help="sign in with name and password instead of the token, own names per user (for a server)")
    ap.add_argument("--delete", action="store_true", help="with 'user NAME': delete the account and all its names")
    ap.add_argument("--demo", action="store_true", help="invented names, nothing is saved")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_intermixed_args(argv)

    path = ":memory:" if args.demo else os.path.expanduser(args.db or sn_store.default_path())
    if path != ":memory:":
        root = sn_store.git_root(path)
        if root:
            sys.exit("refusing to keep real names inside a git repository (%s) - "
                     "choose another --db" % root)
    # with --users: accounts.db and users/<id>.db next to the database
    base = None if path == ":memory:" else os.path.dirname(os.path.abspath(path))
    if args.command == "user":
        if not base or (args.delete and args.file == "-"):
            sys.exit("usage: swapnym.py user [NAME [--delete]] [--db FILE]")
        return _user(args, base)
    store = sn_store.Store(path)
    try:
        if args.demo:
            _demo(store)
        if args.command == "web":
            _web(args, store, base)
        elif args.command == "import":
            r = sn_inventory.load(_read(args.file), store)
            print("%d names found, %d new" % (r["found"], r["new"]))
            if r["rejected"]:
                print("not usable: %s" % ", ".join(r["rejected"]), file=sys.stderr)
        elif args.command == "mask":
            r = sn_engine.mask(_read(args.file), store)
            sys.stdout.buffer.write(r["text"].encode("utf-8"))
            if r["collisions"]:
                print("\nwarning: the input already contains pseudonyms: %s"
                      % ", ".join(r["collisions"]), file=sys.stderr)
            if r["suggestions"]:
                print("\nplease check, NOT replaced: %s"
                      % ", ".join(s["value"] for s in r["suggestions"]), file=sys.stderr)
        else:
            r = sn_engine.restore(_read(args.file), store)
            sys.stdout.buffer.write(r["text"].encode("utf-8"))
    finally:
        store.close()


if __name__ == "__main__":
    main()
