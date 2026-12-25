"""Read host names from an Ansible inventory or a plain list.

Supported: the JSON of `ansible-inventory --list`, INI and YAML inventories
and text files with one name (or name,address) per line. YAML is read with a
small parser that only looks at `hosts:` blocks; for unusual files use the
JSON export of Ansible itself.
"""
import json
import re

import sn_engine
from sn_store import StoreError

_VAR = re.compile(r"\b(ansible_host|ansible_ssh_host|ansible_user|ansible_ssh_user)"
                  r"[\"']?\s*[:=]\s*[\"']?([^\s\"',}#]+)")
_COMMON_USERS = {"root", "admin", "ansible", "ubuntu", "debian", "rocky", "ec2-user"}
MAX_RANGE = 5000


def _expand(name):
    """web[01:03] -> web01, web02, web03; also [a:c] and steps."""
    m = re.search(r"\[(\w+):(\w+)(?::(\d+))?\]", name)
    if not m:
        return [name]
    a, b, step = m.group(1), m.group(2), int(m.group(3) or 1) or 1
    if a.isdigit() and b.isdigit():
        items = [str(i).zfill(len(a)) for i in range(int(a), min(int(b), int(a) + MAX_RANGE) + 1, step)]
    elif len(a) == len(b) == 1:
        items = [chr(i) for i in range(ord(a), ord(b) + 1, step)]
    else:
        return []
    out = []
    for i in items:
        out += _expand(name[:m.start()] + i + name[m.end():])
        if len(out) > MAX_RANGE:
            break
    return out


def _from_json(data):
    hosts = []
    if not isinstance(data, dict):
        return [str(x) for x in data if isinstance(x, str)] if isinstance(data, list) else []
    hosts += list((data.get("_meta") or {}).get("hostvars") or {})
    for group in data.values():
        if isinstance(group, dict):
            h = group.get("hosts") or []
            hosts += [x for x in h if isinstance(x, str)]
    return hosts


def _from_yaml(text):
    hosts, block, child = [], None, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        m = re.match(r"^[ ]*(?:- )?[\"']?([^\s\"'#:]+)[\"']?[ ]*(:|$|[ ]#)", line)
        if block is not None and indent <= block:
            block = child = None
        if block is None:
            if m and m.group(1) == "hosts" and m.group(2) == ":":
                block = indent
            continue
        if child is None:
            child = indent
        if indent == child and m:
            hosts.append(m.group(1))
    return hosts


def _from_ini(text):
    hosts, section = [], ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[([^\]:]+)(?::(\w+))?\]\s*(?:#.*)?$", line)
        if m:
            section = m.group(2) or ""
            continue
        if section:                                     # :vars, :children
            continue
        hosts.append(re.split(r"[\s,;]", line, maxsplit=1)[0])
        for extra in re.findall(r"[,;\s]((?:\d{1,3}\.){3}\d{1,3})(?=[/,;\s]|$)", line):
            hosts.append(extra)
    return hosts


def parse(text):
    """Return (names, users) found in the text."""
    text = text.lstrip("\ufeff")
    names = None
    if text.lstrip()[:1] in ("{", "["):
        try:
            names = _from_json(json.loads(text))
        except ValueError:
            names = None
    if names is None:
        names = _from_yaml(text) if re.search(r"^\s*hosts:\s*(#.*)?$", text, re.M) else _from_ini(text)
    users = set()
    for var, value in _VAR.findall(text):
        if "{{" in value:
            continue
        if var.endswith("host"):
            names.append(value)
        elif value.lower() not in _COMMON_USERS:
            users.add(value)
    seen, out = set(), []
    for n in names:
        for x in _expand(n):
            x = x.strip().strip("\"'").lower()
            if x and x not in seen and x not in ("localhost", "127.0.0.1", "::1"):
                seen.add(x)
                out.append(x)
    return out, sorted(users)


def load(text, store, source="import"):
    """Add everything found to the store; return counts and rejected names."""
    names, users = parse(text)
    new, bad = 0, []
    for n in names:
        try:
            new += bool(sn_engine.learn_name(store, n, source))
        except StoreError:
            bad.append(n)
    for u in users:
        try:
            new += store.add("user", u, source)[1]
        except StoreError:
            bad.append(u)
    return {"found": len(names) + len(users), "new": new, "rejected": bad[:20]}
