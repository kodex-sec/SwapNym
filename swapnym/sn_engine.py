"""Replace real values by pseudonyms and put them back.

mask() works in three steps:
 1. find secrets, addresses and internal host names by rules; new ones get a
    pseudonym in the store,
 2. find every value the store knows (inventory, word list, earlier texts),
 3. replace all hits in one pass, so nothing is replaced twice.

What the rules cannot decide is returned as a suggestion for the user.
"""
import ipaddress
import re

from sn_store import OWN_KINDS, StoreError, normalize

REDACTED = "[REDACTED-SECRET]"
REDACTED_CERT = "[REDACTED-CERTIFICATE]"
REDACTED_NAME = "[REDACTED-NAME]"
REDACTED_KEY = "[REDACTED-PUBLIC-KEY]"

# ---- secrets: removed for good, never stored ------------------------------

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?(?:-----END \1-----|\Z)", re.S)
_KEYWORD = (r"(?:pass(?:word|wd|phrase|wort)?|pwd|kennwort|secret|token|credentials?|psk|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|auth[_-]?key|"
            r"encryption[_-]?key|community)")
_ASSIGN = re.compile(
    r"(?P<key>(?<![A-Za-z0-9])[\"']?[\w.-]{0,60}?" + _KEYWORD + r"[\"']?[ \t]*(?:=>|[:=])[ \t]*)"
    r"(?P<val>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[^\s\"'][^\n]*)", re.I)
_OPTION = re.compile(r"(?P<key>(?<![\w-])--?[\w-]{0,40}?" + _KEYWORD + r"[ \t]+)"
                     r"(?P<val>\"[^\"\n]*\"|'[^'\n]*'|[^\s-]\S*)", re.I)
_URLCRED = re.compile(r"(?P<key>\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@]{0,200}:)(?P<val>[^\s/\"'<>]{1,500})(?=@)", re.I)
_AUTH = re.compile(r"(?P<key>\b(?:Bearer|Basic)[ \t]+)(?P<val>[A-Za-z0-9+/_.~=-]{12,})")
_OTHER = [
    # curl -u name:password, sshpass -p password
    re.compile(r"(?P<key>(?:-u|--user|--proxy-user)[ \t]*[\"']?[^\s:\"']{1,100}:)(?P<val>[^\s\"']+)"),
    re.compile(r"(?P<key>\bsshpass[ \t]+-p[ \t]*)(?P<val>\"[^\"\n]*\"|'[^'\n]*'|\S+)"),
    # <password>x</password>, IDENTIFIED BY 'x'
    re.compile(r"(?P<key><[\w:.-]{0,60}?" + _KEYWORD + r"(?:[ \t][^<>\n]{0,200})?>)(?P<val>[^<]{1,4000})(?=</)", re.I),
    re.compile(r"(?P<key>\bidentified by (?:password )?[\"'])(?P<val>[^\"'\n]+)", re.I),
    # .netrc, switches: "password x1", only if it does not look like a word
    re.compile(r"(?P<key>\b(?:password|passwd|secret|passphrase|requirepass|psk)[ \t]+(?:\d[ \t]+)?)"
               r"(?P<val>\"[^\"\n]+\"|'[^'\n]+'|(?=\S{0,80}[A-Za-z])(?=\S{0,80}\d)[^\s\[\]=:]{5,})", re.I),
]
_PUBKEY = re.compile(r"\bAAAA[BCE][A-Za-z0-9+/]{16,}={0,3}")
_TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\bglpat-[\w-]{16,}"
    r"|\bxox[abprs]-[\w-]{10,}|\bsk-[\w-]{16,}|\bhv[sb]\.[\w-]{20,}"
    r"|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*"
    r"|\$(?:1|5|6|7|y|gy|2[aby])\$[./A-Za-z0-9$=,]{16,}")
_TEMPLATE = re.compile(r"^[\"']?(?:\{\{.*\}\}|\$\{[^}]*\}|\$\([^)]*\)|!vault.*|)[\"']?,?$")

# ---- addresses and names --------------------------------------------------

_IP4 = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})(?!\.?\d)")
_IP4_DASH = re.compile(r"(?<=\bip-)(\d{1,3}-\d{1,3}-\d{1,3})-(\d{1,3})(?![\d-])")
_IP6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f]{0,4}:)[0-9A-Fa-f:.]{2,45}(?![\w:])")
_MAC = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}(?P<s>[:-]))(?:[0-9A-Fa-f]{2}(?P=s)){4}"
                  r"[0-9A-Fa-f]{2}(?![0-9A-Fa-f]|[:-][0-9A-Fa-f])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{0,80}\w@((?:[A-Za-z0-9-]{1,63}\.){1,20}[A-Za-z]{2,24})(?![\w-])")
# all repetitions are bounded, so that no input makes the search slow
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
_INTERNAL_TLD = r"(?:local|internal|intern|intranet|lan|corp|localdomain|home\.arpa)"
_INTERNAL = re.compile(r"(?<![A-Za-z0-9.-])((?:" + _LABEL + r"\.){1,130}" + _INTERNAL_TLD + r")(?![\w-]|\.\w)", re.I)
_PUBLIC_MAIL = {"git@github.com", "git@gitlab.com", "git@bitbucket.org"}
_LOCALHOST = {"localhost.localdomain", "localhost.local"}

# ---- suggestions ----------------------------------------------------------

_FQDN = re.compile(r"(?<![\w.@/-])((?:" + _LABEL + r"\.)+[A-Za-z]{2,24})(?![\w-]|\.\w|\()")
_NAME = r"([A-Za-z][A-Za-z0-9-]{0,62}[A-Za-z0-9])"
_HOST_HINTS = [
    re.compile(r"^(?:<\d+>)?[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d " + _NAME + r"(?= )", re.M),
    re.compile(r"^(?:<\d+>)?(?:1 )?\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d) " + _NAME + r"(?= )", re.M),
    re.compile(r"^(?:\([\w.-]+\) )?\[?[\w.-]{1,64}@" + _NAME + r"(?=[: \]])", re.M),
    re.compile(r"\b(?:ssh|ping|scp|dig|host|nslookup) (?:-\S{1,40} ){0,8}(?:[\w.-]{1,64}@)?" + _NAME + r"(?=[:\s]|$)"),
    re.compile(r"\b(?:hostname|server|nodename|host)[\"']?\s*[:=]\s*[\"']?" + _NAME + r"(?![\w.])", re.I),
]
_USER_HINTS = [
    re.compile(r"/(?:home|Users)/([A-Za-z][\w.-]{0,62}\w)"),
    re.compile(r"\b(?:for|for user|for invalid user|opened for user|session of user) ([A-Za-z][\w.-]{0,62}\w)(?= from |\(uid| by |\.$)", re.M),
    re.compile(r"\b(?:user|username|login|ruser|acct)[\"']?[:=]\s*[\"']?([A-Za-z][\w.-]{0,62}\w)", re.I),
    re.compile(r"\b[A-Z][A-Z0-9_-]{1,30}\\([A-Za-z][\w.-]{0,62}\w)(?!\\)"),
    re.compile(r"(?<![\w.:/-])([A-Za-z][\w.-]{0,62}\w)@(?=[A-Za-z0-9])"),
]
_DIGITNAME = re.compile(r"(?<![\w./=%$@-])([A-Za-z][A-Za-z-]{2,40}\d[A-Za-z0-9-]{0,40})(?![\w.]{0,40}[/(=]|\.\w)")
_COMMON_USERS = set("""root admin administrator user users nobody daemon www-data apache nginx postgres
mysql git ubuntu debian rocky ec2-user vagrant ansible backup service system unknown invalid test guest
name username none null true false shared linuxbrew""".split())
_COMMON_HOSTS = set("""localhost server host hostname client name www mail none null true false kernel
systemd the and for with from to is not vm node example your last message -- all any unknown""".split())
# Plain words that are host names in many networks (www.corp.local). Learned
# from a text, they are replaced only in front of their domain: elsewhere they
# are ordinary words (www-data, /var/log/mail) and give nothing away.
_GENERIC = _COMMON_HOSTS | set("""web mail smtp imap pop pop3 mx ns dns ntp time ftp sftp vpn proxy
gateway gw router firewall fw api app apps db sql backup backups git wiki intranet portal login auth sso
ldap dc ad files file share print printer cloud cdn static assets media images docs help support status
monitor monitoring metrics logs log ci build repo registry mirror update updates autodiscover remote owa
exchange test dev stage staging prod demo admin dashboard home blog shop news mobile office vault""".split())
_TECH = re.compile(
    r"^(?:sha|md|utf|iso|ipv|rfc|cve|el|fc|deb|ubuntu|debian|rocky|rhel|centos|suse|sles|python|php|perl|java|"
    r"lib|x|amd|arm|aarch|i|eth|en[ospx]|ens|eno|enp|wlan|bond|br|veth|tun|tap|sd|nvme|vd|loop|dm|tty|pts|"
    r"http|tls|ssl|ssh|ssh-ed|http-|log|base|crc|aes|rsa|ed|ecdsa|id_|level|raid|ext|xfs|cpu|gpu|core|usb|pci|k|ns|"
    r"postgresql|mariadb|mysql|nginx|openssl|kernel|linux|version|step|line|error|code|exit|port|vlan|win|"
    r"windows|office|srv|user|grp|word|mail|dom|org|curl|glibc|gcc|apt|dnf|yum|utf-|iso-|sha-|debian-|p|v|u|s|t|l)"
    r"-?v?\d[\w.-]*$", re.I)
_FILE_EXT = set("""conf cfg config ini yml yaml json xml toml txt log md rst csv tsv html htm css js ts py pyc
sh bash zsh pl pm rb go rs c h cpp java class jar war php sls j2 jinja tmpl tpl service socket timer mount
target slice scope path repo list sources rpm deb apk gz xz bz2 zst zip tar tgz iso img qcow2 vmdk pem crt
cer key csr pub asc gpg sock pid lock db sqlite sql bak old orig rpmnew rpmsave swp tmp cache so ko exe dll
msi ps1 bat pdf doc docx xls xlsx ppt pptx png jpg jpeg gif svg ico env service-failed d el noarch
builtin posix community general rules local-hosts example test invalid arpa""".split())
_PUBLIC_DOMAINS = """github.com gitlab.com githubusercontent.com debian.org ubuntu.com canonical.com
redhat.com rockylinux.org fedoraproject.org centos.org opensuse.org suse.com kernel.org python.org pypi.org
pythonhosted.org npmjs.org docker.io docker.com quay.io k8s.io kubernetes.io microsoft.com windows.net
google.com googleapis.com gstatic.com amazonaws.com cloudflare.com letsencrypt.org mozilla.org apache.org
gnu.org freedesktop.org wikipedia.org stackoverflow.com openai.com anthropic.com claude.ai saltproject.io
ansible.com hashicorp.com elastic.co splunk.com grafana.com rancher.io ietf.org w3.org iana.org nist.gov
osv.dev openssh.com libssh.org ntp.org postgresql.org""".split()

MAX_SUGGESTIONS = 40


def _case(text, real, fake):
    """Give fake the look of text: upper, lower or mixed case, doubled hyphens
    (LVM). restore() reads the original spelling from it."""
    if "--" in text and "--" not in real:
        fake = fake.replace("-", "--")
    if text.isupper():
        return fake.upper()
    # own pseudonyms may have capitals: lower() keeps the way back unambiguous
    return fake.lower() if text.islower() else fake[:1].upper() + fake[1:]


def _uncase(text, real):
    """Reverse of _case for restore()."""
    if "--" in text:
        real = re.sub(r"(?<!-)-(?!-)", "--", real)
    if text.isupper():
        return real.upper()
    if text.islower():
        return real.lower()
    return real if real != real.lower() else real[:1].upper() + real[1:]


def _any_of(values):
    """Regex that matches one of the values, the longest first. Common
    beginnings are shared (a trie), so thousands of names stay fast. Hyphens
    may be doubled, as in device mapper names."""
    trie = {}
    for v in values:
        node = trie
        for ch in v:
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node):
        alts = []
        for ch in sorted(k for k in node if k):
            tail, sub = ch, node[ch]
            src = "--?" if ch == "-" else re.escape(ch)
            while len(sub) == 1 and "" not in sub:      # no branch: no recursion
                tail, sub = next(iter(sub.items()))
                src += "--?" if tail == "-" else re.escape(tail)
            alts.append(src + (build(sub) if len(sub) > 1 or "" not in sub else ""))
        body = alts[0] if len(alts) == 1 else "|".join(alts)
        return "(?:%s)%s" % (body, "?" if "" in node else "")

    return build(trie)


class _Spans:
    """Non-overlapping hits in a text. First come, first served."""

    def __init__(self, text):
        self.text = text
        self.taken = bytearray(len(text))
        self.items = []
        self.used = set()                               # ids of the stored rows that were applied

    def add(self, start, end, kind, new):
        if start >= end or any(self.taken[start:end]):
            return False
        self.taken[start:end] = b"\x01" * (end - start)
        self.items.append((start, end, kind, new))
        return True

    def free(self, start, end):
        return not any(self.taken[start:end])

    def segments(self):
        out, pos = [], 0
        for start, end, kind, new in sorted(self.items):
            if start > pos:
                out.append({"t": self.text[pos:start]})
            out.append({"t": new, "k": kind, "o": self.text[start:end]})
            pos = end
        if pos < len(self.text):
            out.append({"t": self.text[pos:]})
        return out


def _secrets(text, spans):
    for m in _PEM.finditer(text):
        cert = "PRIVATE" not in m.group(1)
        spans.add(m.start(), m.end(), "secret", REDACTED_CERT if cert else REDACTED)
    for m in _TOKENS.finditer(text):
        spans.add(m.start(), m.end(), "secret", REDACTED)
    for m in _PUBKEY.finditer(text):
        spans.add(m.start(), m.end(), "secret", REDACTED_KEY)
    for rx in [_URLCRED, _AUTH] + _OTHER:
        for m in rx.finditer(text):
            val = m.group("val")
            quoted = val[0] in "\"'" and len(val) > 1 and val[-1] == val[0]
            if not _TEMPLATE.match(val):
                spans.add(m.start("val") + quoted, m.end("val") - quoted, "secret", REDACTED)
    for m in _OPTION.finditer(text):
        val = m.group("val")
        if not _TEMPLATE.match(val) and val[0] not in "=:":
            spans.add(m.start("val"), m.end("val"), "secret", REDACTED)
    pos = 0
    while True:
        m = _ASSIGN.search(text, pos)
        if not m:
            break
        pos = m.end("key")
        key = m.group("key").strip(" \t:=>\"'")
        if key in ("PWD", "OLDPWD"):
            continue
        start, end, val = m.start("val"), m.end("val"), m.group("val")
        if val[0] in "\"'" and len(val) > 1 and val[-1] == val[0]:
            start, end = start + 1, end - 1
        else:
            line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
            if not re.match(r"^[ \t]*(?:-[ \t]+|export[ \t]+|set[ \t]+)?$", line):
                # in the middle of a line: only up to the next blank
                end = start + len(re.match(r"\S+", val).group().rstrip(",;)]}"))
            else:
                end = start + len(re.sub(r"[ \t]+#.*$", "", val).rstrip())
        if start >= end or _TEMPLATE.match(text[start:end]):
            continue
        if spans.free(start, end):
            spans.add(start, end, "secret", REDACTED)
        else:
            # a token inside the value was found before: cover the rest too
            for i in range(start, end):
                if not spans.taken[i]:
                    j = i
                    while j < end and not spans.taken[j]:
                        j += 1
                    spans.add(i, j, "secret", REDACTED)
        pos = max(pos, end)


def _known_domain(name, domains):
    """Longest known domain that name is or belongs to."""
    parts = name.split(".")
    for i in range(len(parts) - 1):
        d = ".".join(parts[i:])
        if d in domains:
            return d
    return None


def _learn_fqdn(store, name, domains):
    """Register the host and domain part of an internal name."""
    known = _known_domain(name, domains)
    if known == name:
        return
    first, _, rest = name.partition(".")
    if known is None and "." not in rest:
        # two labels: the name is the domain itself (corp.local)
        store.add("domain", name, "auto")
        domains.add(name)
        return
    if rest != known:
        store.add("domain", rest, "auto")
        domains.add(rest)
    # A plain word: generic ones (www, backup) are only replaced in front of
    # the domain, see _restricted()
    plain = len(first) < 2 or re.match(r"^[a-z]+$", first) is not None
    if not first.isdigit():
        store.add("host", first, "auto", fqdn_only=plain)


def _restricted(row):
    """Replaced only in front of a known domain: a generic or very short word
    that was learned from an FQDN in a text. Every other known name is
    replaced wherever it stands, so that it is neither left nor suggested."""
    return bool(row["fqdn_only"]) and (len(row["real"]) < 3 or row["real"].lower() in _GENERIC)


def learn_name(store, value, source):
    """Register a host name from a list: short name, FQDN or IP address."""
    value = value.strip().strip(".").lower()
    m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$", value)
    if m:
        return store.add("net", m.group(1), source)[1]
    if ":" in value:
        try:
            return store.add("ip6", str(ipaddress.ip_address(value)), source)[1]
        except ValueError:
            pass
    if "." in value:
        first, _, rest = value.partition(".")
        new = store.add("domain", rest, source)[1] if "." in rest else False
        if not new and "." not in rest:
            return store.add("domain", value, source)[1]
        return store.add("host", first, source)[1] or new
    return store.add("host", value, source)[1]


def _addresses(text, spans, store):
    domains = {r["real"] for r in store.rows() if r["kind"] == "domain"}
    # internal names first: they decide whether user@name is a mail address
    names = {m.group(1).lower() for m in _INTERNAL.finditer(text)}
    if domains:
        rx = re.compile(r"(?<![A-Za-z0-9.-])((?:" + _LABEL + r"\.){1,130}(?:" + _any_of(domains) + r"))(?![\w-]|\.\w)", re.I)
        names |= {m.group(1).lower() for m in rx.finditer(text)}
    for name in sorted(names - _LOCALHOST, key=lambda n: (n.count("."), n)):
        try:
            _learn_fqdn(store, name, domains)
        except StoreError:                              # not usable as a name: cut it out
            for m in re.finditer(r"(?<![A-Za-z0-9.-])" + re.escape(name), text, re.I):
                spans.add(m.start(), m.end(), "secret", REDACTED_NAME)

    for m in _EMAIL.finditer(text):
        addr, dom = m.group(0), m.group(1).lower()
        known = _known_domain(dom, domains)
        if addr.lower() in _PUBLIC_MAIL or (known and known != dom):
            continue                                    # user@host
        if spans.free(m.start(), m.end()):
            try:
                fake = _case(addr, addr.lower(), store.add("email", addr, "auto")[0])
                spans.add(m.start(), m.end(), "email", fake)
            except StoreError:
                spans.add(m.start(), m.end(), "secret", REDACTED_NAME)
    for m in _MAC.finditer(text):
        if m.group(0).replace(m.group("s"), "").lower() in ("0" * 12, "f" * 12):
            continue
        if spans.free(m.start(), m.end()):
            real = m.group(0).lower().replace("-", ":")
            fake = store.add("mac", real, "auto")[0]
            if m.group("s") == "-":
                fake = fake.replace(":", "-")
            spans.add(m.start(), m.end(), "mac",
                      fake.upper() if m.group(0).isupper() else fake)
    for m in _IP6.finditer(text):
        raw = m.group(0).rstrip(".")
        if raw.endswith(":") and not raw.endswith("::"):
            raw = raw[:-1]
        try:
            ip = ipaddress.IPv6Address(raw)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or raw.lower() in ("fe80::", "ff00::", "ff02::1", "ff02::2"):
            continue
        start, end = m.start(), m.start() + len(raw)
        if start and text[start - 1] == "-" and not raw.startswith(":"):
            # name-db1:fd00::12 - the first group belongs to the name
            try:
                ip = ipaddress.IPv6Address(raw.partition(":")[2])
                start += raw.index(":") + 1
            except ValueError:
                pass
        if spans.free(start, end):
            spans.add(start, end, "ip6", store.add("ip6", str(ip), "auto")[0])
    for m in _IP4.finditer(text):
        try:
            ip = ipaddress.IPv4Address(m.group(0))
        except ValueError:
            continue
        first = int(m.group(1).split(".")[0])
        if ip.is_loopback or first in (0, 255) or ip.is_multicast:
            continue
        if spans.free(m.start(), m.end()):
            # the last octet stays: addresses of a subnet remain neighbours
            spans.add(m.start(), m.end(), "net",
                      store.add("net", m.group(1), "auto")[0] + "." + m.group(2))


    for m in _IP4_DASH.finditer(text):                  # ip-10-20-30-11
        net = m.group(1).replace("-", ".")
        if all(int(x) < 256 for x in net.split(".")) and spans.free(m.start(), m.end()):
            fake = store.add("net", net, "auto")[0].replace(".", "-")
            spans.add(m.start(), m.end(), "net", fake + "-" + m.group(2))


def _known(text, spans, rows):
    # A hit that overlaps another one is dropped, but a name inside of it may
    # still be uncovered: repeat until nothing new is found.
    while _known_pass(text, spans, rows):
        pass


def _known_pass(text, spans, rows):
    by_key = {r["real"].lower(): r for r in rows}
    words, nets, orgs, short, fqdn, domains = [], [], [], [], [], []
    for r in rows:
        key = r["real"].lower()
        if r["kind"] in ("email", "mac", "ip6"):
            continue
        if r["kind"] == "domain":
            domains.append(key)
        if r["kind"] == "net":
            nets.append(key)
        elif r["kind"] == "org":
            (orgs if len(key) >= 4 else short).append(r["real"])
        elif _restricted(r):
            fqdn.append(key)
        else:
            words.append(key)

    hits = []

    def search(source, flags=re.I):
        rx, pos = re.compile(source, flags), 0
        while True:
            m = rx.search(text, pos)
            if not m:
                return
            if not spans.free(m.start(), m.end()):
                pos = m.start() + 1
                continue
            pos = m.end()
            raw = m.group(0).lower()
            row = by_key.get(raw) or by_key.get(raw.replace("--", "-"))
            if row:
                hits.append((m.start(), -m.end(), m.group(0), row))

    if words:
        search(r"(?<![^\W_])" + _any_of(words) + r"(?![^\W_])")
    if nets:
        search(r"(?<!\d)(?<!\d\.)" + _any_of(nets) + r"(?!\d)")
    if fqdn and domains:
        search(r"(?<![A-Za-z0-9.-])" + _any_of(fqdn) + r"(?=\." + _any_of(domains) + r"(?![\w-]))")
    if orgs:
        search(_any_of(o.lower() for o in orgs))
    if short:
        # short company names: whole words in any case, glued only as written
        search(r"(?<![^\W_])" + _any_of(o.lower() for o in short) + r"(?![^\W_])")
        search(r"(?<![^\W\d_])" + _any_of(short), 0)
    # the longest hit wins: a host name that contains the company name
    added = 0
    for start, neg_end, raw, row in sorted(hits, key=lambda h: (h[0] + h[1], h[0])):
        new = row["fake"] if row["kind"] == "net" else _case(raw, row["real"], row["fake"])
        if spans.add(start, -neg_end, row["kind"], new):
            added += 1
            if "id" in row:
                spans.used.add(row["id"])
    return added


def _suggest(text, spans, store):
    """Names that look internal but are not known: the user decides."""
    skip = store.ignored() | {r["real"].lower() for r in store.rows()}
    found = {}

    def offer(kind, start, end):
        value = text[start:end]
        key = value.lower()
        if key in skip or key in found or not spans.free(start, end):
            return
        found[key] = {"kind": kind, "value": value}

    for rx in _HOST_HINTS:
        for m in rx.finditer(text):
            if m.group(1).lower() not in _COMMON_HOSTS and not _TECH.match(m.group(1)):
                offer("host", m.start(1), m.end(1))
    for rx in _USER_HINTS:
        for m in rx.finditer(text):
            if m.group(1).lower() not in _COMMON_USERS:
                offer("user", m.start(1), m.end(1))
    for m in _FQDN.finditer(text):
        name = m.group(1).lower()
        if name.rsplit(".", 1)[1] in _FILE_EXT or "_" in name:
            continue
        if any(name == d or name.endswith("." + d) for d in _PUBLIC_DOMAINS):
            continue
        parts = name.split(".")
        dom = ".".join(parts[1:]) if len(parts) > 2 else name
        offer("domain", m.end(1) - len(dom), m.end(1))
    for m in _DIGITNAME.finditer(text):
        if not _TECH.match(m.group(1)):
            offer("host", m.start(1), m.end(1))
    return list(found.values())[:MAX_SUGGESTIONS]


_FAKES = re.compile(
    r"(?<![^\W_])(?:srv|user|grp|word)--?\d{3,9}(?!\d)"
    r"|(?<![^\W_])dom--?\d{2,9}\.example(?![^\W_])"
    r"|(?<![^\W_])mail--?\d{3,9}@mail\.example(?![^\W_])"
    r"|org\d{3,9}co"
    r"|(?<!\d)(?<!\d\.)(?:198\.1[89]|24\d\.\d{1,3})\.\d{1,3}(?!\d)"
    r"|(?<=\bip-)(?:198-1[89]|24\d-\d{1,3})-\d{1,3}(?!\d)"
    r"|(?<!\w)2001:db8::[0-9a-f]{1,4}(?![0-9a-f]|:[0-9a-f])"
    r"|(?<![\w:-])02(?P<s>[:-])ff(?P=s)00(?:(?P=s)[0-9a-f]{2}){3}(?!\w)", re.I)


def _find_fakes(text, rows):
    """Yield (match, row) for every pseudonym of the store in the text."""
    by_fake = {r["fake"].lower(): r for r in rows}
    found = []
    for m in _FAKES.finditer(text):
        raw = m.group(0).lower()
        for key in (raw, raw.replace("--", "-"), raw.replace("-", ":"), raw.replace("-", ".")):
            if key in by_fake:
                found.append((m, by_fake[key]))
                break
    # Pseudonyms chosen by the user: found like the real values they stand
    # for, a company name also inside of other words.
    own = [f for f in by_fake if not _FAKES.fullmatch(f)]
    words = [f for f in own if by_fake[f]["kind"] != "org"]
    orgs = [f for f in own if by_fake[f]["kind"] == "org"]
    sources = []
    if words:
        sources.append(r"(?<![^\W_])" + _any_of(words) + r"(?![^\W_])")
    if orgs:
        sources.append(_any_of(orgs))
    for source in sources:
        for m in re.finditer(source, text, re.I):
            raw = m.group(0).lower()
            row = by_fake.get(raw) or by_fake.get(raw.replace("--", "-"))
            if row:
                found.append((m, row))
    # where hits overlap, the longest one wins
    end = 0
    for m, row in sorted(found, key=lambda h: (h[0].start(), -h[0].end())):
        if m.start() >= end:
            end = m.end()
            yield m, row


def set_pseudonym(store, kind, value, fake):
    """Give value a pseudonym chosen by the user. Return (real, fake, old).

    The pseudonym must not contain a real name that SwapNym knows, the value
    itself included: it would reach the AI with the masked text."""
    if kind not in OWN_KINDS:
        raise StoreError("bad_kind", str(kind))
    value, fake = normalize(kind, value), normalize(kind, fake)
    spans = _Spans(fake)
    me = {"kind": kind, "real": value, "fake": fake, "fqdn_only": 0}
    _known(fake, spans, store.rows() + [me])
    if spans.items:
        start, end = sorted(spans.items)[0][:2]
        raise StoreError("fake_real", fake[start:end])
    return store.set_fake(kind, value, fake)


def mask(text, store):
    """Return {text, segments, counts, suggestions, collisions}."""
    spans = _Spans(text)
    # Pseudonyms that are already in the input would be restored to a value
    # they never stood for: report them.
    rows = store.rows()
    known = {r["real"].lower() for r in rows}
    collisions = sorted({m.group(0).lower() for m, _ in _find_fakes(text, rows)} - known)
    _secrets(text, spans)
    _addresses(text, spans, store)
    _known(text, spans, store.rows())
    store.touch(spans.used)                             # addresses: store.add did it
    segments = spans.segments()
    counts = {}
    for s in segments:
        if "k" in s:
            counts[s["k"]] = counts.get(s["k"], 0) + 1
    return {"text": "".join(s["t"] for s in segments), "segments": segments, "counts": counts,
            "suggestions": _suggest(text, spans, store), "collisions": collisions[:20]}


def restore(text, store):
    """Return {text, segments, count, redacted}."""
    spans = _Spans(text)
    for m, row in _find_fakes(text, store.rows()):
        raw = m.group(0)
        if row["kind"] == "mac":
            new = row["real"].replace(":", "-") if "-" in raw else row["real"]
            new = new.upper() if raw.isupper() else new
        elif row["kind"] in ("net", "ip6"):
            new = row["real"].replace(".", "-") if "-" in raw else row["real"]
        else:
            new = _uncase(raw, row["real"])
        if spans.add(m.start(), m.end(), row["kind"], new):
            spans.used.add(row["id"])
    store.touch(spans.used)
    segments = spans.segments()
    return {"text": "".join(s["t"] for s in segments), "segments": segments,
            "count": len(spans.items), "redacted": text.count("[REDACTED-")}
