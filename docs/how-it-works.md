# How SwapNym finds names

SwapNym works with rules and lists only: no machine learning model, no
network access. The same text and the same stored names always give the same
result, and every decision can be traced back to a rule in
[sn_engine.py](../swapnym/sn_engine.py).

The protection does not depend on keeping this secret. Pseudonyms are
numbered in the order SwapNym meets the names (`srv-001`, `srv-002`, ...);
they are not derived from the real values. Knowing the rules does not tell
anyone that `srv-003` is `graz-db1`; only the file with your names does (see
[Where the names are stored](../README.md#where-the-names-are-stored)).

All names on this page are invented.

## Four steps, one pass

`mask()` runs four steps in a fixed order. Each step claims the places in the
text it wants to replace. A place that an earlier step has claimed is taken:
later steps leave it alone. Only at the end is the text put together, in one
pass, so nothing is ever replaced twice. The order is the priority:

| Step | What | Result |
|---|---|---|
| 1 | Secrets | removed for good, never stored |
| 2 | Addresses and internal names | get a pseudonym and are stored |
| 3 | Every name SwapNym knows | replaced |
| 4 | Names that look internal but are unknown | shown under **Please check** |

## 1. Secrets

Secrets come first, so that a password that happens to contain a host name is
removed as a whole instead of being half replaced. They become
`[REDACTED-SECRET]` (`-CERTIFICATE`, `-PUBLIC-KEY`) and cannot be restored;
SwapNym never stores them.

Found by their shape:

- PEM blocks: certificates and private keys
- SSH public keys (`AAAAB3...`, `AAAAC3...`)
- Known token formats: AWS (`AKIA...`), GitHub (`ghp_...`, `github_pat_...`),
  GitLab (`glpat-...`), Slack (`xox...`), `sk-...`, Vault (`hvs....`), JSON web
  tokens (`eyJ...`), password hashes (`$6$...`, `$2b$...`)

Found by their context, a key word such as `password`, `passwd`, `secret`,
`token`, `api_key`, `psk` or `community` and what follows it:

| Input | Output |
|---|---|
| `export API_KEY=abc123def456` | `export API_KEY=[REDACTED-SECRET]` |
| `https://deploy:S3cret@git.corp.acme.example/` | `https://deploy:[REDACTED-SECRET]@srv-003.dom-01.example/` |
| `Authorization: Bearer abcdefgh...` | `Authorization: Bearer [REDACTED-SECRET]` |

Also `curl -u name:password`, `sshpass -p`, `<password>...</password>`,
`IDENTIFIED BY '...'` and `password x7Kq9...` (only with letters and digits,
so that ordinary words stay).

How far a value goes: in quotes, up to the closing quote. At the start of a
line (`password: ...`, `export ...`, `- ...`), the rest of the line without a
trailing comment. In the middle of a line, up to the next blank.

Left alone: placeholders such as `{{ vault_db_password }}`, `${DB_PASS}`,
`$(cat file)` and `!vault`, and `PWD=` (a directory, not a password).

## 2. Addresses and internal names

These are recognized without any list. A new value gets the next pseudonym
and is stored with the source *learned*.

| Kind | Example | Pseudonym | Left alone |
|---|---|---|---|
| IPv4 | `10.20.31.21` | `198.18.1.21` | loopback, multicast, `0.x`, `255.x` |
| IPv6 | `fd00::12` | `2001:db8::1` | `::1`, `::`, `fe80::`, `ff02::1` |
| MAC | `52:54:00:ab:cd:ef` | `02:ff:00:00:00:01` | all zeros, broadcast |
| E-mail | `ops@acme.example` | `mail-001@mail.example` | `git@github.com` and the like |

- **IPv4** is stored per /24 network and keeps the last octet, so hosts of a
  network stay neighbours (`10.20.31.1` becomes `198.18.1.1`). The AWS
  spelling `ip-10-20-31-7` is understood too.
- **Internal host names** are names on `.local`, `.internal`, `.intern`,
  `.intranet`, `.lan`, `.corp`, `.localdomain`, `.home.arpa` or on a domain
  SwapNym already knows. From `graz-db1.corp.acme.example` it learns the
  domain `corp.acme.example` and the host `graz-db1`. A name with two parts
  (`corp.local`) is the domain itself.
- **Generic words** such as `www`, `mail`, `backup` and names shorter than
  three characters, learned this way, are replaced only in front of their
  domain: `www.corp.local` becomes `srv-004.dom-02.example`, but `www-data`
  stays. A name you add yourself is replaced everywhere.
- An e-mail address whose part after the `@` is a host in a known domain
  (`root@graz-db1.corp.acme.example`) is treated as user and host instead.

Step 2 only learns internal host names; step 3 replaces them.

## 3. Every name SwapNym knows

Known are all stored names: the imported inventory, names added under
**Rules**, own pseudonyms and everything learned in step 2.

SwapNym builds one regular expression from all of them, as a tree of shared
beginnings, so that thousands of names are still searched quickly.

- **Host, domain, user, group, other:** only where no letter or digit is
  directly next to them. Hyphens, dots, underscores and slashes count as
  separators: `graz-db1_backup` becomes `srv-002_backup`.
- **Doubled hyphens** as in device mapper names are found:
  `/dev/mapper/graz--db1--vg` becomes `/dev/mapper/srv--002--vg`.
- **Company names** of four or more characters are found inside other words too:
  `AcmeRootCA.pem` becomes `Org001coRootCA.pem`. Shorter ones only as a
  whole word or, written exactly as stored, at the start of a word (`ACX` in
  `ACXRootCA.pem`, not in `xacx`).
- **Networks:** the first three octets of a stored /24 network.
- **Overlaps:** the longest hit wins, for example a host name that contains
  the company name. The search is repeated until nothing new turns up.
- **Case** is kept: `GRAZ-DB1` becomes `SRV-002`, `graz-db1` becomes
  `srv-002`. Restoring gives back the same spelling.

## 4. Suggestions

What looks like an internal name but is unknown is not replaced. It is listed
under **Please check**, with a guessed kind; you replace or ignore it, and
SwapNym remembers your choice. At most 40 are shown.

- **Host names** in typical places: the host field of a syslog line
  (`Dec 25 09:14:05 linz-backup7 sshd[1]: ...`), a shell prompt
  (`[root@linz-backup7 ~]#`), after `ssh`, `scp`, `ping`, `dig`, `host`,
  `nslookup`, and after `hostname=`, `server:`
- **User names:** `/home/j.huber`, `for j.huber from`, `user=j.huber`,
  `CORP\j.huber`, `j.huber@linz-backup7`
- **Domains** that are neither internal nor known, except file names
  (`app.conf`) and a list of public domains (`github.com`, `debian.org`, ...)
- **Names with a digit** such as `web01`, except technical words such as
  `sha256`, `eth0`, `el9` or `python3`

Common words (`root`, `admin`, `localhost`, ...) and names you ignored are
never suggested.

An unknown name without a digit in ordinary text (`bigben`) is noticed only
in the places above. This is why importing the inventory matters, and why
the masked text should be read before it is sent.

## Pseudonyms

| Kind | Pseudonym | Why this shape |
|---|---|---|
| Host | `srv-001` | |
| Domain | `dom-01.example` | `.example` is reserved (RFC 2606) |
| Company | `org001co` | |
| User, group, other | `user-001`, `grp-001`, `word-001` | |
| IPv4 network | `198.18.1` | 198.18.0.0/15 is reserved for benchmarks (RFC 2544), then 240.0.0.0/4 |
| IPv6 | `2001:db8::1` | reserved for documentation (RFC 3849) |
| MAC | `02:ff:00:00:00:01` | locally administered address |
| E-mail | `mail-001@mail.example` | |

Numbers are never given out twice, not even after an entry is deleted, so a
pseudonym in an old text cannot later stand for a different value. An own
pseudonym must not look like one of these shapes and must not contain a real
name SwapNym knows.

## The way back

`restore()` looks for the shapes in the table above and for your own
pseudonyms, looks each hit up in the stored names and writes the real value
back in the same spelling: `SRV-002` becomes `GRAZ-DB1`, `srv--002--vg`
becomes `graz--db1--vg`. Because the automatic pseudonyms lie in reserved
ranges, they do not clash with real addresses.

Before masking, SwapNym warns if the input already contains pseudonyms: they
would be turned into real values on the way back.

## What SwapNym stores

For every name: the real value, the pseudonym, the kind, where it came from
(learned, imported, by hand) and the day it was added and last used, not the
time. Pasted texts and secrets are never stored.
