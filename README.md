# SwapNym

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Swap real names for pseudonyms before a log or config goes to an AI, and put
them back into the answer.**

1. Paste a text. Host names, domains, users, addresses and your company name
   are replaced, passwords and keys are cut out.
2. Copy the result into the AI chat.
3. Paste the answer back. `srv-003` is `graz-db1` again.

The same value always gets the same pseudonym, today and next month.
Everything stays on your machine: no cloud service, no telemetry, no
third-party packages.

![A log on the left, the masked text on the right with a coloured mark on every pseudonym; below, a summary per kind and two names SwapNym does not know and asks about](docs/mask.png)

![An answer with pseudonyms on the left, the same answer with the real names on the right](docs/restore.png)

## Installation

SwapNym runs on your own computer, just for you, or on a server, where
several people sign in. Either way it is one small program for Python 3.8 or
newer and needs no other packages, but Python itself has to be there:

| System | Python |
|---|---|
| Windows | Not included: install **Python** from the Microsoft Store (by the Python Software Foundation; typing `python` in a terminal opens the page) or from [python.org](https://www.python.org/downloads/) |
| macOS | Comes with the command line tools; if they are missing, macOS offers to install them the first time `python3` is called |
| Linux | Usually installed; otherwise `sudo apt install python3` or `sudo dnf install python3` |

Get SwapNym with git:

```bash
git clone https://github.com/kodex-sec/SwapNym.git
cd SwapNym
```

or without git: on GitHub **Code → Download ZIP**, then unpack the file (the
folder is called `SwapNym-main`).

## On your computer

In the SwapNym folder, on macOS and Linux:

```bash
python3 swapnym/swapnym.py --demo     # invented names, nothing is saved
python3 swapnym/swapnym.py            # your own names
```

On Windows, in a command prompt or PowerShell (if `py` is not found, type
`python` instead):

```powershell
py swapnym\swapnym.py --demo
py swapnym\swapnym.py
```

The page opens in the browser. There is no sign-in on your own computer: the
address contains a key (token) that is new at every start, so other users of the
computer cannot open the page. If the browser was closed, open the address
shown in the terminal again. Stop SwapNym with Ctrl+C.

## On a server

Several people can share one SwapNym: every user signs in with a name and a
password and has names and pseudonyms of their own. On a Linux server with
systemd (RHEL, Rocky, Alma, Fedora, Debian, Ubuntu), clone it on the server
and run the installer:

```bash
git clone https://github.com/kodex-sec/SwapNym.git
cd SwapNym
sudo ./scripts/install.sh swapnym.corp.example    # first time: the name the users open
git pull && sudo ./scripts/install.sh             # update
```

The name is the address the users type in the browser, for example an alias
in DNS such as `swapnym.corp.example`; it does not have to be the name of the
server. SwapNym answers only to exactly this name: another name or the IP
address gets a short page that names the right address (a protection against
DNS rebinding). To change the name later, run `install.sh` again with the new
name; a self-signed certificate for the old one is replaced.

`install.sh` copies the program to `/opt/swapnym` and sets up the service.
SwapNym itself listens on 127.0.0.1 only; systemd blocks all its connections
to other machines. A web server on the same machine serves it with https. The
first time, `install.sh` asks whether that should be nginx, then shows what it
will do, points out a certificate or an earlier setup for another name, and
asks again before it changes anything.

- **With nginx** it installs nginx with dnf or apt if it is missing and creates
  a self-signed certificate (in `/etc/pki/tls` or, on Debian and Ubuntu, in
  `/etc/ssl`). Where SELinux is on, it allows nginx to connect to the service;
  where firewalld or ufw is in use, it opens https. Without a firewall it only
  reminds you of port 443. To use your own certificate, replace `swapnym.crt`
  and `swapnym.key` there.
- **Without nginx** (the answer *n*, or `--no-nginx` when no one is at the
  terminal) it sets up only the program and the service and touches neither a
  web server nor a certificate nor the firewall. Your own web server goes in
  front, see [Behind Apache](#behind-apache) and [By hand](#by-hand-on-any-linux-with-systemd).
  If another program, Apache for example, uses port 80 or 443, this is the
  only choice.

Then open `https://swapnym.corp.example/` and create the first account.

### Accounts

A new user creates the account on the start page; nobody sees the names of
the others. Under **Settings → Account** every user can delete their own
account (the password is asked again). Deleting removes the password, the
sessions and all names of the account for good: the names are overwritten in
the file before it is deleted, and an account number is never given out
twice. Passwords are stored as salted PBKDF2 hashes; the password only opens
the door, the names are not encrypted with it.

The administrator manages the accounts on the server with the same program:

```bash
SN="sudo -u swapnym env SWAPNYM_DB=/var/lib/swapnym/swapnym.db python3 /opt/swapnym/swapnym/swapnym.py"
$SN user                    # list the accounts
$SN user anna               # new password (creates the account), the names are kept
$SN user anna --delete      # delete the account with all its names
sudo systemctl restart swapnym   # after deleting: the service lets go of the file
```

Files on the server: `/var/lib/swapnym/accounts.db` (users) and
`/var/lib/swapnym/users/<id>.db` (names of one user). On your own computer
nothing changes: there the address with the token opens the page.

### By hand, on any Linux with systemd

`install.sh` installs exactly two of the files in [examples/](examples): the
systemd service and the nginx site. To set it up yourself, for example with
your own nginx configuration, Python 3.8 or newer and nginx are all you need.
In the clone, replace `swapnym.corp.example` by the name the users open:

```bash
# program and user
sudo mkdir -p /opt/swapnym
sudo cp -R swapnym demo examples README.md LICENSE /opt/swapnym/
sudo useradd --system --home-dir /var/lib/swapnym --no-create-home --shell /sbin/nologin swapnym

# service: listens on 127.0.0.1:8790, names in /var/lib/swapnym
sudo cp examples/swapnym.service /etc/systemd/system/
sudo sed -i 's/swapnym.example.lan/swapnym.corp.example/' /etc/systemd/system/swapnym.service
sudo systemctl daemon-reload && sudo systemctl enable --now swapnym

# nginx in front, with https (certificate and key: see the file)
sudo cp examples/nginx.conf /etc/nginx/conf.d/swapnym.conf
sudo sed -i 's/swapnym.example.lan/swapnym.corp.example/' /etc/nginx/conf.d/swapnym.conf
sudo setsebool -P httpd_can_network_connect on     # only with SELinux
sudo nginx -t && sudo systemctl reload nginx
```

On Debian and Ubuntu the sites are usually in `/etc/nginx/sites-available`
and the certificates in `/etc/ssl`; the file says where to change that. A
different proxy works as well, as long as it passes on the host name
unchanged and sends nothing but `https://` to the users.

### Behind Apache

If Apache already serves other sites on the server, set up SwapNym without
nginx and put [examples/apache.conf](examples/apache.conf) in front
(certificate and key: as for nginx):

```bash
sudo ./scripts/install.sh swapnym.corp.example --no-nginx

# RHEL, Rocky, Alma
sudo dnf install mod_ssl
sudo cp examples/apache.conf /etc/httpd/conf.d/swapnym.conf
sudo sed -i 's/swapnym.example.lan/swapnym.corp.example/' /etc/httpd/conf.d/swapnym.conf
sudo setsebool -P httpd_can_network_connect on     # only with SELinux
sudo apachectl configtest && sudo systemctl reload httpd

# Debian, Ubuntu: certificates in /etc/ssl, see the file
sudo a2enmod ssl proxy proxy_http
sudo cp examples/apache.conf /etc/apache2/sites-available/swapnym.conf
sudo sed -i 's/swapnym.example.lan/swapnym.corp.example/' /etc/apache2/sites-available/swapnym.conf
sudo a2ensite swapnym
sudo apachectl configtest && sudo systemctl reload apache2
```

## Using SwapNym

Under **Rules**, first import your inventory and add your company name.
SwapNym replaces known names reliably; everything else it has to guess. Then
paste a text under **Mask**, read the result and copy it; paste the answer
under **Restore**. Pasting masks or restores at once; after you change the
text, click the button in the middle or press Ctrl+Enter (⌘+Enter on a Mac).
The button with the two boxes, also in the middle, puts the fields one below
the other, each as wide as the window, which helps with long lines; a narrow
window always shows them that way. The sun or moon at the top switches between
a light and a dark page; until you choose, it follows the setting of your
system. SwapNym remembers both choices in the browser.

To choose a pseudonym yourself, double-click a name in the original text, for
example `srv1`, or select it with the mouse (`intern.acme.example`), and enter
`web-a`. It is stored and restored like the others.
It must not contain a real name SwapNym knows nor look like an automatic one
(`srv-007`). Choose one that does not otherwise appear in your texts: on the way
back, every `web-a` becomes `srv1`.

![The dialog for an own pseudonym: real value linz-backup7, pseudonym backup-a, kind Host](docs/pseudonym.png)

Under **Rules** you see every name with its pseudonym, where it came from
(learned from a text, imported, by hand) and when it was last used: the last
day it was replaced in a text, restored, or imported again. Search for a
value, choose a kind or **Not used for** 30 days to a year, tick the entries
and delete them together: the box in the header ticks all entries shown,
Shift-click ticks a range. A deleted name is no longer replaced unless
SwapNym recognizes it again by itself, then with a new pseudonym; texts with
the old one can no longer be restored.

![Rules: the entries not used for 90 days, oldest first, all four ticked, Delete in the bar above](docs/rules.png)

### Command line

Importing, masking and restoring also work without the browser:

```bash
ansible-inventory -i hosts.yml --list | python3 swapnym/swapnym.py import
python3 swapnym/swapnym.py mask < app.log > for-the-ai.txt
python3 swapnym/swapnym.py restore < answer.txt
```

`mask` prints names that you should check to stderr.

## What is replaced

| Kind | Example | Becomes | Found by |
|---|---|---|---|
| Host | `graz-db1`, `GRAZ-DB1`, `/dev/mapper/graz--db1--vg` | `srv-003` | inventory, list, internal domains |
| Domain | `corp.acme.example` | `dom-01.example` | inventory, list, `.local`, `.lan`, `.internal`, ... |
| Company | `AcmeRootCA.pem` | `Org001coRootCA.pem` | list, also inside other words |
| User, group, other | `j.huber` | `user-001` | list, `ansible_user` |
| IPv4 | `10.20.31.21` | `198.18.2.21` | automatic |
| IPv6, MAC, e-mail | `ops@acme.example` | `mail-001@mail.example` | automatic |
| Password, token, key | `password=...` | `[REDACTED-SECRET]` | automatic, **cannot be restored** |

IPv4 addresses keep the last octet, so hosts of a /24 network stay neighbours
and the AI can still reason about gateways and ranges.

Names that look internal but are unknown are listed under **Please check**.
One click replaces or ignores them, and SwapNym remembers it.

How SwapNym finds the values, rule by rule: [docs/how-it-works.md](docs/how-it-works.md).

## Limits

This is pseudonymization, not anonymization, and it is no guarantee.
**Read the masked text before you send it.**

- An unknown name without a digit (`bigben`) is only noticed in typical
  places such as a syslog header or a shell prompt.
- Generic host names such as `www`, `mail` or `backup`, learned from a text,
  are replaced only in front of their domain (`www.corp.local`), not in
  `www-data`. A name you add yourself is replaced everywhere.
- Passwords are found by their context (`password=`, URLs, some command line
  options, known token formats). A password alone on a line is not
  recognized. Encoded data (Base64) is not looked into.
- The structure of a text can give something away even without names.
- Networks larger than /24 and IPv6 subnets do not keep their structure.
- Mixed upper and lower case inside a host name is not kept.
- Whether a masked text may go to an AI is decided by the rules of your
  company, not by this program.

## Where the names are stored

One SQLite file, readable only by you and not encrypted. Keep it on an
encrypted disk.

| System | File |
|---|---|
| macOS | `~/Library/Application Support/SwapNym/swapnym.db` |
| Linux | `~/.local/share/swapnym/swapnym.db` |
| Windows | `%APPDATA%\SwapNym\swapnym.db` |

`--db FILE` or `SWAPNYM_DB` choose another one; a place inside a git
repository is refused. Pasted texts and recognized secrets are never stored.
For every name the file keeps the day it was added and last used, not the
time: it does not tell when exactly a text was masked.

## Tests

The tests check that SwapNym finds and replaces what it should, finds its way
back, and keeps others out. Run them in the clone, in the folder with
`README.md` and `test/` (the installed copy in `/opt/swapnym` has no tests):

```bash
python3 -m unittest discover -s test        # -v lists every test by name
```

They take about 15 seconds and use only invented names, in memory or in
temporary folders: your stored names are never read or changed, and nothing
goes to the network. The web tests start SwapNym on 127.0.0.1 with a free
port.

Every dot is a passed test. At the end it says how many ran, and the last
line must be `OK`:

```
Ran 85 tests in 15.3s

OK
```

`F` (wrong result) or `E` (error) instead of a dot marks a failed test; its
name and what went wrong are printed above the summary, ending with
`FAILED (failures=1)`. Do not rely on that part of SwapNym, and please report
it with the output.

| Group | What it checks |
|---|---|
| **test_sn_engine.py** | |
| Names | The same value always gets the same pseudonym. The longest name wins, word borders hold, upper case, `_` and LVM names (`graz--db1--vg`) are found, a company name also inside other words. Pseudonyms already in the input are reported, numbers are never given out twice. |
| OwnPseudonyms | Own pseudonyms are stored and restored; refused when taken, when they look automatic or contain a real name. |
| Addresses | IPv4 keeps the /24 network and the last octet, also in cloud names (`ip-10-20-30-11`). IPv6, MAC and e-mail. Harmless values such as `127.0.0.1`, `255.255.255.0` or kernel versions stay. |
| Secrets | Passwords, tokens, keys and certificates in many notations are removed and never stored. No false alarm on `Failed password for root` or `{{ vault_pw }}`. |
| Suggestions | Unknown internal names are offered, technical words (`sha256`, `eth0`) are not, ignored names stay quiet. |
| Inventory | Import from Ansible YAML, INI, JSON and plain lists, also twice. |
| RoundTrip | 5000 random texts: masking and restoring gives back exactly the original. |
| LastUse | Masking, restoring and importing set the day of last use; files of older versions are taken over. |
| Files | The file is readable only by you, deleted names are really gone from it, the command line works, a place inside a git repository is refused. |
| **test_sn_web.py** | |
| Web, BehindProxy | Listens on 127.0.0.1 only. Without the token, from other web pages or with a wrong host name, access is refused; the browser is told which address works. The API works, also behind an https proxy. |
| Users | Sign-in and own names per user. Wrong or weak input is refused; after five wrong passwords even the right one has to wait. New password by the administrator, deleting an account removes everything, account numbers are never reused. |
| Examples | The nginx, Apache and systemd examples fit together, and `install.sh` installs exactly them. |
| NoOutsideContact | The program contains no code that connects to other machines, and the page loads nothing from the internet. The page knows the size limit of the server. |
| Look | Light or dark and the layout chosen with the buttons are set before the page is drawn. The dark colours and the layout one below the other are written twice (from the system or a narrow window, and as chosen) and must be the same. |

## License

[MIT](LICENSE)
