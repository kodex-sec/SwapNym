#!/usr/bin/env bash
# Install or update SwapNym on this server, from a clone of the repository:
#
#   sudo ./scripts/install.sh swapnym.corp.example   first time: also nginx, certificate, firewall
#   git pull && sudo ./scripts/install.sh            update the program
#
# For Linux with systemd: RHEL, Rocky, Alma, Fedora (dnf), Debian, Ubuntu (apt).
# The program is copied to /opt/swapnym and runs as the system user swapnym;
# the names stay in /var/lib/swapnym and are never touched. Every user signs
# in on the page with name and password. The service and the nginx site are
# exactly the files in examples/. SELinux and firewalld or ufw are set up
# where they are in use. Other systems: see "By hand" in the README.
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
APP=/opt/swapnym
UNIT=/etc/systemd/system/swapnym.service
VHOST=/etc/nginx/conf.d/swapnym.conf
PORT=8790
# certificate and key where the system keeps them: Red Hat family, else Debian family
if [ -d /etc/pki/tls ]; then CERT=/etc/pki/tls/certs/swapnym.crt KEY=/etc/pki/tls/private/swapnym.key; else CERT=/etc/ssl/certs/swapnym.crt KEY=/etc/ssl/private/swapnym.key; fi

case "${1:-}" in -*) sed -n '2,13s/^# \{0,1\}//p' "$0"; exit 0 ;; esac
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo $0 $*" >&2; exit 1; }
[ -f "$SRC/swapnym/swapnym.py" ] && [ -f "$SRC/examples/swapnym.service" ] || {
  echo "Start it from a copy of SwapNym (git clone)" >&2; exit 1; }
if [ "$SRC" -ef "$APP" ]; then
  echo "The copy must not be $APP itself: clone it somewhere else, install.sh copies it here" >&2; exit 1
fi
command -v systemctl >/dev/null || { echo "This installer needs systemd; see \"By hand\" in the README" >&2; exit 1; }

if [ -n "${1:-}" ]; then
  MODE=setup NAME=$1
  [[ "$NAME" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Not a server name: $NAME" >&2; exit 2; }
else
  MODE=update
  [ -f "$UNIT" ] || { echo "SwapNym is not set up here yet: sudo $0 NAME-OF-THIS-SERVER" >&2; exit 2; }
  NAME=$(sed -n 's|.*--url https://\([A-Za-z0-9.-]*\).*|\1|p' "$UNIT")
  [ -n "$NAME" ] || { echo "No server name in $UNIT: sudo $0 NAME-OF-THIS-SERVER" >&2; exit 1; }
fi

if [ "$MODE" = setup ]; then
  if command -v ss >/dev/null; then
    LISTENER=$(ss -Hltnp 'sport = :443')
    if [ -n "$LISTENER" ] && [[ "$LISTENER" != *'"nginx"'* ]]; then
      printf 'Port 443 is already in use by another program:\n%s\n' "$LISTENER" >&2; exit 1
    fi
  fi
  # only what is missing, with the package manager of the system
  MISSING=()
  for c in nginx openssl python3; do command -v "$c" >/dev/null || MISSING+=("$c"); done
  if [ ${#MISSING[@]} -gt 0 ]; then
    if command -v dnf >/dev/null; then
      dnf -y install "${MISSING[@]}"
    elif command -v apt-get >/dev/null; then
      apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${MISSING[@]}"
    else
      echo "Please install ${MISSING[*]} first, then start install.sh again" >&2; exit 1
    fi
  fi
  id swapnym >/dev/null 2>&1 || useradd --system --home-dir /var/lib/swapnym --no-create-home \
    --shell "$(command -v nologin || echo /sbin/nologin)" swapnym
fi
# the service starts /usr/bin/python3 (RHEL 8, for example, has 3.6 there)
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null || {
  echo "SwapNym needs Python 3.8 or newer as /usr/bin/python3" >&2; exit 1; }

# --- program: replaced as a whole, the names live in /var/lib/swapnym
rm -rf "$APP.new"
mkdir -p "$APP.new"
cp -R "$SRC/swapnym" "$SRC/demo" "$SRC/examples" "$SRC/LICENSE" "$SRC/README.md" "$APP.new/"
find "$APP.new" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$APP.new"
chmod -R u=rwX,go=rX "$APP.new"
rm -rf "$APP"
mv "$APP.new" "$APP"
restorecon -R "$APP" 2>/dev/null || true

# --- service: written on every run, so that an update brings new options too.
# Exactly examples/swapnym.service, with the name of this server.
sed "s/swapnym\.example\.lan/$NAME/g" "$APP/examples/swapnym.service" > "$UNIT"
restorecon "$UNIT" 2>/dev/null || true
rm -f /var/lib/swapnym/token                    # from the time before --users
systemctl daemon-reload

if [ "$MODE" = setup ]; then
  if [ ! -f "$CERT" ]; then
    mkdir -p "$(dirname "$CERT")"
    [ -d "$(dirname "$KEY")" ] || install -d -m 700 "$(dirname "$KEY")"     # keys: root only
    (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 397 -keyout "$KEY" -out "$CERT" \
      -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME" -addext "extendedKeyUsage=serverAuth" 2>/dev/null)
    chmod 644 "$CERT"
    echo "Created a self-signed certificate for $NAME: $CERT"
  fi
  # exactly examples/nginx.conf, with the name of this server and its certificate places
  sed -e "s/swapnym\.example\.lan/$NAME/g" -e "s|/etc/pki/tls/certs/swapnym\.crt|$CERT|g" \
      -e "s|/etc/pki/tls/private/swapnym\.key|$KEY|g" "$APP/examples/nginx.conf" > "$VHOST"
  restorecon "$CERT" "$KEY" "$VHOST" 2>/dev/null || true
  # SELinux only where it is on
  if command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then
    setsebool -P httpd_can_network_connect on
  fi
  nginx -t
  # the firewall that is in use; without one, port 443 is open anyway
  if systemctl is-active --quiet firewalld; then
    firewall-cmd --quiet --permanent --add-service=https
    firewall-cmd --quiet --add-service=https
    echo "Opened https in firewalld"
  elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow 443/tcp >/dev/null
    echo "Opened 443/tcp in ufw"
  else
    echo "No firewalld or ufw in use here: if another firewall is in front, open port 443 there"
  fi
  systemctl enable --quiet swapnym nginx
  systemctl restart nginx
fi

systemctl restart swapnym
# with Python (always there) instead of curl, and past any proxy settings
up=
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 0.5
  if python3 -c 'import sys, urllib.request as u
u.build_opener(u.ProxyHandler({})).open("http://127.0.0.1:%s/" % sys.argv[1], timeout=2)' "$PORT" 2>/dev/null; then
    up=1; break
  fi
done
if [ -z "$up" ]; then
  echo "SwapNym did not start:" >&2
  journalctl -u swapnym -n 20 --no-pager >&2; exit 1
fi
echo "SwapNym $(python3 "$APP/swapnym/swapnym.py" --version) is running"
echo "Open https://$NAME/ - every user signs in there or creates an account"
