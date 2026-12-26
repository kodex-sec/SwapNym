#!/usr/bin/env bash
# Install or update SwapNym on this server, from a clone of the repository:
#
#   sudo ./scripts/install.sh swapnym.corp.example              first time, nginx in front
#   sudo ./scripts/install.sh swapnym.corp.example --no-nginx   first time, own web server in front
#   git pull && sudo ./scripts/install.sh                       update the program
#
# The name is the address the users open in the browser; SwapNym refuses every
# other name. At a terminal, the first setup asks whether nginx should be
# installed and set up (https, certificate, firewall), shows what will happen
# and asks again before it changes anything. Without nginx it sets up only the
# program and the service, and your own web server goes in front. If another
# program, such as Apache, uses port 80 or 443, nginx is not set up.
#
# For Linux with systemd: RHEL, Rocky, Alma, Fedora (dnf), Debian, Ubuntu (apt).
# The program is copied to /opt/swapnym and runs as the system user swapnym;
# the names stay in /var/lib/swapnym and are never touched. Every user signs
# in on the page with name and password. The service and the nginx site are
# exactly the files in examples/. SELinux and firewalld or ufw are set up
# where they are in use. Other systems, or behind Apache: see the README.
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
APP=/opt/swapnym
UNIT=/etc/systemd/system/swapnym.service
VHOST=/etc/nginx/conf.d/swapnym.conf
PORT=8790
# certificate and key where the system keeps them: Red Hat family, else Debian family
if [ -d /etc/pki/tls ]; then CERT=/etc/pki/tls/certs/swapnym.crt KEY=/etc/pki/tls/private/swapnym.key; else CERT=/etc/ssl/certs/swapnym.crt KEY=/etc/ssl/private/swapnym.key; fi

usage() { sed -n '2,/^set -e/{/^#/s/^# \{0,1\}//p;}' "$0"; }
NAME="" NGINX=ask
for a in "$@"; do
  case "$a" in
    --no-nginx) NGINX=no ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; exit 2 ;;
    *) [ -z "$NAME" ] || { echo "Only one name, please: $NAME or $a" >&2; exit 2; }
       NAME=$a ;;
  esac
done

[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo $0 $*" >&2; exit 1; }
[ -f "$SRC/swapnym/swapnym.py" ] && [ -f "$SRC/examples/swapnym.service" ] || {
  echo "Start it from a copy of SwapNym (git clone)" >&2; exit 1; }
if [ "$SRC" -ef "$APP" ]; then
  echo "The copy must not be $APP itself: clone it somewhere else, install.sh copies it here" >&2; exit 1
fi
command -v systemctl >/dev/null || { echo "This installer needs systemd; see \"By hand\" in the README" >&2; exit 1; }

if [ -n "$NAME" ]; then
  MODE=setup
  [[ "$NAME" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Not a server name: $NAME" >&2; exit 2; }
else
  MODE=update
  [ "$NGINX" = ask ] || { echo "--no-nginx is for the first setup: sudo $0 NAME --no-nginx" >&2; exit 2; }
  [ -f "$UNIT" ] || { echo "SwapNym is not set up here yet: sudo $0 NAME-THE-USERS-OPEN" >&2; exit 2; }
  NAME=$(sed -n 's|.*--url https://\([A-Za-z0-9.-]*\).*|\1|p' "$UNIT")
  [ -n "$NAME" ] || { echo "No server name in $UNIT: sudo $0 NAME-THE-USERS-OPEN" >&2; exit 1; }
fi

# Questions only to a person at a terminal. ask sets YES for a yes; Enter takes
# the capital letter; Ctrl+D stops.
TTY=""
if [ -t 0 ] && [ -t 1 ]; then TTY=1; fi
ask() {
  local a
  if ! read -r -p "$1 " a; then echo; echo "Nothing was changed."; exit 1; fi
  case "$a" in
    [yYjJ]*) YES=1 ;;
    "") if [[ "$1" == *"[Y/n]" ]]; then YES=1; else YES=""; fi ;;
    *) YES="" ;;
  esac
}

if [ "$MODE" = setup ]; then
  # --- ports: stop before anything is changed
  BUSY=""                                         # who holds port 80 or 443, if not nginx
  if command -v ss >/dev/null; then
    LISTENER=$(ss -Hltnp "sport = :$PORT")
    if [ -n "$LISTENER" ] && ! systemctl is-active --quiet swapnym; then
      printf 'Port %s, where SwapNym listens on 127.0.0.1, is used by another program.\nNothing was changed:\n%s\n' "$PORT" "$LISTENER" >&2
      exit 1
    fi
    if [ "$NGINX" != no ]; then
      for p in 443 80; do
        LISTENER=$(ss -Hltnp "sport = :$p")
        [ -z "$LISTENER" ] || [[ "$LISTENER" == *'"nginx"'* ]] && continue
        PROG="another program"
        if [[ "$LISTENER" =~ users:\(\(\"([^\"]+)\" ]]; then PROG=${BASH_REMATCH[1]}; fi
        case "$PROG" in httpd|apache2) PROG="Apache ($PROG)" ;; esac
        BUSY="Port $p is used by $PROG"
        break
      done
    fi
  fi

  # --- nginx in front, or a web server of your own
  if [ -n "$BUSY" ]; then
    echo "$BUSY, so nginx cannot be set up here." >&2
    if [ -z "$TTY" ]; then
      echo "Nothing was changed. Free the port, or start install.sh with --no-nginx to run" >&2
      echo "SwapNym behind that web server (README.md, \"Behind Apache\")." >&2
      exit 1
    fi
    ask "Set up SwapNym without nginx, to put that web server in front? [y/N]"
    [ -n "$YES" ] || { echo "Nothing was changed. Free the port, then start install.sh again."; exit 1; }
    NGINX=no
  elif [ "$NGINX" = ask ]; then
    NGINX=yes
    if [ -n "$TTY" ]; then
      ask "Install and set up nginx in front of SwapNym (https, certificate, firewall)? [Y/n]"
      [ -n "$YES" ] || NGINX=no
    fi
  fi

  # --- what will happen. The name is what the users type in the browser.
  OLD=$(sed -n 's|.*--url https://\([A-Za-z0-9.-]*\).*|\1|p' "$UNIT" 2>/dev/null || true)
  CERT_FOR=""                                     # a certificate here that is for another name
  if [ "$NGINX" = yes ] && [ -f "$CERT" ] && command -v openssl >/dev/null; then
    case "$(openssl x509 -in "$CERT" -noout -checkhost "$NAME" 2>/dev/null || true)" in
      *" does match"*) ;;
      *) CERT_FOR=$(openssl x509 -in "$CERT" -noout -subject 2>/dev/null | sed -n 's/.*CN *= *\([^,/]*\).*/\1/p' || true)
         CERT_FOR=${CERT_FOR:-another name} ;;
    esac
  fi
  echo "SwapNym will be set up for https://$NAME/"
  echo "  - Users have to open exactly this address: SwapNym refuses every other name"
  echo "    and the IP address. Give the name the users type, which may not be the"
  echo "    name of the server itself."
  if [ -n "$OLD" ] && [ "$OLD" != "$NAME" ]; then
    echo "  - Until now SwapNym answered to $OLD."
    echo "    That address will be refused from now on."
  fi
  if [ -n "$CERT_FOR" ]; then
    echo "  - The existing certificate is for $CERT_FOR. If the users open"
    echo "    that name, stop here and start install.sh with it instead."
  fi
  if command -v getent >/dev/null && ! getent hosts "$NAME" >/dev/null; then
    echo "  - $NAME is not in DNS (yet). The users need it there to reach the page."
  fi
  echo "  - The program goes to $APP, the names to /var/lib/swapnym. The service"
  echo "    listens on 127.0.0.1:$PORT only."
  if [ "$NGINX" = yes ]; then
    echo "  - nginx is installed if missing and serves the page with https on ports 80"
    echo "    and 443, with a self-signed certificate unless there is one. https is"
    echo "    opened in the firewall."
  else
    echo "  - No nginx, no certificate, no firewall: your own web server on this"
    echo "    machine goes in front (README.md, \"Behind Apache\" and \"By hand\")."
    if [ -f "$VHOST" ]; then
      echo "  - $VHOST from an earlier setup stays. Remove it if nginx"
      echo "    is not to serve SwapNym any more."
    fi
  fi
  if [ -n "$TTY" ]; then
    ask "Continue? [y/N]"
    [ -n "$YES" ] || { echo "Nothing was changed."; exit 1; }
  fi

  # only what is missing, with the package manager of the system
  NEED=(python3)
  if [ "$NGINX" = yes ]; then NEED+=(nginx openssl); fi
  MISSING=()
  for c in "${NEED[@]}"; do command -v "$c" >/dev/null || MISSING+=("$c"); done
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
# Exactly examples/swapnym.service, with the name the users open.
sed "s/swapnym\.example\.lan/$NAME/g" "$APP/examples/swapnym.service" > "$UNIT"
restorecon "$UNIT" 2>/dev/null || true
rm -f /var/lib/swapnym/token                    # from the time before --users
systemctl daemon-reload

if [ "$MODE" = setup ] && [ "$NGINX" = yes ]; then
  if [ -n "$CERT_FOR" ]; then
    SUBJECT=$(openssl x509 -in "$CERT" -noout -subject 2>/dev/null | sed 's/^subject= *//' || true)
    ISSUER=$(openssl x509 -in "$CERT" -noout -issuer 2>/dev/null | sed 's/^issuer= *//' || true)
    if [ "$SUBJECT" = "$ISSUER" ]; then          # self-signed, as made below: a new one for $NAME
      mv -f "$CERT" "$CERT.old"
      [ ! -f "$KEY" ] || mv -f "$KEY" "$KEY.old"
      echo "The certificate for $CERT_FOR is kept as $CERT.old"
    else
      echo "Warning: $CERT is for $CERT_FOR, not for $NAME. Replace it and $KEY," >&2
      echo "or the browsers will warn about it." >&2
    fi
  fi
  if [ ! -f "$CERT" ]; then
    mkdir -p "$(dirname "$CERT")"
    [ -d "$(dirname "$KEY")" ] || install -d -m 700 "$(dirname "$KEY")"     # keys: root only
    (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 397 -keyout "$KEY" -out "$CERT" \
      -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME" -addext "extendedKeyUsage=serverAuth" 2>/dev/null)
    chmod 644 "$CERT"
    echo "Created a self-signed certificate for $NAME: $CERT"
  fi
  # exactly examples/nginx.conf, with the name the users open and the certificate places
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
  systemctl enable --quiet nginx
  systemctl restart nginx
fi
if [ "$MODE" = setup ]; then systemctl enable --quiet swapnym; fi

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
if [ "$MODE" = setup ] && [ "$NGINX" = no ]; then
  echo "It listens on 127.0.0.1:$PORT. Put your web server on this machine in front,"
  echo "for https://$NAME/:"
  echo "  - pass on the host name unchanged (nginx: proxy_set_header Host \$host;"
  echo "    Apache: ProxyPreserveHost On) and send nothing but https:// to the users"
  echo "  - accept requests of 21 MB; SwapNym takes texts of up to 20 MB"
  echo "  - $APP/examples/apache.conf and nginx.conf show how. With SELinux, the"
  echo "    web server may connect only after: setsebool -P httpd_can_network_connect on"
  echo "Then open https://$NAME/ - every user signs in there or creates an account"
else
  echo "Open https://$NAME/ - every user signs in there or creates an account"
fi
