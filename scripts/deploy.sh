#!/usr/bin/env bash
# Install SwapNym on a Linux server with systemd from another computer,
# over ssh. Uploads this copy and runs scripts/install.sh there; on the server
# itself, a clone and install.sh are enough.
#
#   scripts/deploy.sh --setup            first time: also nginx, certificate, firewall
#   scripts/deploy.sh                    update the program
#   scripts/deploy.sh --url              only show the address
#   scripts/deploy.sh --password NAME    new password for a user (creates the account)
#   scripts/deploy.sh --users            list the accounts
#   scripts/deploy.sh --delete-user NAME delete an account with password and all names
#
# Every user signs in on the page with name and password and has names of
# their own. The names stored on the server are never touched.
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f .deploy.env ] || { echo "Missing .deploy.env (copy .deploy.env.example)" >&2; exit 1; }
# shellcheck disable=SC1091
. ./.deploy.env
: "${DEPLOY_HOST:?missing in .deploy.env}" "${SERVER_NAME:?missing in .deploy.env}"
[[ "$SERVER_NAME" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Invalid SERVER_NAME" >&2; exit 1; }

# SwapNym on the server, as its own user, for the account commands
SN="env SWAPNYM_DB=/var/lib/swapnym/swapnym.db PYTHONDONTWRITEBYTECODE=1 python3 /opt/swapnym/swapnym/swapnym.py"

MODE=update
case "${1:-}" in
  "") ;;
  --setup) MODE=setup ;;
  --url) echo "https://$SERVER_NAME/"; exit ;;
  --password|--delete-user)
    # checked here: the name goes into a command on the server
    [[ "${2:-}" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$ ]] || { echo "Usage: $0 $1 NAME" >&2; exit 2; }
    if [ "$1" = --password ]; then
      ssh -t "$DEPLOY_HOST" "sudo -u swapnym $SN user $2"
    else
      # the restart closes the file of the deleted account in the running service
      ssh -t "$DEPLOY_HOST" "sudo -u swapnym $SN user $2 --delete && sudo systemctl restart swapnym"
    fi
    exit ;;
  --users) ssh -t "$DEPLOY_HOST" "sudo -u swapnym $SN user"; exit ;;
  *) echo "Usage: $0 [--setup|--url|--password NAME|--users|--delete-user NAME]" >&2; exit 2 ;;
esac

echo "Running the tests"
python3 -m unittest discover -s test 2>&1 | tail -n 1 | grep -x OK

PACKAGE=$(mktemp)
trap 'rm -f "$PACKAGE"' EXIT
# no macOS metadata (._*) in the archive
XATTR=()
case "$(tar --version 2>/dev/null)" in bsdtar*) XATTR=(--no-xattrs) ;; esac
COPYFILE_DISABLE=1 tar ${XATTR[@]+"${XATTR[@]}"} --exclude='.DS_Store' --exclude='__pycache__' \
  -czf "$PACKAGE" swapnym demo examples scripts/install.sh LICENSE README.md

REMOTE=$(ssh "$DEPLOY_HOST" 'mktemp -d /tmp/swapnym.XXXXXX')
scp -q "$PACKAGE" "$DEPLOY_HOST:$REMOTE/package.tar.gz"
NAME=""
[ "$MODE" = setup ] && NAME=$SERVER_NAME            # an update reads the name on the server
# -t: sudo may ask for the password. The upload is removed in any case.
ssh -t "$DEPLOY_HOST" "tar -xzf $REMOTE/package.tar.gz -C $REMOTE && sudo bash $REMOTE/scripts/install.sh $NAME; rc=\$?; rm -rf $REMOTE; exit \$rc"
