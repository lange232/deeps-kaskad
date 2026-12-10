#!/bin/bash
# Make this host serve in place of the failed live server.
#
#   standby-takeover.sh --check  only verify the copy, change nothing
#   standby-takeover.sh          asks for confirmation
#   standby-takeover.sh --yes    no prompt
#
# Runs as root on the standby host (libra). It stops the local stand, puts the
# newest copy from standby-sync.sh in place and starts the services. The DNS
# record is changed by hand afterwards: this script never touches DNS.
# Everything it replaces is saved under $DEST/pre-takeover/ first.
set -euo pipefail

DEST=${KASKAD_STANDBY_DIR:-/var/lib/kaskad-standby}
MAX_AGE_MINUTES=${KASKAD_STANDBY_MAX_AGE:-360}
ASSUME_YES=""
CHECK=""
case "${1:-}" in
    --yes) ASSUME_YES=1 ;;
    --check) CHECK=1 ;;
esac

fail() { echo "standby: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"

[ -f "$DEST/MANIFEST" ] || fail "no copy yet: run standby-sync.sh first"
. "$DEST/MANIFEST"
age=$(( ($(date +%s) - $(date -d "$copied_at" +%s)) / 60 ))
[ "$age" -le "$MAX_AGE_MINUTES" ] || \
    fail "the newest copy is ${age} minutes old (limit $MAX_AGE_MINUTES): sync first"
[ -f "$DEST/db/panel.db" ] || fail "no database in the copy"
for needed in root/etc/kaskad/panel.env root/etc/kaskad/panel.json; do
    [ -f "$DEST/$needed" ] || fail "the copy has no $needed"
done
for needed in root/etc/kaskad/tls/*.crt root/etc/kaskad/tls/*.key; do
    [ -e $DEST/$needed ] || fail "the copy has no TLS certificate or key"
done
if [ -n "$CHECK" ]; then
    echo "standby copy: $copied_at (${age} minutes old)"
    echo "database:     ok"
    echo "panel state:  ok"
    echo "interfaces:   $(ls "$DEST/root/etc/amnezia/amneziawg"/awg*.conf 2>/dev/null | wc -l) configs"
    source=${KASKAD_STANDBY_REMOTE:-$(sed -n 's/^source=//p' "$DEST/MANIFEST")}
    key=${KASKAD_STANDBY_KEY:-${HOME:-/root}/.ssh/kaskad-standby}
    if ssh -o BatchMode=yes -o ConnectTimeout=5 -i "$key" "$source" true 2>/dev/null; then
        echo "source:       still reachable - take over only after it is really down,"
        echo "              or its exits will fight this host for the provider session"
    else
        echo "source:       unreachable, safe to take over"
    fi
    exit 0
fi

echo "Take over with the copy from $copied_at (${age} minutes old)?"
echo "This stops the local stand on $(hostname) and replaces its panel,"
echo "exit configs and database. Afterwards point the A record at this host."
if [ -z "$ASSUME_YES" ]; then
    read -r -p "Type 'take over' to continue: " answer
    [ "$answer" = "take over" ] || { echo "cancelled"; exit 1; }
fi

KEEP="$DEST/pre-takeover/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$KEEP"
echo "keeping the current state in $KEEP"
tar -C / -czf "$KEEP/state.tar.gz" \
    etc/kaskad etc/amnezia/amneziawg var/lib/kaskad opt/kaskad 2>/dev/null || true

echo "stopping the local services"
systemctl stop kaskad-panel kaskad-failover kaskad-socks kaskad-routing \
    kaskad-firewall 2>/dev/null || true
mapfile -t units < <(systemctl list-units 'awg-quick@*' --all --no-legend --plain \
    | awk '{print $1}')
[ "${#units[@]}" -gt 0 ] && systemctl stop "${units[@]}" || true

echo "installing the copy"
install -d -m 0700 /etc/kaskad /var/lib/kaskad
cp -a "$DEST/root/etc/kaskad/." /etc/kaskad/
cp -a "$DEST/root/etc/amnezia/amneziawg/." /etc/amnezia/amneziawg/
cp -a "$DEST/root/etc/systemd/system/." /etc/systemd/system/
# Never overwrite this running script: bash reads it from disk and a
# truncated file ends the run with "unexpected EOF".
rsync -a --exclude='kaskad-standby-takeover' --exclude='kaskad-standby-sync' \
    "$DEST/root/usr/local/sbin/" /usr/local/sbin/
cp -a "$DEST/root/var/lib/kaskad/." /var/lib/kaskad/ 2>/dev/null || true
rsync -a --delete "$DEST/root/opt/kaskad/" /opt/kaskad/
install -m 0600 "$DEST/db/panel.db" /var/lib/kaskad/panel.db
rm -f /var/lib/kaskad/panel.db-wal /var/lib/kaskad/panel.db-shm

echo "starting the services"
systemctl daemon-reload
for conf in /etc/amnezia/amneziawg/awg[1-9]*.conf; do
    [ -e "$conf" ] || continue
    iface=$(basename "$conf" .conf)
    systemctl enable --now "awg-quick@$iface" || \
        echo "standby: $iface did not start, see journalctl -u awg-quick@$iface" >&2
done
systemctl enable --now awg-quick@awg0
systemctl enable --now kaskad-routing kaskad-firewall
systemctl enable --now kaskad-panel kaskad-failover kaskad-socks

echo
echo "Point the A record of the panel domain at this host, then check:"
echo "  curl -sk https://127.0.0.1/healthz"
echo "  ip rule show; ip route show table 100"
echo "  journalctl -u kaskad-panel -u kaskad-failover -n 50"
