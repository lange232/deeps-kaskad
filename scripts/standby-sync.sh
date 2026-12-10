#!/bin/bash
# Copy the live server's state to this standby host.
#
#   standby-sync.sh            one copy
#   standby-sync.sh --quiet    for the timer
#
# Runs as root on the standby host (libra). It reads the source over SSH with
# sudo, keeps everything outside the standby panel's own directories, and
# never touches the running services. See internal/README.md for the runbook.
set -euo pipefail

REMOTE=${KASKAD_STANDBY_REMOTE:-}
KEY=${KASKAD_STANDBY_KEY:-${HOME:-/root}/.ssh/kaskad-standby}
DEST=${KASKAD_STANDBY_DIR:-/var/lib/kaskad-standby}
QUIET=${1:-}
[ -n "$REMOTE" ] || {
    echo "set KASKAD_STANDBY_REMOTE=user@live-host" >&2
    exit 1
}
SSH_OPTS="-i $KEY -o BatchMode=yes -o StrictHostKeyChecking=yes"

log() { [ "$QUIET" = "--quiet" ] || echo "standby: $*"; }

# Whole directories are mirrored; single files are filtered and never delete.
sync_dir() {
    rsync -a --delete -e "ssh $SSH_OPTS" --rsync-path="sudo -n rsync" "$@"
}
sync_files() {
    rsync -a -e "ssh $SSH_OPTS" --rsync-path="sudo -n rsync" "$@"
}

exec 9>/run/kaskad-standby.lock
flock -n 9 || { log "another copy is running, skipped"; exit 0; }

mkdir -p "$DEST/root/opt" "$DEST/root/etc/amnezia/amneziawg" \
         "$DEST/root/etc/systemd/system" "$DEST/root/usr/local/sbin" \
         "$DEST/root/var/lib/kaskad" "$DEST/db"

log "database"
ssh $SSH_OPTS "$REMOTE" 'sudo -n python3 -c "
import sqlite3
src = sqlite3.connect(\"file:/var/lib/kaskad/panel.db?mode=ro\", uri=True)
dst = sqlite3.connect(\"/tmp/kaskad-standby.db\")
src.backup(dst)
dst.close()
src.close()
" && sudo -n chmod 0644 /tmp/kaskad-standby.db && cat /tmp/kaskad-standby.db; sudo -n rm -f /tmp/kaskad-standby.db' \
    > "$DEST/db/panel.db.new"
python3 - "$DEST/db/panel.db.new" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
result = conn.execute("PRAGMA integrity_check").fetchone()[0]
conn.close()
if result != "ok":
    sys.exit(f"standby: copied database failed integrity_check: {result}")
PY
[ -f "$DEST/db/panel.db" ] && cp -f "$DEST/db/panel.db" "$DEST/db/panel.db.prev"
mv -f "$DEST/db/panel.db.new" "$DEST/db/panel.db"

log "panel code and configuration"
sync_dir "$REMOTE:/opt/kaskad/" "$DEST/root/opt/kaskad/"
sync_dir "$REMOTE:/etc/kaskad/" "$DEST/root/etc/kaskad/"
sync_dir "$REMOTE:/etc/amnezia/amneziawg/" "$DEST/root/etc/amnezia/amneziawg/"
sync_dir "$REMOTE:/etc/letsencrypt/" "$DEST/root/etc/letsencrypt/"
sync_files --include='awg-quick@.service.d/' \
    --include='awg-quick@.service.d/kaskad.conf' --include='kaskad-*' \
    --exclude='*' "$REMOTE:/etc/systemd/system/" "$DEST/root/etc/systemd/system/"
sync_files --include='kaskad-*' --exclude='*' \
    "$REMOTE:/usr/local/sbin/" "$DEST/root/usr/local/sbin/"
sync_files --include='app.msi' --include='app.apk' --exclude='*' \
    "$REMOTE:/var/lib/kaskad/" "$DEST/root/var/lib/kaskad/"

{
    echo "copied_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "source=$REMOTE"
    echo "db_sha256=$(sha256sum "$DEST/db/panel.db" | cut -d' ' -f1)"
} > "$DEST/MANIFEST"

log "done: $(du -sh "$DEST" | cut -f1) in $DEST"
