#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
trap 'echo "ERROR: installation failed at line $LINENO. Review the output before retrying." >&2' ERR

APP=/opt/cmaginet_defense
CONF=/etc/cmaginet_defense
STATE=/var/lib/cmaginet_defense
LOG=/var/log/cmaginet_defense
UNIT=cmaginet-defense.service
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
MODE=preserve
case ${1:-} in
  '') ;;
  --apply) MODE=apply ;;
  --dry-run) MODE=dry ;;
  *) echo "Usage: $0 [--apply|--dry-run]"; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
for cmd in systemctl csf flock ip install python3 dig; do
  command -v "$cmd" >/dev/null || { echo "Missing requirement: $cmd" >&2; exit 1; }
done
PY=/usr/bin/python3
"$PY" -c 'import sys; assert sys.version_info >= (3,8), "Python 3.8+ required"'
for f in cmaginet_defense.py config-v2.json cmaginet-defense.service; do
  [[ -s "$SRC/$f" ]] || { echo "Missing repository file: $f" >&2; exit 1; }
done
for f in GeoLite2-Country-Blocks-IPv4.csv GeoLite2-Country-Locations-en.csv; do
  [[ -r /var/lib/csf/Geo/$f ]] || { echo "Missing MaxMind file: $f" >&2; exit 1; }
done
[[ -r /etc/csf/csf.allow ]] || { echo 'Missing CSF allowlist' >&2; exit 1; }
exec 9>/run/cmaginet_install.lock
flock -n 9 || { echo 'Installer already running.' >&2; exit 1; }
"$PY" -m py_compile "$SRC/cmaginet_defense.py"
mkdir -p "$APP" "$CONF" "$STATE" "$LOG"
BACKUP=$(mktemp -d "$STATE/install-backup.XXXXXXXX")
for f in "$APP/cmaginet_defense_v2.py" "$CONF/config-v2.json" /etc/systemd/system/$UNIT /etc/systemd/system/$UNIT.d /etc/cron.d/cmaginet_defense /etc/cron.d/cmaginet_defense_seo; do
  if [[ -e "$f" ]]; then cp -a --parents "$f" "$BACKUP"; fi
done
# Preserve existing v2 settings; on first migration retain v1 allowlist and protected IPs.
if [[ ! -e "$CONF/config-v2.json" ]]; then
  "$PY" - "$SRC/config-v2.json" "$CONF" <<'PYCODE'
import json,sys,pathlib
src,root=sys.argv[1:]; root=pathlib.Path(root)
cfg=json.loads(pathlib.Path(src).read_text())
old=root/'config.json'
if old.exists():
    prev=json.loads(old.read_text())
    for key in ('log_dirs','protected_ips','allowlist_file','seo_cache','seo_cache_hours','lock_path'):
        if key in prev: cfg[key]=prev[key]
(root/'config-v2.json').write_text(json.dumps(cfg,indent=2)+'\n')
PYCODE
fi
"$PY" - "$CONF/config-v2.json" <<'PYCODE'
import json,sys,pathlib
c=json.loads(pathlib.Path(sys.argv[1]).read_text())
assert c['log_dirs'] and all(pathlib.Path(p).is_dir() for p in c['log_dirs']), 'Invalid log_dirs'
assert all(len(c['thresholds'][k])==4 and all(isinstance(n,int) and n>0 for n in c['thresholds'][k]) for k in ('EC','foreign')), 'Invalid thresholds'
p=pathlib.Path(c['allowlist_file']); p.parent.mkdir(parents=True,exist_ok=True); p.touch(exist_ok=True)
p.chmod(0o600)
PYCODE
chmod 600 "$CONF/config-v2.json"
# Refresh feeds before stopping previous protection. No enforcement with unverifiable feeds.
echo '[1/4] Refreshing verified crawler networks...'
"$PY" "$SRC/cmaginet_defense.py" --config "$CONF/config-v2.json" --refresh-seo
# Stop the old scheduler and wait briefly for its internal lock to become available.
echo '[2/4] Migrating service...'
if [[ -e /etc/cron.d/cmaginet_defense ]]; then mv /etc/cron.d/cmaginet_defense "$BACKUP/legacy-cron.disabled"; fi
if systemctl is-active --quiet "$UNIT"; then systemctl stop "$UNIT"; fi
LOCK=$("$PY" -c 'import json; print(json.load(open("/etc/cmaginet_defense/config-v2.json"))["lock_path"])')
flock -w 30 "$LOCK" true || { echo 'Previous monitor still running; retry after it exits.' >&2; exit 1; }
install -m 750 "$SRC/cmaginet_defense.py" "$APP/cmaginet_defense_v2.py"
install -m 644 "$SRC/cmaginet-defense.service" "/etc/systemd/system/$UNIT"
# Explicit mode overrides the vendor unit; default preserves an existing override.
if [[ $MODE != preserve ]]; then
  mkdir -p "/etc/systemd/system/$UNIT.d"
  EXTRA=''; [[ $MODE != apply ]] || EXTRA=' --apply'
  printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /opt/cmaginet_defense/cmaginet_defense_v2.py%s\n' "$EXTRA" > "/etc/systemd/system/$UNIT.d/override.conf"
  chmod 644 "/etc/systemd/system/$UNIT.d/override.conf"
fi
cat > /etc/cron.d/cmaginet_defense_seo <<'CRON'
15 */6 * * * root /usr/bin/flock -n /run/cmaginet_seo.lock /usr/bin/python3 /opt/cmaginet_defense/cmaginet_defense_v2.py --refresh-seo >> /var/log/cmaginet_defense/seo-update.log 2>&1
CRON
chmod 644 /etc/cron.d/cmaginet_defense_seo
echo '[3/4] Starting service...'
systemctl daemon-reload
systemctl enable --now "$UNIT"
sleep 2
systemctl is-active --quiet "$UNIT"
echo '[4/4] Installation complete.'
echo "Backup: $BACKUP"
systemctl show "$UNIT" -p ActiveState -p ExecStart -p MemoryCurrent
journalctl -u "$UNIT" -n 5 --no-pager
