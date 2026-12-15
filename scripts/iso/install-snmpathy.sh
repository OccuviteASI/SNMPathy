#!/usr/bin/env bash
# Install SNMPathy (server) or SNMPathy Collector on Ubuntu as a systemd service.
#
#   sudo ./install-snmpathy.sh --role server      # the full SNMPathy: web UI on port 8080
#   sudo ./install-snmpathy.sh --role collector   # a collector; pair it with: sudo snmpathy-pair 'SNMPATHY-SETUP-1:...'
#
# Options: --from DIR   take SNMPathy-linux / SNMPathy-Collector-linux from DIR instead of downloading
#          --no-start   install and enable, but do not start (the ISO installer uses this)
#
# Server and collector can both be installed on one machine (separate users, folders and services).
# Used by the SNMPathy ISO (scripts/iso/build-iso.sh) and on any existing Ubuntu / Debian machine.
# Updates: the server updates itself from the GitHub release (snmpathy-update.timer); collectors
# follow their server's version on their own.
set -euo pipefail

REPO="OccuviteASI/SNMPathy"
ROLE=""
FROM=""
START=1
while [ $# -gt 0 ]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ "$ROLE" = server ] || [ "$ROLE" = collector ] || { echo "use --role server or --role collector" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fetch() {  # fetch NAME DEST: from --from, else the latest GitHub release
  if [ -n "$FROM" ] && [ -f "$FROM/$1" ]; then
    install -m 0755 "$FROM/$1" "$2"
  else
    echo "downloading $1 from the latest SNMPathy release..."
    curl -fsSL --retry 3 -o "$2.part" "https://github.com/$REPO/releases/latest/download/$1"
    chmod 0755 "$2.part" && mv -f "$2.part" "$2"
  fi
}

unit() {  # unit NAME: write /etc/systemd/system/NAME from stdin
  cat > "/etc/systemd/system/$1"
}

open_ports() {  # ufw rules (ufw comes with Ubuntu Server); applied when ufw is enabled
  command -v ufw >/dev/null 2>&1 || { echo "ufw not installed: open the ports in your firewall yourself: $*"; return 0; }
  ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
  for rule in "$@"; do ufw allow "$rule" >/dev/null 2>&1 || true; done
  if [ -f /etc/ufw/ufw.conf ]; then sed -i 's/^ENABLED=.*/ENABLED=yes/' /etc/ufw/ufw.conf; fi
  systemctl enable ufw >/dev/null 2>&1 || true
}

if [ "$ROLE" = server ]; then
  id snmpathy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/snmpathy --create-home --shell /usr/sbin/nologin snmpathy
  install -d -o snmpathy -g snmpathy -m 0750 /var/lib/snmpathy /var/lib/snmpathy/downloads
  install -d -o root -g root -m 0755 /opt/snmpathy
  install -d -o snmpathy -g snmpathy -m 0750 /etc/snmpathy
  fetch SNMPathy-linux /opt/snmpathy/snmpathy
  if [ ! -f /etc/snmpathy/snmpathy.yaml ]; then
    cat > /etc/snmpathy/snmpathy.yaml <<'YAML'
# SNMPathy settings (see the README for all of them). Restart after changing: sudo systemctl restart snmpathy
database: /var/lib/snmpathy/snmpathy.db
downloads_dir: /var/lib/snmpathy/downloads
http_port: 8080
syslog_udp_port: 514
syslog_tcp_port: 514
YAML
    chown snmpathy:snmpathy /etc/snmpathy/snmpathy.yaml
  fi
  # 'snmpathy ...' commands run as the service user with its settings (e.g. sudo snmpathy admin-passcode set).
  cat > /usr/local/bin/snmpathy <<'SH'
#!/bin/sh
# SNMPathy's command line, as the snmpathy service user with /etc/snmpathy/snmpathy.yaml.
if [ "$(id -un)" = snmpathy ]; then exec env SNMPATHY_CONFIG=/etc/snmpathy/snmpathy.yaml /opt/snmpathy/snmpathy "$@"; fi
[ "$(id -u)" -eq 0 ] || { echo "use: sudo snmpathy $*" >&2; exit 2; }
exec runuser -u snmpathy -- env SNMPATHY_CONFIG=/etc/snmpathy/snmpathy.yaml /opt/snmpathy/snmpathy "$@"
SH
  chmod 0755 /usr/local/bin/snmpathy
  unit snmpathy.service <<'UNIT'
[Unit]
Description=SNMPathy network monitoring
After=network-online.target
Wants=network-online.target

[Service]
User=snmpathy
Group=snmpathy
WorkingDirectory=/var/lib/snmpathy
ExecStart=/opt/snmpathy/snmpathy serve --config /etc/snmpathy/snmpathy.yaml
# Exit code 75 (after a restore from Server admin) and any stop other than systemctl: start again.
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/snmpathy /etc/snmpathy

[Install]
WantedBy=multi-user.target
UNIT
  # Updates from the GitHub release: 5 minutes after boot, then daily.
  cat > /usr/local/sbin/snmpathy-update <<'SH'
#!/bin/sh
# Update SNMPathy to the latest GitHub release when there is a newer one (run by snmpathy-update.timer).
set -u
exe=/opt/snmpathy/snmpathy
check=$("$exe" self-update --check 2>&1) || { echo "update check failed: $check"; exit 0; }
echo "$check"
echo "$check" | grep -q " is available" || exit 0
systemctl stop snmpathy
if "$exe" self-update --no-restart; then
  rm -f /opt/snmpathy/snmpathy.old
  echo "updated: $("$exe" version)"
else
  echo "update failed: SNMPathy keeps the version it had"
fi
systemctl start snmpathy
SH
  chmod 0755 /usr/local/sbin/snmpathy-update
  unit snmpathy-update.service <<'UNIT'
[Unit]
Description=Update SNMPathy to the latest release
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/snmpathy-update
UNIT
  unit snmpathy-update.timer <<'UNIT'
[Unit]
Description=Update SNMPathy to the latest release (5 minutes after boot, then daily)

[Timer]
OnBootSec=5min
OnUnitActiveSec=1d
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  open_ports 8080/tcp 514/udp 514/tcp 2055/udp 4739/udp 6343/udp
  SERVICES="snmpathy.service snmpathy-update.timer"
else
  id snmpathy-collector >/dev/null 2>&1 || useradd --system --home-dir /var/lib/snmpathy-collector --create-home --shell /usr/sbin/nologin snmpathy-collector
  install -d -o snmpathy-collector -g snmpathy-collector -m 0750 /var/lib/snmpathy-collector
  # The collector updates itself to its server's version: it owns its folder.
  install -d -o snmpathy-collector -g snmpathy-collector -m 0755 /opt/snmpathy-collector
  install -d -o root -g snmpathy-collector -m 0770 /etc/snmpathy-collector  # its own: a server may share this machine
  fetch SNMPathy-Collector-linux /opt/snmpathy-collector/snmpathy-collector
  chown snmpathy-collector:snmpathy-collector /opt/snmpathy-collector/snmpathy-collector
  cat > /usr/local/sbin/snmpathy-pair <<'SH'
#!/bin/sh
# Pair this collector with an SNMPathy server: sudo snmpathy-pair 'SNMPATHY-SETUP-1:...' [--server http://server:8080]
# (the setup code is shown by the server's Collectors > Add collector)
set -e
[ "$#" -ge 1 ] || { sed -n '2,3p' "$0"; exit 2; }
runuser -u snmpathy-collector -- /opt/snmpathy-collector/snmpathy-collector pair "$@" --config /etc/snmpathy-collector/collector.yaml
chmod 0640 /etc/snmpathy-collector/collector.yaml
systemctl enable --now snmpathy-collector.service >/dev/null
systemctl restart snmpathy-collector.service
echo "collector started: it shows as online on the server's Collectors page in a few seconds"
SH
  chmod 0755 /usr/local/sbin/snmpathy-pair
  unit snmpathy-collector.service <<'UNIT'
[Unit]
Description=SNMPathy Collector
After=network-online.target
Wants=network-online.target
# Not paired yet: nothing to run (sudo snmpathy-pair 'SNMPATHY-SETUP-1:...')
ConditionPathExists=/etc/snmpathy-collector/collector.yaml

[Service]
User=snmpathy-collector
Group=snmpathy-collector
WorkingDirectory=/var/lib/snmpathy-collector
ExecStart=/opt/snmpathy-collector/snmpathy-collector run --config /etc/snmpathy-collector/collector.yaml --state-dir /var/lib/snmpathy-collector
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/snmpathy-collector /opt/snmpathy-collector

[Install]
WantedBy=multi-user.target
UNIT
  open_ports
  SERVICES="snmpathy-collector.service"
fi

# What the console login screen and the SSH welcome say.
install -d /etc/issue.d
if [ "$ROLE" = server ]; then
  printf 'SNMPathy: http://\\4:8080/\n\n' > /etc/issue.d/snmpathy-server.issue
else
  printf 'SNMPathy Collector - pair it with: sudo snmpathy-pair <setup code>\n\n' > /etc/issue.d/snmpathy-collector.issue
fi
cat > "/etc/update-motd.d/90-snmpathy-$ROLE" <<SH
#!/bin/sh
ip=\$(hostname -I 2>/dev/null | awk '{print \$1}')
if [ "$ROLE" = server ]; then
  echo
  echo " SNMPathy: http://\${ip:-<this server>}:8080/"
  echo "   Server admin passcode (to manage it from your browser): sudo snmpathy admin-passcode set"
  echo "   Move an existing SNMPathy here: Server admin > Backup and restore > Restore this backup"
  echo "   Status: systemctl status snmpathy   Log: journalctl -u snmpathy -f"
else
  echo
  if [ -f /etc/snmpathy-collector/collector.yaml ]; then
    echo " SNMPathy Collector: \$(grep '^server:' /etc/snmpathy-collector/collector.yaml | cut -d' ' -f2)"
    echo "   Status: systemctl status snmpathy-collector   Log: journalctl -u snmpathy-collector -f"
  else
    echo " SNMPathy Collector is not paired yet. On the server: Collectors > Add collector, then here:"
    echo "   sudo snmpathy-pair 'SNMPATHY-SETUP-1:...'   (add --server http://<server>:8080 if needed)"
  fi
fi
SH
chmod 0755 "/etc/update-motd.d/90-snmpathy-$ROLE"

systemctl daemon-reload >/dev/null 2>&1 || true
# shellcheck disable=SC2086
systemctl enable $SERVICES >/dev/null 2>&1 || true
if [ "$START" = 1 ]; then
  # shellcheck disable=SC2086
  systemctl restart $SERVICES 2>/dev/null || true
  if [ "$ROLE" = server ]; then
    echo "SNMPathy is starting: http://$(hostname -I 2>/dev/null | awk '{print $1}'):8080/"
    echo "Set the Server admin passcode with: sudo snmpathy admin-passcode set"
  else
    echo "SNMPathy Collector installed. Pair it: sudo snmpathy-pair 'SNMPATHY-SETUP-1:...'"
  fi
fi
