#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" = 0
for family in -4 -6; do
    routes=$(ip "$family" route show table all default)
    test -z "$routes" || { echo "Isolate VM2 first"; exit 1; }
done
python3 check_users.py
python3 -B -c 'from url_analyzer import Analyzer; Analyzer()'
grep -q '/var/log/mail-proxy.json' /var/ossec/etc/ossec.conf || { echo "Configure Agent per README first"; exit 1; }
backup=/var/backups/mail-proxy-v33
unit=/etc/systemd/system
test ! -e "$backup"
test ! -e /opt/mail-proxy
test ! -e "$unit/mail-proxy.service"
test ! -e "$unit/sink.service"
test ! -e "$unit/squid.service.d/override.conf"
test ! -e /var/lib/mail-proxy/correlation.db
/usr/sbin/squid -k parse -f "$PWD/squid.conf"
install -d -m700 "$backup"
cp -a /etc/squid/squid.conf "$backup/"
for service in squid wazuh32-proxy wazuh32-sink; do
    if systemctl is-active --quiet "$service"; then echo "$service" >> "$backup/active"; fi
done
if systemctl is-enabled --quiet squid; then touch "$backup/enabled"; fi
trap 'echo "Deployment failed. Run sudo bash restore.sh before retrying."' ERR
for service in wazuh32-proxy wazuh32-sink squid; do
    if systemctl is-active --quiet "$service"; then systemctl stop "$service"; fi
done
install -d -m755 /opt/mail-proxy "$unit/squid.service.d"
install -m644 *.py *.txt config.json /opt/mail-proxy/
install -m600 users.csv /opt/mail-proxy/
install -m644 squid.conf /etc/squid/squid.conf
install -m644 squid.service.d/override.conf "$unit/squid.service.d/"
install -m644 mail-proxy.service sink.service "$unit/"
if test ! -e /var/log/mail-proxy.json; then install -m640 -g wazuh /dev/null /var/log/mail-proxy.json; fi
systemctl daemon-reload
systemctl enable --now squid
systemctl enable --now mail-proxy
sleep 5
systemctl is-active squid sink mail-proxy | grep -cx active | grep -qx 3
journalctl -u mail-proxy -n 5 --no-pager
