#!/bin/bash
set -euo pipefail
backup=/var/backups/mail-proxy-v33
unit=/etc/systemd/system
test -f "$backup/squid.conf"
test ! -e "$backup/retired"
install -d -m700 "$backup/retired"
if test -f "$unit/mail-proxy.service"; then systemctl disable --now mail-proxy; fi
systemctl stop squid
if test -f "$unit/sink.service"; then systemctl stop sink; fi
for f in "$unit/mail-proxy.service" "$unit/sink.service" "$unit/squid.service.d/override.conf" /opt/mail-proxy /var/lib/mail-proxy; do
    if test -e "$f"; then
        target=$(basename "$f")
        if test "$f" = /var/lib/mail-proxy; then target=state; fi
        mv "$f" "$backup/retired/$target"
    fi
done
cp -a "$backup/squid.conf" /etc/squid/squid.conf
systemctl daemon-reload
if test ! -e "$backup/enabled"; then systemctl disable squid; fi
if test -f "$backup/active"; then
    while read -r service; do systemctl start "$service"; done < "$backup/active"
fi
mv "$backup" "$backup-restored-$(date +%s)"
