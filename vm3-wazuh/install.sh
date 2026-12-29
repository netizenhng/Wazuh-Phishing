#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
d=/var/ossec/etc/rules
target=$d/mail_proxy_rules32.xml
test ! -e "$target"
if grep -En '10010[01]|10011[012]|10012[0-3]' "$d"/*.xml; then
 echo 'Review and back up conflicting local rules before installing.';exit 1
fi
install -m640 -g wazuh mail_proxy_rules.xml "$target"
if ! /var/ossec/bin/wazuh-analysisd -t; then rm "$target";exit 1;fi
systemctl restart wazuh-manager
