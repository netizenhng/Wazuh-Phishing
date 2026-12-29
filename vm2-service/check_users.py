"""Read-only preflight. Does not change existing Postfix/Squid accounts."""
import json,csv,sys
from pathlib import Path
base=Path(__file__).resolve().parent
cfg=json.loads((base/'config.json').read_text())
names={s.split(':')[0] for s in Path('/etc/squid/passwords').read_text().splitlines()}
fail=False
for u in csv.DictReader((base/'users.csv').open()):
    if u['enabled']!='1':continue
    local,domain=u['email'].split('@')
    path=Path(cfg['mail_root'])/domain/local/cfg['maildir']/'new'
    ok=u['proxy_user'] in names and path.is_dir()
    print(u['user_id'],'OK' if ok else 'CHECK',path,u['proxy_user'] in names)
    fail |= not ok
sys.exit(int(fail))
