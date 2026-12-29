from contextlib import nullcontext
import sqlite3,json,uuid,time,datetime
def iso(ms):
    return datetime.datetime.fromtimestamp(ms/1000,datetime.timezone.utc).isoformat(timespec='milliseconds')
def new(kind,ms,user):
    return dict(lab_source='mail_proxy_lab',event_type=kind,event_id=uuid.uuid4().hex,event_time=iso(ms),processed_time=iso(time.time()*1000),user_id=user)
class State:
    def __init__(self,path,window=600):
        self.db=sqlite3.connect(path)
        self.window=window
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS emails(id TEXT PRIMARY KEY,t INTEGER,u TEXT,host TEXT,port INTEGER,k TEXT,priority INTEGER,data TEXT);
        CREATE INDEX IF NOT EXISTS lookup ON emails(u,host,port,t);
        CREATE TABLE IF NOT EXISTS visits(id TEXT PRIMARY KEY,t INTEGER,data TEXT);
        CREATE TABLE IF NOT EXISTS matched(id TEXT PRIMARY KEY,data TEXT);
        """)
    def add(self,e,ms):
        with (nullcontext() if self.db.in_transaction else self.db):
            if e['event_type']=='email':
                if e['is_suspicious']=='yes' and e['user_id']:
                    self.db.execute('INSERT OR IGNORE INTO emails VALUES(?,?,?,?,?,?,?,?)',(e['event_id'],ms,e['user_id'],e['hostname'],e['port_num'],e['url_hash'],int(e['detection_method']=='blacklist'),json.dumps(e)))
            elif e['access_status']=='allowed' and e['user_id']:
                self.db.execute('INSERT OR IGNORE INTO visits VALUES(?,?,?)',(e['event_id'],ms,json.dumps(e)))
    def flush(self):
        result=[]
        with (nullcontext() if self.db.in_transaction else self.db):
            for pid,t,data in self.db.execute('SELECT * FROM visits WHERE id NOT IN (SELECT id FROM matched)'):
                p=json.loads(data)
                rows=self.db.execute("""SELECT t,data FROM emails WHERE u=? AND host=? AND port=?
                 AND t<? AND t>=? AND (?='CONNECT' OR k=?) ORDER BY priority DESC,t DESC,id""",
                 (p['user_id'],p['hostname'],p['port_num'],t,t-self.window*1000,p['method'],p['url_hash'])).fetchall()
                if not rows: continue
                start,raw=rows[0];a=json.loads(raw)
                c={k:v for k,v in a.items() if k not in ('url_index','url_count')}
                c.update(new('correlation',t,p['user_id']))
                c.update({k:p[k] for k in ('proxy_user','client_ip','method','http_status','match_type')})
                c.update(email_event_id=a['event_id'],proxy_event_id=pid,email_time=a['event_time'],proxy_time=p['event_time'],delay_seconds=(t-start)/1000,window_seconds=self.window,identity_match='yes',correlation_status='matched',candidate_count=len(rows))
                self.db.execute('INSERT INTO matched VALUES(?,?)',(pid,json.dumps(c)))
                result.append(c)
        return result

    def expire(self, now_ms):
        cutoff = now_ms - self.window*1000
        self.db.execute('DELETE FROM matched WHERE id IN (SELECT id FROM visits WHERE t < ?)', (cutoff,))
        self.db.execute('DELETE FROM visits WHERE t < ?', (cutoff,))
        self.db.execute('DELETE FROM emails WHERE t < ?', (cutoff,))
