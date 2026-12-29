import csv,re,json,sys,time,os
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from url_analyzer import Analyzer,ROOT
from correlation import State,new
class Links(HTMLParser):
    def __init__(self):
        super().__init__(); self.urls=[]
    def handle_starttag(self,tag,attrs):
        href=dict(attrs).get('href') or ''
        if tag=='a' and href.lower().startswith(('http://','https://')):self.urls.append(href)
class Detector:
    def __init__(self,path,window=600):
        self.state=State(path,window);self.an=Analyzer(); self.events=[]
        users=[x for x in csv.DictReader((ROOT/'users.csv').open()) if x['enabled']=='1']
        self.mail={r['email'].lower():r['user_id'] for r in users}
        self.proxy={r['proxy_user']:r['user_id'] for r in users}
        if len(self.mail)!=len(users) or len(self.proxy)!=len(users):raise ValueError('duplicate identity')
    def emit(self,e,ms):
        e['url_hostname'] = e['hostname']
        self.state.add(e,ms);self.events.append(e)
    def email(self,raw,recipient,ms):
        m=BytesParser(policy=policy.default).parsebytes(raw)
        urls={}
        for part in m.walk():
            if part.get_content_disposition()=='attachment':continue
            if part.get_content_type()=='text/html':
                parser=Links();parser.feed(part.get_content());found=parser.urls
            elif part.get_content_type()=='text/plain':
                found=re.findall(r'https?://[^\s<>"]+',part.get_content(),re.I)
            else:continue
            for url in found:
                try:a=self.an.analyze(url)
                except (ValueError,UnicodeError):continue
                urls[a['url_hash']]=a
        for i,a in enumerate(urls.values(),1):
            e=new('email',ms,self.mail.get(recipient.lower()))
            e.update(a,message_id=str(m.get('Message-ID','')),sender=str(m.get('From','')),recipient=recipient,url_count=len(urls),url_index=i)
            self.emit(e,ms)
    def squid(self,line):
        bits=line.split()
        if len(bits)<8:return
        end,dur,ip,status,size,method,target,user=bits[:8]
        if method not in ('GET','CONNECT'):return
        action,code=status.split('/');code=int(code)
        t=round(float(end)*1000)-int(dur);con=method=='CONNECT'
        ok=(code==200 if con else 200<=code<400) and 'DENIED' not in action
        try:a=self.an.analyze(target,con)
        except ValueError:return
        e=new('proxy',t,self.proxy.get(user))
        e.update(a,client_ip=ip,proxy_user=user,method=method,http_status=code,squid_action=action,access_status='allowed' if ok else 'denied',response_ms=int(dur),response_bytes=int(size),match_type='hostname' if con else 'full_url')
        self.emit(e,t)
class Monitor:
    def __init__(self, cfg):
        self.cfg = cfg
        self.log = Path(cfg['squid'])
        self.output = Path(cfg['output'])
        self.detector = Detector(cfg['database'], cfg['window'])
        self.db = self.detector.state.db
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS cursor_log(dev TEXT, ino TEXT, pos INTEGER);
            CREATE TABLE IF NOT EXISTS seen_mail(id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, data TEXT);
        """)
        if not self.db.execute('SELECT 1 FROM cursor_log').fetchone():
            with self.db:
                self.db.executemany('INSERT OR IGNORE INTO seen_mail VALUES(?)',
                                    ((key,) for key, *_ in self.mail()))
                info = self.log.stat()
                self.db.execute('INSERT INTO cursor_log VALUES(?,?,?)',
                                (str(info.st_dev),str(info.st_ino),info.st_size))

    def mail(self):
        for address in self.detector.mail:
            user,domain = address.split('@')
            base = Path(self.cfg['mail_root'])/domain/user/self.cfg['maildir']
            if not (base/'new').is_dir():
                raise FileNotFoundError(base/'new')
            for folder in ('new','cur'):
                for path in (base/folder).glob('*'):
                    try:
                        info = path.stat()
                    except FileNotFoundError:
                        continue
                    if path.is_file():
                        key = f'{address}:{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}'
                        yield key, path, address, info.st_mtime_ns//1000000

    def consume(self, path, position, rotated=False):
        with path.open('rb') as stream:
            info = os.fstat(stream.fileno())
            stream.seek(position if position <= info.st_size else 0)
            while True:
                start = stream.tell()
                line = stream.readline()
                if not line.endswith(b'\n'):
                    break
                try:
                    self.detector.squid(line.decode(errors='replace'))
                except (ValueError, OverflowError):
                    print('Malformed Squid record at',start,file=sys.stderr)
            if not rotated:
                self.db.execute('UPDATE cursor_log SET dev=?,ino=?,pos=?',
                                (str(info.st_dev),str(info.st_ino),start))

    def write_pending(self):
        rows = self.db.execute('SELECT id,data FROM pending ORDER BY rowid').fetchall()
        if rows:
            with self.output.open('a',encoding='utf8') as out:
                for _,data in rows:
                    print(data,file=out)
                out.flush()
                os.fsync(out.fileno())
            with self.db:
                self.db.executemany('DELETE FROM pending WHERE id=?',((r[0],) for r in rows))

    def tick(self):
        self.write_pending()
        self.detector.events.clear()
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            current = set()
            for key,path,address,ms in self.mail():
                current.add(key)
                if self.db.execute('SELECT 1 FROM seen_mail WHERE id=?',(key,)).fetchone():
                    continue
                try:
                    raw = path.read_bytes()
                except FileNotFoundError:
                    continue
                self.detector.email(raw,address,ms)
                self.db.execute('INSERT INTO seen_mail VALUES(?)',(key,))
            stale = [r for r in self.db.execute('SELECT id FROM seen_mail') if r[0] not in current]
            self.db.executemany('DELETE FROM seen_mail WHERE id=?',stale)
            dev,ino,pos = self.db.execute('SELECT * FROM cursor_log').fetchone()
            info = self.log.stat()
            if (dev,ino)!=(str(info.st_dev),str(info.st_ino)):
                for candidate in self.log.parent.glob(self.log.name+'*'):
                    stat = candidate.stat()
                    if (str(stat.st_dev),str(stat.st_ino))==(dev,ino):
                        self.consume(candidate,pos,rotated=True)
                        break
                pos = 0
            self.consume(self.log,pos)
            events = self.detector.events + self.detector.state.flush()
            self.db.executemany('INSERT INTO pending VALUES(?,?)',
                                ((e['event_id'],json.dumps(e)) for e in events))
            self.detector.state.expire(time.time_ns()//1000000)
        self.write_pending()

def live():
    import fcntl
    os.umask(0o027)
    cfg = json.loads((ROOT/'config.json').read_text())
    with open(cfg['database']+'.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        monitor = Monitor(cfg)
        print('Monitoring Maildir and Squid',flush=True)
        while True:
            monitor.tick()
            time.sleep(cfg['poll_seconds'])

if __name__=='__main__':
    live()
