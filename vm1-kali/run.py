import sys,csv,json,os,time,subprocess,html,base64,http.client,smtplib,datetime,argparse
import errno
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path
D=Path(__file__).resolve().parent
SMTP_SOURCE = ('192.168.2.10', 0)
PROXY_SOURCE = ('192.168.2.50', 0)

@contextmanager
def report_bind_error(service, source):
    try:
        yield
    except OSError as exc:
        if exc.errno not in (errno.EADDRNOTAVAIL, errno.EADDRINUSE):
            raise
        raise RuntimeError(
            f'{service}: không thể bind IP nguồn {source[0]}. '
            f'Kiểm tra địa chỉ trên VM1 bằng ip -br -4 addr. ({exc})'
        ) from exc

def read(name):
    with (D/name).open() as f:return list(csv.DictReader(f))
def msg(to,url):
    m=EmailMessage()
    m['From']='lab@act.vn';m['To']=to;m['Subject']='Internal lab test';m['Message-ID']=make_msgid(domain='act.vn')
    m.set_content(url)
    m.add_alternative('<a href="'+html.escape(url)+'">Lab sample</a>',subtype='html')
    return m.as_bytes()
def visit(url,user):
    from urllib.parse import urlsplit
    p=urlsplit(url)
    conn=http.client.HTTPConnection(cfg['service'],cfg['port'],timeout=8,
                                    source_address=PROXY_SOURCE)
    token=base64.b64encode((user+':'+passwords[user]).encode()).decode()
    method,target=('CONNECT',p.hostname+':443') if p.scheme=='https' else ('GET',url)
    try:
        with report_bind_error('Squid '+method, PROXY_SOURCE):
            conn.request(method,target,headers={'Proxy-Authorization':'Basic '+token,'Host':p.netloc,'Connection':'close'})
        res=conn.getresponse()
        if res.status!=200:raise RuntimeError(str(res.status))
        res.close()
    finally:conn.close()
def check_network():
    for family in ('-4', '-6'):
        if subprocess.check_output(['ip', family, 'route', 'show', 'table', 'all', 'default']).strip():
            raise RuntimeError('VM1 has a default route')


def execute(row, i, output):
    a = users[i % len(users)]
    b = users[(i + int(row['identity_mode']=='different')) % len(users)]
    recipient, user = a['email'], b['proxy_user']
    e, p = row['email_url_id'], row['proxy_url_id']
    delay = int(row['delay_seconds'])
    order = [kind for kind in ('email','proxy') if row[kind+'_url_id']]
    if delay < 0:
        order.reverse()
    if not live:
        det = Detector(':memory:')
    clock = 1700000000000 + i*1000000
    actions = []
    for step, kind in enumerate(order):
        if step:
            if live:
                time.sleep(abs(delay))
            clock += abs(delay)*1000
        url = urls[row[kind+'_url_id']]
        if live:
            check_network()
        action = dict(kind=kind, start=time.time(), user_id=(a if kind=='email' else b)['user_id'])
        try:
            if kind == 'email':
                from email.parser import BytesHeaderParser
                raw = msg(recipient, url)
                action.update(recipient=recipient, message_id=str(BytesHeaderParser().parsebytes(raw)['Message-ID']))
                if live:
                    with report_bind_error('SMTP', SMTP_SOURCE):
                        with smtplib.SMTP(cfg['service'],25,timeout=10,source_address=SMTP_SOURCE) as smtp:
                            smtp.sendmail('lab@act.vn',[recipient],raw)
                else:
                    det.email(raw,recipient,clock)
            else:
                from urllib.parse import urlsplit
                q = urlsplit(url)
                tunnel = q.scheme=='https'
                method = 'CONNECT' if tunnel else 'GET'
                action.update(proxy_user=user, method=method, hostname=q.hostname.lower().rstrip('.'),
                              port_num=443 if tunnel else (q.port or 80), client_ip=PROXY_SOURCE[0])
                if not tunnel:
                    from hashlib import sha256
                    origin = 'http://' + action['hostname'] + (':'+str(q.port) if q.port and q.port!=80 else '')
                    action['url_hash'] = sha256((origin+(q.path or '/')+('?' + q.query if q.query else '')).encode()).hexdigest()
                if live:
                    visit(url,user)
                else:
                    target = q.hostname+':443' if tunnel else url
                    result = 'TCP_TUNNEL' if tunnel else 'TCP_MISS'
                    det.squid(f'{(clock+50)/1000:.3f} 50 192.168.2.50 {result}/200 256 {method} {target} {user} HIER_NONE/- -')
        except Exception as exc:
            if live:
                print(json.dumps(dict(mode='live',case=row,actions=actions,failed=kind,error=type(exc).__name__)),file=output,flush=True)
            raise
        action['end'] = time.time()
        actions.append(action)
    if live:
        return dict(mode='live',case=row,actions=actions)
    events = det.events + det.state.flush()
    for k,who,field in [('email',recipient,'recipient'),('proxy',user,'proxy_user')]:
        obs=[v for v in events if v['event_type']==k]
        if len(obs)!=int(k in order) or any(v[field]!=who or not v['user_id'] for v in obs):raise RuntimeError('Ambiguous or missing '+k)
        if k=='proxy' and obs and obs[0]['access_status']!='allowed':raise RuntimeError('Denied')
    if e and p:
        t={x['event_type']:datetime.datetime.fromisoformat(x['event_time']) for x in events}
        dt=(t['proxy']-t['email']).total_seconds()
        if (0<dt<=600)!=(0<delay<=600) or dt*delay<=0:raise RuntimeError('Timing error')
    return dict(mode='simulation',case=row,events=events)

if __name__=='__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true')
    parser.add_argument('--scenario')
    parser.add_argument('--out',type=Path)
    parser.add_argument('--first',type=int,default=1)
    parser.add_argument('--last',type=int)
    args = parser.parse_args()
    live = args.live
    users = [u for u in read('users.csv') if u['enabled']=='1']
    if len(users)<2:
        parser.error('Need two active users')
    urls = {r['url_id']:r['url'] for r in read('samples.csv')}
    cases = read('scenarios.csv')
    prefix = args.scenario or 'KB'
    if live and prefix not in ('KB1','KB2','KB3A') and prefix not in {r['case_id'] for r in cases}:
        parser.error('Specify KB1, KB2, KB3A or one exact case, e.g. KB3-B01')
    selected = [(i,r) for i,r in enumerate(cases) if r['case_id'].startswith(prefix)]
    if args.first < 1 or (args.last is not None and not args.first <= args.last <= len(selected)):
        parser.error('Invalid case range')
    selected = selected[args.first-1:args.last]
    if live and prefix=='KB3A' and args.first<=4 and (args.last or 30)>=26:
        parser.error('Run KB3A --last 25 then wait >600 s before KB3A --first 26')
    if not selected:
        parser.error('Unknown scenario')
    if live:
        cfg = json.loads((D/'config.json').read_text())
        if cfg['service']!='192.168.2.110' or cfg['port']!=3128 or any(not u['email'].endswith('@act.vn') for u in users):
            parser.error('Lab only')
        check_network()
        if any(r['proxy_url_id'] for _,r in selected):
            if (D/'credentials.csv').stat().st_mode & 0o077:
                parser.error('chmod 600 credentials.csv')
            passwords = {r['proxy_user']:r['proxy_password'] for r in read('credentials.csv')}
            if any(not passwords.get(u['proxy_user']) for u in users):
                parser.error('Missing proxy credentials')
    else:
        sys.path.insert(0,str(D.parent/'vm2-service'))
        from detector import Detector
    path = args.out or D/'results'/f'{prefix}-{time.time_ns()}.jsonl'
    path.parent.mkdir(parents=True,exist_ok=True)
    print(path,flush=True)
    with path.open('x') as output:
        for position,(i,row) in enumerate(selected):
            if live and position:
                time.sleep(3)
            print(row['case_id'],flush=True)
            print(json.dumps(execute(row,i,output)),file=output,flush=True)
