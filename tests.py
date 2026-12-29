import sys,json,subprocess,time,http.client,csv
from pathlib import Path
from tempfile import TemporaryDirectory
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R/x) for x in ['vm2-service','vm1-kali','vm3-wazuh']]
from detector import Detector
from verify import predict
from run import msg
from url_analyzer import fields
from email.message import EmailMessage
users=[r for r in csv.DictReader((R/'data/users.csv').open()) if r['enabled']=='1']
user=users[0]['proxy_user'];recipient=users[0]['email']
a='http://a-b-c.example.org/a';b=a+'b'
def visit(d,t,url=a,code=200):
    d.squid(f'{(1000000+t)/1000:.3f} 0 192.168.2.50 TCP_MISS/{code} 12 GET {url} {user} HIER_NONE/- -')
for t,expected in [(-1,0),(0,0),(1,1),(600000,1),(600001,0)]:
    d=Detector(':memory:');visit(d,t);d.email(msg(recipient,a),recipient,1000000)
    assert len(d.state.flush())==expected and not d.state.flush()
d=Detector(':memory:')
m=EmailMessage();m.set_content(f'<a href="{a}">{b}</a><a href="{a}">again</a><a href="{b}">b</a>',subtype='html')
d.email(m.as_bytes(),recipient,1000000)
assert len(d.events)==2 and d.events[0]['url_hash']==fields(a)[3]
d.email(msg(recipient,a),recipient,1000005)
visit(d,20);visit(d,21,b+'c');visit(d,22,code=407)
out=d.state.flush()
assert len(out)==1 and out[0]['candidate_count']==2 and out[0]['email_event_id']==d.events[2]['event_id']
assert not predict(dict(out[0],lab_source='other'))
assert fields('http://ignored@A-B-C.example.org.:80/a#frag')==fields(a)
d=Detector(':memory:');d.email(msg(recipient,a),'unknown@invalid',1000000);visit(d,5);assert not d.state.flush()
with TemporaryDirectory() as tmp:
    trace=Path(tmp)/'test.jsonl'
    subprocess.run([sys.executable,str(R/'vm1-kali/run.py'),'--out',str(trace)],check=True,stdout=subprocess.DEVNULL)
    rows=[json.loads(l) for l in trace.read_text().splitlines()]
    assert len(rows)==98
    ids=set()
    for i,row in enumerate(rows):
        events=row['events']
        for e in events:
            assert len(e)==dict(email=25,proxy=29,correlation=37)[e['event_type']]
            assert e['url_hostname']==e['hostname']
            ids.update(predict(e))
        hits=[e for e in events if e['event_type']=='correlation']
        if i<60:expected=False
        elif i<90:expected=i-59 not in (15,16,17,18,19,20,21,22,25,26)
        else:expected=i in (95,97)
        assert bool(hits)==expected,(i,hits)
    assert len(ids)==9
from detector import Monitor
from verify import attach
from unittest.mock import patch
import run

with TemporaryDirectory() as tmp:
    home = Path(tmp)
    for u in users:
        local,domain=u['email'].split('@')
        for folder in ('new','cur'):
            (home/domain/local/folder).mkdir(parents=True)
    log=home/'access.log'
    log.touch()
    output=home/'events'
    cfg=dict(mail_root=tmp,maildir='',squid=str(log),output=str(output),
             window=600,database=str(home/'state.db'))
    monitor=Monitor(cfg)
    local,domain=recipient.split('@')
    path=home/domain/local/'new/1'
    path.write_bytes(msg(recipient,a))
    monitor.tick()
    monitor.db.close()
    path.rename(path.parent.parent/'cur/1-seen')
    log.write_text(f'{time.time()+5:.3f} 0 192.168.2.50 TCP_MISS/200 12 GET {a} {user} HIER_NONE/- -')
    monitor=Monitor(cfg)
    monitor.tick()
    assert len(output.read_text().splitlines())==1
    with log.open('a') as f: f.write(chr(10))
    monitor.tick()
    monitor.tick()
    assert [json.loads(l)['event_type'] for l in output.read_text().splitlines()]==['email','proxy','correlation']
    log.rename(home/'access.log.1')
    log.write_text(f'{time.time()+6:.3f} 0 192.168.2.50 TCP_MISS/200 12 GET {a} {user} HIER_NONE/- -'+chr(10))
    monitor.tick()
    assert len(output.read_text().splitlines())==5
    monitor.db.close()

run.live=True
run.users=users
run.urls={r['url_id']:r['url'] for r in run.read('samples.csv')}
run.cfg=dict(service='192.168.2.110',port=3128)
with TemporaryDirectory() as tmp, patch('run.check_network'), patch('run.visit'), patch('run.smtplib.SMTP'), patch('run.time.sleep'):
    for i,row in enumerate(rows):
        item=run.execute(row['case'],i,None)
        for action in item['actions']:
            e=next(e for e in row['events'] if e['event_type']==action['kind'])
            if action['kind']=='email':
                e['message_id']=action['message_id']
            else:
                from verify import timestamp
                action['start']=action['end']=timestamp(e)
        trace=Path(tmp)/'events'
        trace.write_text(''.join(json.dumps(e)+chr(10) for e in row['events']))
        attach([item],trace)
        assert not item['review'],row['case']
        if i==60:
            row['events'][-1]['email_event_id']='other'
            trace.write_text(''.join(json.dumps(e)+chr(10) for e in row['events']))
            attach([item],trace)
            assert item['review']
print('PASS continuous monitor, restart, rotation, partial line, 98 action matches, cross-case rejection')
