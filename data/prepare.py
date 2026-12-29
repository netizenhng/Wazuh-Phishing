import csv,sys,shutil,hashlib
from pathlib import Path
D=Path(__file__).resolve().parent
R=D.parent
V=R/'vm2-service'
sys.path.insert(0,str(V))
from url_analyzer import sha,fields
def save(path,rows):
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
users=list(csv.DictReader((D/'users.csv').open()))
for col in ('user_id','email','proxy_user'):
    keys=[r[col].strip().lower() for r in users]
    if not all(keys) or len(set(keys))!=len(keys): raise ValueError(col)
if sum(r['enabled']=='1' for r in users)<2: raise ValueError('Need two active users')
src=D/'dataset_phishing.csv'
if hashlib.sha256(src.read_bytes()).hexdigest()!='21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c': raise ValueError('CSV hash')
rows=list(csv.DictReader(src.open()))
ids=[2,8,14,59,51,60,203,275,125,338,651,1025,29,1118,18,76,1,5,21,10,11,12,28,335,290,2274]
extra=['http://192.168.2.10/info','http://a.b.c.two-dash-name.example.org/page','http://two-dash-name.example.org/info','https://a.b.c.example.org/page']
samples=[]
for i in range(1,31):
    n=ids[i-1] if i<=26 else 0
    url=rows[n-1]['url'] if n else extra[i-27]
    label=int(rows[n-1]['status']=='phishing') if n else int(i==28)
    h,port,o,k=fields(url)
    samples.append(dict(url_id=f'U{i:02}',record=n or '',source='Mendeley' if n else 'Synthetic',url=url,hostname=h,port_num=port,label=label,blacklist=int(i<=6),sha256_raw=sha(url)))
assert len({fields(r['url'])[3] for r in samples})==30
for a,b in [(0,24),(3,25)]:assert fields(samples[a]['url'])[:3]==fields(samples[b]['url'])[:3]
save(D/'samples.csv',samples)
for file,vals in [('blacklist',[fields(r['url'])[3] for r in samples[:6]]),('blacklist_hosts',[f"{r['hostname']}:{r['port_num']}" for r in samples[:6]])]:
    (V/(file+'.txt')).write_text('\n'.join(vals)+'\n')
cases=[]
def case(name,e,p,mode,delay,truth):
    fmt=lambda i:f'U{i:02}' if i else ''
    cases.append(dict(case_id=name,email_url_id=fmt(e),proxy_url_id=fmt(p),identity_mode=mode,delay_seconds=delay,behavior_label=truth,scope='functional' if max(e,p)>24 or name=='KB3-B08' else 'main'))
for group,mode in enumerate(['email_only','proxy_only','same'],1):
    for i,r in enumerate(samples,1):
        case(f'KB{group}'+('A' if group==3 else '')+f'-{i:02}',i if group!=2 else 0,i if group!=1 else 0,mode,10 if group==3 else 0,r['label'] if group==3 else 0)
for j,args in enumerate([(1,0,'email_only',0,0),(0,1,'proxy_only',0,0),(1,1,'different',10,0),(1,3,'same',10,0),(1,1,'same',-10,0),(1,1,'same',590,1),(1,1,'same',610,1),(4,26,'same',10,0)],1):
    case(f'KB3-B{j:02}',*args)
save(D/'scenarios.csv',cases)
for f in ['users.csv','samples.csv','scenarios.csv']:shutil.copy(D/f,R/'vm1-kali'/f)
shutil.copy(D/'users.csv',V/'users.csv')
print(len(samples),len(cases))
