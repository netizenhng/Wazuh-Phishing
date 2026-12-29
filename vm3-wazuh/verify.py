import re,json,sys,csv,datetime
from pathlib import Path
from xml.etree import ElementTree as ET
rules=ET.parse(Path(__file__).with_name('mail_proxy_rules.xml')).getroot()
def predict(e):
    return [r.get('id') for r in rules if all(re.fullmatch(x.text,str(e.get(x.get('name'),''))) for x in r.findall('field'))]

def timestamp(event):
    return datetime.datetime.fromisoformat(event['event_time']).timestamp()


def matches(action, event):
    if event.get('event_type') != action['kind'] or event.get('user_id') != action['user_id']:
        return False
    if action['kind'] == 'email':
        return all(action[key]==event.get(key) for key in ('message_id','recipient'))
    return (action['start']-2 <= timestamp(event) <= action['end']+2
            and event.get('access_status')=='allowed'
            and all(event.get(k)==v for k,v in action.items() if k not in ('kind','start','end')))


def attach(rows, path):
    with open(path) as stream:
        events = [json.loads(line) for line in stream if line.strip()]
    codes = [r['case']['case_id'] for r in rows]
    if len(set(codes))!=len(codes):
        raise ValueError('Duplicate case IDs: separate pilots and repeated runs')
    used = set()
    for row in rows:
        case = row['case']
        actions = row['actions']
        order = [k for k in ('email','proxy') if case[k+'_url_id']]
        delay = int(case['delay_seconds'])
        if delay<0:
            order.reverse()
        row['events'] = []
        row['review'] = 'failed' in row or [a['kind'] for a in actions]!=order
        found = {}
        for action in actions:
            candidates = [e for e in events if matches(action,e)]
            if len(candidates)!=1 or candidates[0]['event_id'] in used:
                row['review'] = True
                continue
            event = candidates[0]
            used.add(event['event_id'])
            found[action['kind']] = event
            row['events'].append(event)
        if 'proxy' not in found:
            continue
        proxy = found['proxy']
        email = found.get('email')
        if email:
            dt = timestamp(proxy)-timestamp(email)
            if dt*delay<=0 or (0<dt<=600)!=(0<delay<=600):
                row['review'] = True
        links = [e for e in events if e.get('proxy_event_id')==proxy['event_id']]
        expected = bool(email and email['is_suspicious']=='yes' and email['user_id']==proxy['user_id']
                        and 0<dt<=600 and email['hostname']==proxy['hostname']
                        and email['port_num']==proxy['port_num']
                        and (proxy['method']=='CONNECT' or email['url_hash']==proxy['url_hash']))
        if len(links)!=int(expected):
            row['review'] = True
        for link in links:
            if not email or link['email_event_id']!=email['event_id'] or link['candidate_count']!=1:
                row['review'] = True
            row['events'].append(link)

if __name__=='__main__':
    rows=[json.loads(l) for l in open(sys.argv[1])]
    assert rows
    live=rows[0]['mode']=='live'; alerts={}
    if live:
        if any('actions' in row for row in rows):
            if len(sys.argv)!=5 or not all('actions' in row for row in rows):
                sys.exit('Usage: verify.py actions.jsonl check.csv alerts.json mail-proxy.json')
            attach(rows,sys.argv[4])
        for line in open(sys.argv[3]):
            a=json.loads(line);d=a.get('data',{})
            if d.get('lab_source')=='mail_proxy_lab' and d.get('event_id'):
                alerts.setdefault(d['event_id'],[]).append((str(a['rule']['id']),a['timestamp']))
    with open(sys.argv[2],'x') as f:
        w=csv.writer(f);w.writerow('mode case scope truth email proxy correlation verification latency_s'.split())
        for item in rows:
            assert (item['mode']=='live')==live
            case=item['case'];got=dict(email='',proxy='',correlation='');status='review' if item.get('review') else 'ok';lat=''
            for e in item['events']:
                expected=predict(e)
                found=alerts.get(e['event_id'],[]) if live else [(x,None) for x in expected]
                ids=[x for x,t in found]
                if ids!=expected:status='review'
                got[e['event_type']]=','.join(ids)
                if live and ids and e['event_type']=='correlation':
                    dt=datetime.datetime.fromisoformat
                    lat=(dt(found[0][1].replace('Z','+00:00'))-dt(e['proxy_time'])).total_seconds()
            w.writerow([item['mode'],case['case_id'],case['scope'],case['behavior_label'],*got.values(),status,lat])
