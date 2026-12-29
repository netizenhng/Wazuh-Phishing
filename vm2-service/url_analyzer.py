import ctypes as c, ipaddress, hashlib
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parent
lib=c.CDLL("libpsl.so.5")
lib.psl_builtin.restype=c.c_void_p
ctx=lib.psl_builtin()
reg=lib.psl_registrable_domain
reg.argtypes=[c.c_void_p,c.c_char_p]
reg.restype=c.c_char_p
if not ctx: raise RuntimeError("Missing PSL")
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def fields(target,connect=False):
    p=urlsplit(('//' if connect else '')+target)
    if not connect and p.scheme not in ('http','https'): raise ValueError('scheme')
    h=(p.hostname or '').lower().rstrip('.').encode('idna').decode()
    if not h or any(x.isspace() for x in h): raise ValueError('host')
    port=p.port or (443 if p.scheme=='https' else 80)
    host='['+h+']' if ':' in h else h
    if connect:
        if not p.port or p.path or p.query or p.username: raise ValueError('authority')
        return h,port,None,None
    origin=p.scheme+'://'+host+('' if port=={'http':80,'https':443}[p.scheme] else ':'+str(port))
    return h,port,origin,sha(origin+(p.path or '/')+('?' + p.query if p.query else ''))
class Analyzer:
    def __init__(self,root=ROOT):
        self.bl,self.hosts,self.short=[set((root/f).read_text().splitlines()) for f in ('blacklist.txt','blacklist_hosts.txt','shorteners.txt')]
    def analyze(self,target,connect=False):
        h,port,origin,key=fields(target,connect)
        try: ipaddress.ip_address(h); ip=1
        except ValueError: ip=0
        domain=None if ip else reg(ctx,h.encode())
        n=h.count('.')-domain.count(b'.') if domain else 0
        hy=h.count('-')
        short=int(h in self.short)
        hostmatch=f'{h}:{port}' in self.hosts
        hit=hostmatch if connect else key in self.bl
        reasons=[name for name,flag in [('blacklist_host_match' if connect else 'blacklist_match',hit),('ip_host',ip),('multiple_hyphens',hy>=2),('url_shortener',short),('multiple_subdomains',n>=3)] if flag]
        yn=lambda b:'yes' if b else 'no'
        return dict(hostname=h,port_num=port,url_origin=origin,url_hash=key,ip_host=ip,hyphen_count=hy,subdomain_count=n,shortening_service=short,blacklist_match=None if connect else yn(hit),blacklist_host_match=yn(hostmatch),is_suspicious=yn(reasons),reasons=','.join(reasons) or 'none',detection_method='blacklist' if hit else 'heuristic' if reasons else 'none')
