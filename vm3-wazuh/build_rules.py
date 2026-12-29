from pathlib import Path
from xml.etree import ElementTree as ET
descriptions = {
    100100: 'Phishing Email Detected - Blacklisted URL',
    100101: 'Suspicious Email Detected - URL Heuristic Match',
    100110: 'Phishing URL Access Detected - Blacklist Match',
    100111: 'Suspicious Domain Access Detected - Blacklist Match',
    100112: 'Suspicious URL Access Detected - Heuristic Match',
    100120: 'Phishing URL Access After Email Delivery - Blacklist Match',
    100121: 'Phishing Domain Access After Email Delivery - Blacklist Match',
    100122: 'Suspicious URL Access After Email Delivery - Heuristic Match',
    100123: 'Suspicious Domain Access After Email Delivery - Heuristic Match',
}
g=ET.Element('group',name='mail_proxy_phishing,')
for n,l,k,m,t in [
(100100,8,'email','blacklist',''),(100101,6,'email','heuristic',''),
(100110,12,'proxy','blacklist','full_url'),(100111,8,'proxy','blacklist','hostname'),(100112,6,'proxy','heuristic',''),
(100120,12,'correlation','blacklist','full_url'),(100121,10,'correlation','blacklist','hostname'),
(100122,8,'correlation','heuristic','full_url'),(100123,7,'correlation','heuristic','hostname')]:
    r=ET.SubElement(g,'rule',id=str(n),level=str(l))
    ET.SubElement(r,'decoded_as').text='json'
    fields=dict(lab_source='mail_proxy_lab',event_type=k,detection_method=m,is_suspicious='yes')
    if t:fields['match_type']=t
    if k=='proxy':fields['access_status']='allowed'
    if k=='correlation':fields['correlation_status']='matched'
    for name,val in fields.items():ET.SubElement(r,'field',name=name).text='^'+val+'$'
    ET.SubElement(r,'description').text = descriptions[n]
ET.indent(g)
ET.ElementTree(g).write(Path(__file__).with_name('mail_proxy_rules.xml'),encoding='unicode')
