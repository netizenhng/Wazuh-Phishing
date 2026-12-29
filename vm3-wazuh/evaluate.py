import csv,sys,statistics
rows=list(csv.DictReader(open(sys.argv[1])))
if not rows or any(x['verification']!='ok' for x in rows):sys.exit('Review discrepancies before scoring')
def div(x,y):return round(x/y,5) if y else 'NA'
w=csv.writer(sys.stdout)
w.writerow('mode group config N TP FP TN FN precision recall F1 FPR avg_corr_latency_s'.split())
for group in ('main','KB1','KB2','KB3A','KB3-B','functional'):
    data=[x for x in rows if x['scope']==group or (x['scope']=='main' and x['case'].startswith(group))]
    if not data:continue
    for k in ('email','proxy','correlation'):
        pairs=[(int(r['truth']),int(bool(r[k]))) for r in data]
        tp,fp,tn,fn=[pairs.count(t) for t in [(1,1),(0,1),(0,0),(1,0)]]
        times=[float(x['latency_s']) for x in data if x['latency_s'] and k=='correlation']
        w.writerow([data[0]['mode'],group,k,len(data),tp,fp,tn,fn,div(tp,tp+fp),div(tp,tp+fn),div(2*tp,2*tp+fp+fn),div(fp,fp+tn),statistics.mean(times) if times else 'NA'])
