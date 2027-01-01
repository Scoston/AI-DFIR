"""Run from tools/tracefield. No network or saved case access."""
import json, random, subprocess, re, time, hashlib, sys
from pathlib import Path
import numpy as np
from sklearn.linear_model import LogisticRegression

rng=random.Random(2718)
pairs=[]
truth=[]
for i in range(1200):
    repeat=i%2
    common=rng.random() < (.60 if repeat else .08)
    verbatim=rng.random() < (.55 if repeat else .15)
    citation=rng.random() < (.65 if repeat else .25)
    base=f'Pier {i} closed for maintenance'
    other=base if verbatim else f'Work stops arrivals at terminal {i}'
    pairs.append([base+f' https://example.org/a{i}',other+(' via bulletin' if citation else '')+f' https://example.org/{"a" if common else "b"}{i}?utm_source=y'])
    truth.append(repeat)
output=json.loads(subprocess.check_output(['node','study.cjs'],input=json.dumps(dict(pairs=pairs)).encode()))
rows=[]
for case in output['replay']:
    seq=case['input']
    assert case['truncated']==(len(seq)>20)
    for (stamp,expected),got in zip(seq,case['answers'],strict=True):
        ref=max((p for p in seq[-20:] if p[0]<=stamp),default=[None,None])[1]
        rows.append([len(seq),got==expected,got==ref,got is None])
assert len(rows)==975 and all(x[2] for x in rows)
features=[[flag,int(a.split(' https')[0]==b.split(' via')[0].split(' https')[0]),int('via bulletin' in b)]
          for (a,b),flag in zip(pairs,output['flags'],strict=True)]
X=np.array(features,dtype=float)
Y=np.array(truth)
m=LogisticRegression(max_iter=1000).fit(X[:800],Y[:800])
x,y=X[800:],Y[800:]
rule=lambda:x[:,0].astype(int)
model=lambda:m.predict(x)
r,p=rule(),model()
times={}
for name,fn in [('url',rule),('model',model)]:
    samples=[]
    for _ in range(101):
        start=time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns()-start)
    times[name]=np.percentile(samples[1:],[25,50,75]).tolist()
def score(v):
    return dict(correct=int(sum(v==y)),miss=int(sum((v==0)&(y==1))),false_alarm=int(sum((v==1)&(y==0))))
translations=Path('translations.tsv').read_text().splitlines()
checks=[]
for line in translations:
    lang,source,en=line.split('\t')
    checks.append([lang,*[bool(re.search(pattern,en)) for pattern in
        [r'port is closed until 6(:00)? p\.m\.',r'train (has not been|is not|was not) canceled',r'Two (roads|streets) are open']]])
result=dict(replay=sum(a[1] for a in rows),absent=sum(a[3] for a in rows),agreement=sum(a[2] for a in rows),
            url=score(r),model=score(p),fixed=int(sum((p==y)&(r!=y))),lost=int(sum((p!=y)&(r==y))),
            unlinked=int(sum((y==1)&(r==0))),linked_misses=int(sum((p==0)&(y==1)&(r==1))),
            translations=checks,weights=m.coef_[0].round(5).tolist(),intercept=round(float(m.intercept_[0]),5),
            decisions=''.join(map(str,p)),sha256=hashlib.sha256(json.dumps([pairs,truth,output,translations],sort_keys=True).encode()).hexdigest())
f=Path('results.json')
if '--record' in sys.argv:
    f.write_text(json.dumps(dict(result,ns=times),indent=2)+'\n')
saved=json.loads(f.read_text())
saved.pop('ns')
assert saved==result,'Frozen study differs'
result.pop('decisions')
print(result,times)
