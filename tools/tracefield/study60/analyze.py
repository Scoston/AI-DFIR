# SPDX-License-Identifier: Apache-2.0
"""Retrospective analysis and seeded stress tests. Execute python -m study60.analyze."""
from study50.infer import cases,truth,b
from pathlib import Path
from collections import Counter,defaultdict
from statistics import mean,correlation
from itertools import combinations
import random,json,math
def load(path):return json.loads(Path(path).read_text())
def rates(rows):
    return dict(n=len(rows),coverage=len(rows)/32,error=mean(rows) if rows else None)
def evaluate():
    rows=cases()
    models={}
    for f in sorted(Path('study50/logs').glob('*.txt')):
        answers=[json.loads(x) for x in f.read_text().splitlines()]
        assert [x['id'] for x in answers]==[x['id'] for x in rows]
        models[f.stem]=[a['answer'].lower().strip() for a in answers]
    errors={k:[int(y!=truth(x)) for x,y in zip(rows,v)] for k,v in models.items()}
    pairs={k+' / '+l:correlation(a,c) if min(len(set(a)),len(set(c)))>1 else None for (k,a),(l,c) in combinations(errors.items(),2)}
    risk={}
    for votes in range(1,5):
        wrong=[]
        for p,*preds in zip(rows,*models.values()):
            counts=Counter(x for x in preds if x in b.CODES)
            if counts and max(counts.values())>=votes:
                wrong.append(int(counts.most_common(1)[0][0]!=truth(p)))
        risk[votes]=rates(wrong)
    lang=load('study50/languages.json')
    aligned=defaultdict(list)
    for code,_,key,proxy,pred in lang['rows']:aligned[key].append(pred)
    groups=[v for v in aligned.values() if len(v)>1]
    return dict(errorCorrelation=pairs,voteThreshold=risk,alwaysOpen=rates([int(truth(x)!='open') for x in rows]),
        alignedGroups=len(groups),mixedAbstention=sum('uncertain' in v and len(set(v))>1 for v in groups),languageCounts=lang['counts'])
def simulation():
    r=random.Random(601)
    decay=[];drift=[];past=[];queue=[];age=0
    for i in range(2000):
        p=.9 if i<1000 else .4
        y=int(r.random()<p)
        forecast=(1+sum(past[-50:]))/(2+len(past[-50:]))
        queue.append((forecast,y))
        past.append(y)
        if i>=1000:drift.append(((forecast-y)**2,(.9-y)**2))
    for t in range(0,181,15):
        # Two-state process with a 10% flip chance per interval.
        lost=[sum(r.random()<.10 for _ in range(t//15))%2 for _ in range(2000)]
        decay.append(dict(minutes=t,observedError=mean(lost),wouldHold=t>15))
    return dict(seed=601,ageStress=decay,postShiftBrier=list(map(mean,zip(*drift))),
        meanAbsoluteCalibrationGap=sum(abs(sum(p-y for p,y in queue if int(p*10)==k)) for k in range(10))/len(queue))
def imagery(root):
    from PIL import Image
    import numpy as np,hashlib
    from scipy.ndimage import median_filter
    tiles=[]
    for row in load('study50/imagery.json')['rows']:
        files=[Path(root)/(k+'_'+row['tile']+'.png') for k in ('A','B','label')]
        assert [hashlib.sha256(f.read_bytes()).hexdigest() for f in files]==row['sha256']
        a,c=[np.array(Image.open(f).convert('RGB'),float) for f in files[:2]]
        y=np.array(Image.open(files[2]).convert('L'))>0
        assert a.shape==c.shape and a.shape[:2]==y.shape
        diff=c-a
        score=median_filter(abs(diff-np.median(diff,axis=(0,1))).mean(axis=2),size=5)
        tiles.append((row['tile'],y,abs(diff).mean(axis=2),score))
    def count(items,idx,t):
        hits=fp=miss=0
        for rec in items:
            y=rec[1];mask=rec[idx]>=t
            hits+=int((mask&y).sum());fp+=int((mask&~y).sum());miss+=int((~mask&y).sum())
        return dict(tp=hits,fp=fp,fn=miss,precision=hits/max(1,hits+fp),recall=hits/max(1,hits+miss),iou=hits/max(1,hits+miss+fp))
    train=[r for r in tiles if not r[0].startswith('test')]
    test=[r for r in tiles if r[0].startswith('test')]
    threshold=max(range(15,121,5),key=lambda t:count(train,3,t)['iou'])
    return dict(development=len(train),test=len(test),threshold=threshold,baseline=count(test,2,45),normalized=count(test,3,threshold))
if __name__=='__main__':
    import sys
    result={**evaluate(),**simulation(),'imagery':imagery(sys.argv[1])}
    Path('study60/results.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(result['voteThreshold'],result['imagery'],result['mixedAbstention'],result['postShiftBrier'])
