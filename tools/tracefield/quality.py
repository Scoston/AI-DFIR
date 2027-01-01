"""Offline evaluation of deidentified, independently labeled results. No identities or images."""
import json, sys, math
from collections import defaultdict
from pathlib import Path

def evaluate(rows,threshold,min_count=20):
    groups=defaultdict(list)
    if not math.isfinite(threshold) or threshold<0: raise ValueError('Invalid evaluation threshold')
    for r in rows:
        kind=r['task']
        if kind not in ('translation','face','media'): raise ValueError('Unknown task')
        truth=r['truth']
        if type(truth)!=bool: raise ValueError('Boolean truth required')
        if kind=='face':
            d=r['distance']
            if d is not None and (type(d) not in (float,int) or d<0 or not math.isfinite(d)): raise ValueError('Invalid distance')
            pred=None if d is None else d<=threshold
        else: pred=r['predicted']
        if pred is not None and type(pred)!=bool: raise ValueError('Boolean prediction or null required')
        group=r['stratum'].strip()
        if not group or len(group)>64: raise ValueError('Provide a non-identifying stratum')
        groups[kind,group].append((truth,pred))
    results=[]
    for (task,group),pairs in groups.items():
        if len(pairs)<min_count:continue
        rated=[(a,b) for a,b in pairs if b is not None]
        def rate(truth):
            vals=[a!=b for a,b in rated if a==truth]
            return sum(vals)/len(vals) if len(vals)>=min_count else None
        results.append(dict(task=task,stratum=group,n=len(pairs),abstained=len(pairs)-len(rated),
                            falsePositiveRate=rate(False),falseNegativeRate=rate(True)))
    return results
if __name__=='__main__':
    print(json.dumps(evaluate(json.loads(Path(sys.argv[1]).read_text()),float(sys.argv[2])),indent=2))
