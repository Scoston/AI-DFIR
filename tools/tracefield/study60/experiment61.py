# SPDX-License-Identifier: Apache-2.0
"""Controlled sensitivity analyses. No field observations or human decisions."""
import json,random,statistics,math
from pathlib import Path
from collections import Counter
from itertools import product
rows=json.loads(Path(__file__).with_name('labels.json').read_text())
assert len(set(r['id'] for r in rows))==len(rows)==32
# Group models with identical retrospective error sequences (oracle diagnostic).
models=list(rows[0]['answers'])
patterns={m:tuple(r['answers'][m]!=r['truth'] for r in rows) for m in models}
def replay(group,k):
    out=Counter(correct=0,wrong=0,held=0)
    for r in rows:
        votes={(patterns[m] if group else m,v) for m,v in r['answers'].items() if v!='invalid'}
        ranked=Counter(v for _,v in votes).most_common()
        if not ranked or ranked[0][1]<k or len(ranked)>1 and ranked[0][1]==ranked[1][1]:out['held']+=1
        else:out['correct' if ranked[0][0]==r['truth'] else 'wrong']+=1
    return out
# Three independent binary reporters. Repeat reporter one, preserving its errors.
def copies(n):
    return sum(math.prod(.8 if bit else .2 for bit in bits) for bits in product([0,1],repeat=3)
               if n*bits[0]+sum(bits[1:])<(n+2)/2)
# Independent binary flip trials. Exact age-adjusted forecast vs persisting last state.
def simulate(seed,q):
    rng=random.Random(seed);a=[]
    for trial in range(2000):
        y=1
        for step in range(1,9):
            if rng.random()<q:y=1-y
            p=(1+(1-2*q)**step)/2
            a.append(((p-y)**2,(1-y)**2))
    return [statistics.mean(v) for v in zip(*a)]
def results():
    data={'limits':'Retrospective grouping uses labels. Synthetic processes have known parameters. No estimates of field performance.',
    'RQ16_22':{str(k):{'votes':replay(False,k),'oracle_error_groups':replay(True,k)} for k in (1,2,3,4)},
    'RQ17_24':{str(n):{'majority_error':round(copies(n),5),'collapsed_error':round(copies(1),5)} for n in (1,3,5,9)},
    'RQ19_30':{},'RQ29':[]}
    for q in (.01,.1,.25):
        samples=[simulate(seed,q) for seed in range(10)]
        data['RQ19_30'][str(q)]={'age_model_vs_persistence_mean_brier':[statistics.mean(v) for v in zip(*samples)],'per_seed':samples}
    for prior,accuracy in product((.5,.7,.95),(.6,.8,.99)):
        residual=min(prior*accuracy,(1-prior)*(1-accuracy))+min(prior*(1-accuracy),(1-prior)*accuracy)
        data['RQ29'].append({'prior':prior,'symmetric_test_accuracy':accuracy,'break_even_cost_per_unit_error_loss':round(min(prior,1-prior)-residual,6)})
    assert data['RQ16_22']['3']['votes']==dict(correct=8,wrong=16,held=8)
    assert data['RQ17_24']['1']['majority_error']==.104
    assert data['RQ17_24']['3']['majority_error']==.2
    assert data['RQ29'][1]['break_even_cost_per_unit_error_loss']==.3
    return data
if __name__=='__main__':print(json.dumps(results(),indent=2,sort_keys=True))
