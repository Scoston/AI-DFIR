# SPDX-License-Identifier: Apache-2.0
"""Allocation and endpoint rehearsal only. No real participants or enrollment."""
from itertools import product
from collections import Counter
import random,json
def schedule(seed):
    rng=random.Random(seed)
    # Counterbalance 8 conditions within each participant. Never repeat a case per participant.
    conditions=list(product(['point','interval'],['neutral','persuasive'],['single','competing']))
    rng.shuffle(conditions)
    plan=[]
    for i in range(8):
        ids=list(range(48))
        rng.shuffle(ids)
        plan.extend(dict(subject=i,case=c,condition=conditions[(c+i)%8],position=j) for j,c in enumerate(ids))
    return plan
def endpoints(r):
    if r['seconds']<0 or not 0<=r['confidence']<=1:raise ValueError('range')
    late=r['seconds']>r['limit']
    correct=r['final']==r['truth']
    return dict(timeout=late,correctOnTime=correct and not late,
                harmfulSwitch=not late and r['initial']==r['truth']!=r['final']==r['advice'],
                brier=(r['confidence']-correct)**2)
if __name__=='__main__':
    rows=schedule(63)
    assert len(set((r['subject'],r['case']) for r in rows))==384
    assert set(Counter((r['subject'],r['condition']) for r in rows).values())=={6}
    assert set(Counter((r['case'],r['condition']) for r in rows).values())=={1}
    test=dict(initial='A',truth='A',final='B',advice='B',seconds=20,limit=30,confidence=.9)
    assert endpoints(test)['harmfulSwitch'] and endpoints(test)['brier']==.81
    assert not endpoints(dict(test,seconds=31))['harmfulSwitch']
    print(json.dumps(dict(participants=0,syntheticAssignments=len(rows),conditions=8,perCondition=48)))
