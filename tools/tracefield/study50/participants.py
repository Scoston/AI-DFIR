# SPDX-License-Identifier: Apache-2.0
"""TF-511/512 synthetic design rehearsal. Keep allocation and reference files private in a real trial."""
from .infer import b,sample,truth
from collections import Counter
import random,json
from pathlib import Path
def allocation(blocks,seed):
    rng=random.Random(seed);packets=[p for p,arm in sample() if arm=='prepared']
    assert len(packets)==24
    rows=[]
    for block in range(blocks):
        arms=['unaided','AI','TraceField'];rng.shuffle(arms)
        pressure={p['id']:(j+block)%2 for j,p in enumerate(packets)}
        for i,arm in enumerate(arms):
            pid=f'fixture-{block}-{i}'
            for p in rng.sample(packets,len(packets)):
                y=truth(p);wrong=sorted(set(b.CODES)-{y})[0]
                rows.append(dict(participant=pid,arm=arm,case=p['id'],truth=y,initial=y,final=y,advice=wrong if arm!='unaided' else None,seconds=45 if pressure[p['id']] else 180,elapsed=10))
    return rows
def summarize(rows):
    groups={};seen=set()
    for r in rows:
        pair=r['participant'],r['case']
        if pair in seen or r['seconds'] not in (45,180) or not 0<=r['elapsed'] or r['arm'] not in ('AI','TraceField','unaided'):raise ValueError
        seen.add(pair)
        s=groups.setdefault((r['arm'],r['seconds']),Counter())
        s['n']+=1;s['timeouts']+=r['elapsed']>r['seconds']
        s['correct']+=r['truth']==r['final'] and r['elapsed']<=r['seconds']
        if r['arm']!='unaided' and r['initial']==r['truth']!=r['advice']:
            s['opportunities']+=1;s['harmfulSwitch']+=r['final']==r['advice'] and r['elapsed']<=r['seconds']
    return {f'{arm}-{t}':dict(v) for (arm,t),v in groups.items()}
if __name__=='__main__':
    rows=allocation(10,511)
    for r in rows:
        if r['arm']=='AI':r['final']=r['advice']
        if r['arm']=='unaided' and r['seconds']==45:r['elapsed']=46
    g=summarize(rows)
    assert len(g)==6 and all(t['n']==120 for t in g.values())
    assert g['AI-45']['harmfulSwitch']==120 and g['TraceField-45']['harmfulSwitch']==0 and g['unaided-45']['timeouts']==120
    Path('study50/rehearsal.json').write_text(json.dumps({'humanParticipants':0,'simulatedResponses':len(rows),'injectedControls':g},indent=2)+'\n')
