# SPDX-License-Identifier: Apache-2.0
from bank import cases,base,digest
from collections import Counter,defaultdict
from itertools import combinations
import numpy as np
import json,re
bank=list(cases())
assert digest(bank)==(base/'freeze.txt').read_text().strip()
labels=['open','closed','conflict','unknown']
def parse(prompt):
    target=re.search(r'At (\d+):00',prompt)[1]
    states=set(re.findall(r'\b'+target+r':00 (open|closed)\b',prompt.split('Reports: ')[1]))
    return 'conflict' if len(states)>1 else next(iter(states),'unknown')
assert len(bank)==len({x['prompt'] for x in bank})==2400
assert all(parse(x['prompt'])==x['truth'] for x in bank)
def score():
    rows=defaultdict(dict)
    for path in sorted(base.glob('*.jsonl')):
        for line in path.read_text().splitlines():
            x=json.loads(line)
            m,i,v=x['model'],x['id'],x['answer']
            assert i not in rows[m]
            rows[m][i]=v if v in labels else 'invalid'
    assert len(rows)==8 and all(set(values)==set(range(48)) for values in rows.values())
    models=sorted(rows)
    truth=[x['truth'] for x in bank[:48]]
    assert set(Counter(truth).values())=={12}
    stats={}
    errors=[]
    for model in models:
        guesses=[rows[model][i] for i in range(48)]
        e=np.array([int(y!=v) for y,v in zip(truth,guesses)])
        errors.append(e)
        stats[model]=dict(correct=int(48-e.sum()),invalid=guesses.count('invalid'),predictions=dict(Counter(guesses)),byClass={label:sum(v==label==y for y,v in zip(truth,guesses)) for label in labels})
    pairs=[]
    for i,j in combinations(range(8),2):
        a,b=errors[i],errors[j]
        pairs.append([models[i],models[j],float(np.corrcoef(a,b)[0,1]) if a.std() and b.std() else None])
    votes=[]
    for i in range(48):
        c=Counter(r[i] for r in rows.values() if r[i]!='invalid')
        order=c.most_common()
        votes.append(order[0] if order and (len(order)==1 or order[0][1]>order[1][1]) else ('tie',0))
    thresholds={}
    for k in range(1,9):
        correct=sum(n>=k and y==v for y,(v,n) in zip(truth,votes))
        answered=sum(n>=k for _,n in votes)
        thresholds[k]=dict(correct=correct,wrong=answered-correct,held=48-answered)
    # Paired 4-case block bootstrap. Conditional on the template and model set.
    matrix=np.array(errors)
    blocks=(1-matrix).reshape(8,12,4).mean(axis=(0,2))
    means=np.random.default_rng(630001).choice(blocks,size=(10000,12)).mean(axis=1)
    return dict(cases=48,bankDigest=digest(bank),ruleMatches=2400,correct=int(384-matrix.sum()),invalid=sum(s['invalid'] for s in stats.values()),byModel=stats,thresholds=thresholds,correlations=pairs,blockInterval=np.quantile(means,[.025,.975]).tolist())
if __name__=='__main__':
    print(json.dumps(score(),indent=2))
