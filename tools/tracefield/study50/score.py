# SPDX-License-Identifier: Apache-2.0
from .infer import *
from collections import Counter
rows=cases()
assert len({p['id'] for p in rows})==32
assert set(Counter(truth(p) for p in rows).values())=={8}
weights=json.loads(Path('validation40/weights.json').read_text())
preds={};results={}
for f in sorted(Path('study50/logs').glob('*.txt')):
    ys=[]
    for line,p in zip(f.read_text().splitlines(),rows,strict=True):
        v=json.loads(line)
        assert v['id']==p['id'] and v['sha256']==weights[f.stem+'.gguf']['sha256'] and v['prompt']==b.digest(b.request_body(p,'prepared',f.stem)['messages'])
        a=v['answer'].lower().strip()
        ys.append(a if a in b.CODES else 'invalid')
    preds[f.stem]=ys
    results[f.stem]=dict(correct=sum(y==truth(p) for y,p in zip(ys,rows)),counts=dict(Counter(ys)))
assert len(results)==4
consensus=[]
for p,vs in zip(rows,zip(*preds.values())):
    votes=Counter(x for x in vs if x!='invalid')
    consensus.append((truth(p),votes.most_common(1)[0][0] if votes and max(votes.values())>=3 else 'abstain'))
out=dict(models=results,n=len(rows),answered=sum(a!='abstain' for y,a in consensus),correct=sum(a==y for y,a in consensus),wrong=sum(a!=y and a!='abstain' for y,a in consensus))
print(out)
Path('study50/models.json').write_text(json.dumps(out,indent=2)+'\n')
