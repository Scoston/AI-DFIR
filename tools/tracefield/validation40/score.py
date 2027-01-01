from .live import sample,truth,b
import json,hashlib
from pathlib import Path
from collections import Counter
d=Path('validation40')
jobs=sample()
assert len({(p['id'],arm) for p,arm in jobs})==len(jobs)==48
assert set(Counter((p['id'][0],arm,truth(p)) for p,arm in jobs).values())=={3}
result={}
for f in sorted(d.glob('*.jsonl')):
    rows=[json.loads(line,object_pairs_hook=b.unique_object) for line in f.read_text().splitlines()]
    assert len(set(x['sha256'] for x in rows))==1
    counts={a:dict(n=0,valid=0,correct=0,length=0) for a in ['raw','prepared']}
    decisions={}; valid_labels=set()
    for (p,a),x in zip(jobs,rows,strict=True):
        assert (x['id'],x['arm'],x['model'])==(p['id'],a,f.stem)
        assert x['prompt']==b.digest(b.request_body(p,a,f.stem)['messages'])
        assert truth(p)==b.reference({'rows':b.prepare(p)})
        y=x['answer'].strip().lower()
        if y in b.CODES:valid_labels.add(y)
        c=counts[a];c['n']+=1;c['valid']+=y in b.CODES;c['correct']+=y==truth(p);c['length']+=x['finish']=='length'
        decisions.setdefault(p['id'],{})[a]=y==truth(p)
    counts['labels']=sorted(valid_labels)
    counts['gains']=sum(v['prepared'] and not v['raw'] for v in decisions.values())
    counts['losses']=sum(v['raw'] and not v['prepared'] for v in decisions.values())
    counts['logSHA256']=hashlib.sha256(f.read_bytes()).hexdigest()
    result[f.stem]=counts
assert len(result)==len(set(json.loads(f.read_text().splitlines()[0])['sha256'] for f in d.glob('*.jsonl')))==4
(d/'scores.json').write_text(json.dumps(result,indent=2)+'\n')
print(result)
