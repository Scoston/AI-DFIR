# SPDX-License-Identifier: Apache-2.0
import json,sys,collections,random
from pathlib import Path
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parent/'study63'))
from bank import cases,digest,base
bank=list(cases())
assert digest(bank)==(base/'freeze.txt').read_text().strip()
truth=[r['truth'] for r in bank[:48]]
old,new={},{}
for folder,out in [(base,old),(root,new)]:
 for f in sorted(folder.glob('*.jsonl')):
  for x in map(json.loads,f.read_text().splitlines()):
   k=(x.get('model',f.stem),x['id'])
   assert k not in out
   out[k]=x['answer']
assert set(old)==set(new) and len(old)==384
models=sorted(set(m for m,i in old))
assert len(models)==8
def counts(d):
 return dict(correct=sum(v==truth[i] for (m,i),v in d.items()),invalid=sum(v not in truth for v in d.values()),confusion={t:dict(collections.Counter(v for (m,i),v in d.items() if truth[i]==t)) for t in sorted(set(truth))})
def vote(a):
 c=collections.Counter(v for v in a if v in truth).most_common()
 return c[0] if c and (len(c)==1 or c[0][1]>c[1][1]) else ('hold',0)
def ensemble(d,family):
 ranked=[]
 for i,t in enumerate(truth):
  a=[d[m,i] for m in models]
  if family:a=[vote([d[m,i] for m in models if m.lower().startswith(g)])[0] for g in ['qwen','smol','llama']]
  v,n=vote(a)
  if n:ranked.append((-n,i,int(v==t)))
 return sorted(ranked)
def analyze(d):
 a,b=[ensemble(d,f) for f in [False,True]]
 n=min(len(a),len(b))
 return dict(**counts(d),matchedCoverage=n,rawCorrect=sum(x[2] for x in a[:n]),familyCorrect=sum(x[2] for x in b[:n]),thresholds={k:[sum(z for s,i,z in a if -s>=k),sum(1-z for s,i,z in a if -s>=k),48-sum(-s>=k for s,i,z in a)] for k in range(1,9)})
delta=[sum(int(new[m,i]==truth[i])-int(old[m,i]==truth[i]) for m in models for i in range(j,j+4)) for j in range(0,48,4)]
rng=random.Random(70)
boot=sorted(sum(rng.choices(delta,k=12))/384 for _ in range(10000))
res=dict(baseline=analyze(old),grammar=analyze(new),delta95=[boot[250],boot[9749]],gainsFromInvalid=sum(old[k]=='invalid' and new[k]==truth[k[1]] for k in new),validChanged=sum(old[k]!='invalid' and new[k]!=old[k] for k in new),models={m:[counts({k:v for k,v in d.items() if k[0]==m})['correct'] for d in [old,new]] for m in models})
print(res)
(root/'results.json').write_text(json.dumps(res,indent=2)+'\n')
