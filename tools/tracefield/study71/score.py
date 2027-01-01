# SPDX-License-Identifier: Apache-2.0
import sys,json,itertools,collections
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'study63'))
from bank import cases,base,digest
bank=list(cases())
assert digest(bank)==(base/'freeze.txt').read_text().strip()
truth=[r['truth'] for r in bank[:48]]
out={}
for path in sorted(here.glob('*.jsonl')):
 rows=list(map(json.loads,path.read_text().splitlines()))
 a={(r['language'],r['id']):r['answer'] for r in rows}
 langs=['en','ru','zh']
 assert len(rows)==144 and set(a)==set(itertools.product(langs,range(48)))
 result={}
 for l in langs:
  result[l]={'correct':sum(a[l,i]==t for i,t in enumerate(truth)),'byTruth':{y:dict(collections.Counter(a[l,i] for i,t in enumerate(truth) if t==y)) for y in sorted(set(truth))}}
 result['allAgree']=sum(len({a[l,i] for l in langs})==1 for i in range(48))
 result['allRight']=sum(all(a[l,i]==t for l in langs) for i,t in enumerate(truth))
 result['changed']={x+'-'+y:sum(a[x,i]!=a[y,i] for i in range(48)) for x,y in itertools.combinations(langs,2)}
 out[path.stem]=result
assert out
(here/'results.json').write_text(json.dumps(out,indent=2)+'\n')
print(out)
