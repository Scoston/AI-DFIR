"""Blinded replay interoperability challenge. Uses only synthetic reports."""
from pathlib import Path
import argparse,json,random,hashlib,secrets,subprocess
def dump(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def hashof(obj):
    return hashlib.sha256(dump(obj).encode()).hexdigest()
def write(path,obj):
    with path.open('x') as out: out.write(dump(obj)+'\n')
def make(seed):
    rng=random.Random(seed)
    tests=[]
    for i in range(240):
        reports=[]
        for j in range(2+i%7):
            c=rng.randint(2,8)
            v=rng.randint(0,3)
            reports.append(dict(link='https://example.invalid/record',text=rng.choice(['open','closed','limited']),
                effective=v,until=v+rng.randint(1,7),collected=c,ingested=c+rng.randint(0,4)))
        rng.shuffle(reports)
        tests.append(dict(id=i,rows=reports,known=rng.randint(4,10),valid=rng.randint(1,6),entered=rng.randint(5,12)))
    return tests
def oracle(tests):
    out=[]
    for case in tests:
        valid=[x for x in case['rows'] if x['effective']<=case['valid']<x['until'] and x['collected']<=case['known'] and x['ingested']<=case['entered']]
        last=max([r['collected'] for r in valid],default=-1)
        out.append(sorted(set(r['text'] for r in valid if r['collected']==last)))
    return out
def execute(tests):
    return json.loads(subprocess.check_output(['node','-e',"""
const cases=JSON.parse(require('fs').readFileSync(0,'utf8')),L=require('./dist/ledger.js')
const time=n=>new Date(n*1000).toISOString()
console.log(JSON.stringify(cases.map(c=>{
 const l=L.create()
 l.append(c.rows.map(r=>({...r,effective:time(r.effective),until:time(r.until),collected:time(r.collected),ingested:time(r.ingested)})))
 return [...new Set(l.asOf(c.known*1000,c.valid*1000,c.entered*1000).map(r=>r.text))].sort()
})))
"""],input=dump(tests).encode()))
def baseline(tests):
    # Comparator isolates the tie policy by applying the same three eligibility rules.
    answers=[]
    for c in tests:
        latest=None
        for r in c['rows']:
            if r['collected']>c['known'] or r['ingested']>c['entered'] or not r['effective']<=c['valid']<r['until']:continue
            if latest is None or r['collected']>=latest['collected']: latest=r
        answers.append([latest['text']] if latest else [])
    return answers

def score(tests,answers):
    truth=oracle(tests)
    if len(truth)!=len(answers):raise ValueError('Incomplete submission')
    return dict(cases=len(tests),exact=sum(a==b for a,b in zip(truth,answers)),empty=sum(not x for x in truth),
                mixed=sum(len(x)>1 for x in truth),input=hashof(tests),submission=hashof(answers))
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('action',choices=['verify','prepare','run','score'])
    a.add_argument('path',nargs='?',type=Path)
    a.add_argument('answer',nargs='?',type=Path)
    args=a.parse_args()
    if args.action=='verify':
        cases=make(2048)
        result=score(cases,execute(cases))
        if result['exact']!=240: raise SystemExit('Replay disagreement')
        old=baseline(cases)
        for t in cases:t['rows'].reverse()
        reverse=score(cases,execute(cases))
        if reverse['submission']!=result['submission']:raise SystemExit('Order-dependent results')
        print(json.dumps(dict(result,reverseExact=reverse['exact'],lastWinsOrderChanges=sum(a!=b for a,b in zip(old,baseline(cases)))),indent=2))
    elif args.action=='prepare':write(args.path,make(secrets.randbits(64)))
    elif args.action=='run':
        cases=json.loads(args.path.read_text())
        write(args.answer,dict(input=hashof(cases),answers=execute(cases)))
    else:
        cases=json.loads(args.path.read_text())
        out=json.loads(args.answer.read_text())
        if hashof(cases)!=out['input']:raise ValueError('Different input packet')
        print(json.dumps(score(cases,out['answers'])))
