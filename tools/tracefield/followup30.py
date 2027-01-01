"""Post-publication software verification. No participants or network calls."""
import csv, json, hashlib, subprocess, random, sys
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

def verify(path):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest()!='194268d2bb91a4e77af74f285bc886fb3718fde440937cbedb3d6cab90f1ece6':
        raise ValueError('Archive differs from the published package')
    with ZipFile(path) as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            digest,name=line.split('  ')
            if hashlib.sha256(z.read(name)).hexdigest()!=digest:raise ValueError(name)
        data=json.loads(z.read('study30/results.json'))
        rows=list(csv.DictReader(z.read('study30/decisions.csv').decode().splitlines()))
    by=Counter((r['condition'],int(r['id'])) for r in rows)
    if len(rows)!=2000 or set(by)!={(k,i) for k in data['summary'] for i in range(100)}:raise ValueError('Missing or repeated comparison')
    for k,x in data['summary'].items():
        subset=[r for r in rows if r['condition']==k]
        if any(r['eligible']!=str(x['eligible']).lower() for r in subset):raise ValueError(k)
        for col,group in [('earlier','before'),('v3','after')]:
            if any(r[col] not in ['Leans yes','Abstain'] for r in subset) or sum(r[col]=='Leans yes' for r in subset)!=x[group]:raise ValueError(k)
            for cost in data['costs']:
                total=sum(cost['review'] if r[col]=='Abstain' else cost['falseAction'] if r['eligible']=='false' else 0 for r in rows)
                if total!=cost[group]:raise ValueError(group)
    return len(rows)

def pairs():
    rng=random.Random(2718)
    for i in range(5200):
        repeat=i%2
        common=rng.random()<(.60 if repeat else .08)
        verbatim=rng.random()<(.55 if repeat else .15)
        citation=rng.random()<(.65 if repeat else .25)
        base=f'Pier {i} closed for maintenance'
        other=base if verbatim else f'Work stops arrivals at terminal {i}'
        if i>=800:yield [base+f' https://example.org/a{i}',other+(' via bulletin' if citation else '')+f' https://example.org/{"a" if common else "b"}{i}?utm_source=y']

def followup():
    result=json.loads(subprocess.check_output(['node','-e',"""
const g=require('./dist/evidence').graph,review=require('./frozen30/lab30').dependencyReview
const pairs=JSON.parse(require('fs').readFileSync(0,'utf8'))
console.log(JSON.stringify(pairs.map(p=>{
 const rows=p.map((text,i)=>({text,origin:'reported-'+i}))
 const ids=g(rows).ids
 return ids[0]===ids[1]?'linked':review(rows,ids).signals.length?'flagged':'unresolved'
})))
"""],input=json.dumps(list(pairs())).encode()))
    if len(result)!=4400:raise ValueError('Missing rows')
    return {key:{'independent':dict(Counter(batch[::2])),'repeat':dict(Counter(batch[1::2]))} for key,batch in [('previous400',result[:400]),('extension4000',result[400:])]}
if __name__=='__main__':
    if len(sys.argv)>1:print(verify(sys.argv[1]),'archived rows verified')
    output=json.dumps(followup(),sort_keys=True,indent=2)+'\n'
    if output!=Path('followup30.json').read_text():raise ValueError('Follow-up result differs')
    print(output)
