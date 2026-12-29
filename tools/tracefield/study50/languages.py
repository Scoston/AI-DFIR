"""Tatoeba aligned pairs via ManyThings. Keep only identifiers, hashes and derived labels."""
import hashlib,zipfile,subprocess,json,re,sys
from pathlib import Path
from collections import Counter
sources={}; pairs={}; ambiguity=set()
pattern=re.compile(r"^(?:(?:the|a|this|that|our|my) [a-z -]{1,35}|it|they|we)(?: is| are|'s|'re) (?:still |now |currently )?(open|closed|shut)(?: (?:now|today|at present))?\.$",re.I)
for lang,code in zip('ar de es fr ru zh'.split(),'ara deu spa fra rus cmn'.split()):
    f=Path(sys.argv[1],code+'.zip')
    sources[lang]=dict(url=f'https://www.manythings.org/anki/{code}-eng.zip',sha256=hashlib.sha256(f.read_bytes()).hexdigest())
    with zipfile.ZipFile(f) as z,z.open(code+'.txt') as stream:
        for line in stream:
            fields=line.decode().strip().split('\t')
            if len(fields)!=3:continue
            en,t,attr=fields
            m=pattern.fullmatch(en)
            if not m or re.search(r'\b(not|never|no|if|when|whether|was|which|that is|think|wish|hope|said|maybe|probably)\b',en,re.I):continue
            y='open' if m[1].lower()=='open' else 'closed'
            ids=re.findall(r'#(\d+)',attr)
            assert len(ids)==2
            for l,x,i in [('en',en,ids[0]),(lang,t,ids[1])]:
                k=l,x.casefold()
                if k in pairs and pairs[k][0]!=y:ambiguity.add(k)
                pairs.setdefault(k,(y,x,i,ids[0]))
for k in ambiguity:del pairs[k]
js="const m=require('./dist/review40.js'),a=require('./dist/assurance.js');console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0,'utf8')).map(s=>a.context(s,m.classify))))"
labels=json.loads(subprocess.check_output(['node','-e',js],input=json.dumps([v[1] for v in pairs.values()]).encode()))
rows=[]; counts={}
for ((l,_),(y,x,i,src)),p in zip(pairs.items(),labels,strict=True):
    rows.append([l,i,src,y,p])
    c=counts.setdefault(l,Counter());c['n']+=1;c[y]+=1
    c['correct' if y==p else 'abstained' if p=='uncertain' else 'opposite']+=1
assert len(counts)==7 and all(c['n']==c['correct']+c['abstained']+c['opposite'] for c in counts.values())
from collections import defaultdict
baseline=json.loads(Path('validation40/languages.json').read_text())
assert sources==baseline['sources']
groups=defaultdict(list)
for l,i,src,y,p in rows:groups[src].append((l,y,p))
aligned=[g for g in groups.values() if len(set(x[0] for x in g))>1]
print(len(aligned),sum(len(g) for g in aligned),counts)

Path('study50/languages.json').write_text(json.dumps(dict(sources=sources,ambiguities=len(ambiguity),counts=counts,columns=['language','Tatoeba ID','English ID','proxy','suggestion'],rows=rows),ensure_ascii=False)+'\n')
