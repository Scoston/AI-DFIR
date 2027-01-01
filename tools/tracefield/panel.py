"""Compare two separately locked examiner folders using blind_media.py."""
from blind_media import score
from pathlib import Path
import json,sys

def compare(key,a,b):
    if a.samefile(b): raise ValueError('Separate submissions required')
    results=[score(key,r) for r in (a,b)]
    x,y=[json.loads(r.read_text()) for r in (a,b)]
    if not x: raise ValueError('No responses')
    pairs=[(x[n],y[n]) for n in x if 'abstain' not in (x[n],y[n])]
    k=len(pairs)
    agree=sum(i==j for i,j in pairs)
    chance=sum(sum(i==c for i,j in pairs)*sum(j==c for i,j in pairs) for c in ['altered','original'])
    return dict(examiners=results,total=len(x),bothRated=k,excluded=len(x)-k,
                agreement=agree/k if k else None,kappa=(agree*k-chance)/(k*k-chance) if k*k!=chance else None)

if __name__=='__main__':
    print(json.dumps(compare(*(Path(x) for x in sys.argv[1:]))))
