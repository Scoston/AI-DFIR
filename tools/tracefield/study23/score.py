"""Python 3.10+, standard library only. Run with python score.py --verify."""
import csv,hashlib,json,sys
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parent
CODES=['open','closed','conflict','insufficient']
IDS=[f'{g}{i:03d}' for g in 'BR' for i in range(1,13)]
NAMES=['GPT-6 Luna','Claude Haiku 5.5','Gemini Helium','Llama 4 Maverick follow-up']
def check(s):
    # Browser transcription check, not a signature
    n=0
    for c in s:n=(n*31+ord(c))%2**32
    return n
def classify(line):
    latest={}
    for item in line.split(';'):
        link,origin,value,*times=item.split(',')
        collected,entered,start,end=map(int,times)
        if collected>12 or entered>12 or not start<=12<end:continue
        latest.setdefault(link,{}).setdefault(collected,[]).append((origin,value))
    reports=[pair for versions in latest.values() for pair in versions[max(versions)]]
    if len({v for _,v in reports})>1:return 'conflict'
    if len({o for o,_ in reports})<2:return 'insufficient'
    return {'C':'closed','O':'open'}[reports[0][1]]
def compute():
    prompt=(ROOT/'prompt.txt').read_text().rstrip('\n')
    if check(prompt)!=3683736251:raise ValueError('Prompt transcription mismatch')
    questions=[x.split(' ',1) for x in prompt.splitlines()[1:]]
    if [i for i,q in questions]!=IDS:raise ValueError('Cases')
    key={i:classify(q) for i,q in questions}
    with (ROOT/'responses.csv').open() as f:
        header,*rows=csv.reader(f)
    if header!=['case']+NAMES or [r[0] for r in rows]!=IDS or any(len(r)!=5 for r in rows):raise ValueError('Submission')
    result={'reference':key,'counts':dict(Counter(key.values())),'firstTurn':{},'followUp':{}}
    for j,(name,expected) in enumerate(zip(NAMES,[1701987356,2009088371,2009088371,1559207213]),1):
        predictions={r[0]:r[j] for r in rows}
        if check('\n'.join(k+' '+v for k,v in predictions.items()))!=expected:raise ValueError('Response transcription mismatch')
        errors=[k for k in IDS if key[k]!=predictions[k]]
        unsupported=[k for k in errors if key[k] in CODES[2:] and predictions[k] in CODES[:2]]
        matrix=[[sum(key[k]==a and predictions[k]==b for k in IDS) for b in CODES] for a in CODES]
        score=dict(valid=24,correct=24-len(errors),baseCorrect=12-sum(k.startswith('B') for k in errors),
                   revisionCorrect=12-sum(k.startswith('R') for k in errors),errors=errors,unsupported=unsupported,matrix=matrix)
        if j==4:
            result['firstTurn']['Llama 4 Maverick']=dict(valid=0,correct=None,reason='Code and explanation, no classification list')
            result['followUp'][name]=score
        else:result['firstTurn'][name]=score
    result['matrixOrder']=CODES
    return result
if __name__=='__main__':
    data=compute()
    if '--verify' in sys.argv:
        if json.loads((ROOT/'scores.json').read_text())!=data:raise ValueError('Score mismatch')
        for line in (ROOT/'SHA256SUMS').read_text().splitlines():
            sha,name=line.split('  ',1)
            if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=sha:raise ValueError(name)
        print('Verified transcript checks, scores and archive files')
    else:print(json.dumps(data,indent=2))
