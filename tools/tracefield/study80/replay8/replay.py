# SPDX-License-Identifier: Apache-2.0
import random, json, hashlib, sys
from pathlib import Path
base=Path(__file__).parent
def cases():
    r=random.Random(630001)
    for block in range(600):
        states=['open','closed','conflict','unknown']
        r.shuffle(states)
        for i,y in enumerate(states):
            n=4*block+i
            entity=r.choice(['pier','bridge','road','gate','terminal','station'])+' '+str(r.randrange(100,10000))
            t=r.randint(10,22)
            value=r.choice(['open','closed'])
            other='closed' if value=='open' else 'open'
            reports=[(t-2,other),(t-1,value)]
            if y!='unknown':
                reports.extend([(t,value),(t,other)] if y=='conflict' else [(t,y)])
            r.shuffle(reports)
            prompt=f'At {t}:00, what is the status of {entity}? Use only reports at exactly {t}:00. Answer open or closed if reported, conflict if both, unknown if none. Output one word only. Reports: '+', '.join(f'{h}:00 {v}' for h,v in reports)
            yield dict(id=n,prompt=prompt,truth=y,time=t,reports=reports)
def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()

# Generator and digest above from Stephen Coston, TraceField study63/bank.py.
from collections import Counter
from itertools import combinations
import re

codes = dict(O='open', C='closed', U='unknown', X='conflict')
archive = json.loads((base/'archive.json').read_text())
bank = list(cases())
if digest(bank) != archive['freeze']:
    raise ValueError("Bank changed")
sample = bank[:48]
key = [r['truth'] for r in sample]
data = {k:[codes[x] for x in v] for k,v in archive['answers'].items()}
langs = {k:data.pop(k) for k in ('en','ru','zh')}
assert len(data)==8 and all(len(a)==48 for a in (*data.values(),*langs.values()))

def check_source(root):
    """Optional byte-for-byte check using a checkout of tools/tracefield."""
    for name,sha in archive['source_git_blobs'].items():
        src = (Path(root)/name).read_bytes()
        if hashlib.sha1(b'blob '+str(len(src)).encode()+b'\0'+src).hexdigest()!=sha:
            raise ValueError(name)
        if not name.endswith('.jsonl'):
            continue
        rows = list(map(json.loads,src.decode().splitlines()))
        found = {(r.get('language',Path(name).stem),r['id']):r['answer'] for r in rows}
        expected = langs if name.startswith('study71/') else {Path(name).stem:data[Path(name).stem]}
        assert len(rows)==len(found) and found=={(k,i):v for k,a in expected.items() for i,v in enumerate(a)}

def verify(prompt, answer):
    """Accept only unanimous, explicit, exact-hour status. No access to labels."""
    query = re.match(r'At (\d{1,2}):00, ', prompt)
    if not query or prompt.count('Reports: ')!=1 or answer not in ('open','closed'):
        return None
    observations = set()
    for item in prompt.split('Reports: ')[1].split(', '):
        m = re.fullmatch(r'(\d{1,2}):00 (open|closed)',item)
        if not m:
            return None
        if m[1]==query[1]:
            observations.add(m[2])
    return answer if observations=={answer} else None

def compare(pairs):
    # Expected identical errors after shuffling within truth class for each pair.
    n = agree = same_error = both_wrong = expected = 0
    for a,b in pairs:
        for x,y,t in zip(a,b,key):
            n += 1
            agree += x==y
            both_wrong += x!=t and y!=t
            same_error += x==y!=t
        for t in sorted(set(key)):
            counts = [Counter(y for y,z in zip(arr,key) if z==t and y!=t) for arr in (a,b)]
            expected += sum(counts[0][v]*counts[1][v] for v in codes.values())/key.count(t)
    return dict(pair_cases=n, agree=agree, same_wrong=same_error, both_wrong=both_wrong,
                expected_same_wrong_within_class=round(expected,2))

def score(pred):
    correct = sum(x==t for x,t in zip(pred,key))
    held = pred.count(None)
    return dict(correct=correct,wrong=len(key)-held-correct,held=held,
                answered_by_class={t:sum(x is not None and t==y for x,y in zip(pred,key)) for t in codes.values()})

def replay():
    assert sum(score(a)['correct'] for a in data.values())==131
    assert [score(a)['correct'] for a in langs.values()]==[12,9,12]
    result = {}
    for within in (True,False):
        pairs = [(data[a],data[b]) for a,b in combinations(data,2)
                 if (a[:4].lower()==b[:4].lower())==within]
        result['within_family' if within else 'between_families']=compare(pairs)
    for a,b in combinations(langs,2):
        result[a+'-'+b]=compare([(langs[a],langs[b])])
    # Winner needs at least four votes and a strict lead (7.0 rule).
    ranked = []
    for i,row in enumerate(sample):
        votes = Counter(a[i] for a in data.values()).most_common()
        winner,n = votes[0]
        if n>=4 and (len(votes)==1 or n>votes[1][1]):
            ranked.append((-n,i,winner))
    ranked.sort()
    def ballot(rows):
        pred = [None]*len(key)
        for _,i,w in rows:
            pred[i]=w
        return score(pred)
    accepted=[r for r in ranked if verify(sample[r[1]]['prompt'],r[2])]
    result.update(vote4=ballot(ranked), verified=ballot(accepted),
                  vote_equal_count=ballot(ranked[:len(accepted)]))
    cutoff = ranked[len(accepted)-1][0]
    above = [r for r in ranked if r[0]<cutoff]
    ties = [r for r in ranked if r[0]==cutoff]
    slots = len(accepted)-len(above)
    tied_correct = ballot(ties)['correct']
    fixed = ballot(above)['correct']
    result['equal_count_tie_sensitivity']=dict(
        votes=-cutoff, tied=len(ties), slots=slots,
        min_correct=fixed+max(0,slots-(len(ties)-tied_correct)),
        max_correct=fixed+min(slots,tied_correct))
    assert [result['vote4'][k] for k in ('correct','wrong','held')]==[23,21,4]
    return result

if __name__=='__main__':
    if len(sys.argv)>1:
        check_source(sys.argv[1])
    print(json.dumps(replay(),indent=2))
