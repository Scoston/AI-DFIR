# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
from collections import Counter
from statistics import correlation,mean
from itertools import combinations
import json
root=Path(__file__).parent
rows=json.loads((root/'labels.json').read_text())
results=json.loads((root/'results.json').read_text())
assert len({r['id'] for r in rows})==len(rows)==32
assert sorted(Counter(x['truth'] for x in rows).values())==[8]*4
for k in range(1,5):
    errors=[]
    for row in rows:
        counts=Counter(x for x in row['answers'].values() if x!='invalid')
        if counts and max(counts.values())>=k:errors.append(int(counts.most_common(1)[0][0]!=row['truth']))
    assert results['voteThreshold'][str(k)]==dict(n=len(errors),coverage=len(errors)/32,error=mean(errors) if errors else None)
for a,b in combinations(sorted(rows[0]['answers']),2):
    x,y=([int(r['answers'][k]!=r['truth']) for r in rows] for k in (a,b))
    assert results['errorCorrelation'][a+' / '+b]==(correlation(x,y) if min(len(set(x)),len(set(y)))>1 else None)
print('32 cases, four vote thresholds and six model pairs verified')
