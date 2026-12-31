# SPDX-License-Identifier: Apache-2.0
"""Retrospective analysis of user-supplied public observations. No inference of authorship."""
import json,sys,unicodedata,collections
def norm(s):
    return ' '.join(unicodedata.normalize('NFKC',s).casefold().split())
def review(case):
    aliases=collections.defaultdict(set)
    for entity,names in case['aliases'].items():
        for n in names+[entity]:aliases[norm(n)].add(entity)
    groups=collections.defaultdict(list); unresolved=[]; observations=[]; seen=set()
    for r in sorted(case['rows'],key=lambda x:x['time']):
        if r['id'] in seen or type(r['time'])!=int or not r['origin']:raise ValueError('Invalid observation')
        seen.add(r['id'])
        entities=aliases[norm(r['name'])]
        if len(entities)!=1:
            unresolved.append(r['id']);continue
        entity=next(iter(entities)); observations.append((entity,r))
        groups[entity,r['period'],r['unit'],r['definition']].append(r)
    output=[]
    for k,rows in groups.items():
        links=collections.defaultdict(list)
        for r in rows:
            if r.get('phrase'):links[norm(r['phrase']),r['time']//900].append(r['id'])
        hypotheses={h:len({r['origin'] for r in rows if r['claim']==h}) for h in sorted(set(r['claim'] for r in rows))}
        output.append(dict(context=k,earliestObserved=rows[0]['id'],timeline=[(r['time'],r['id'],r['claim']) for r in rows],
            declaredOriginsByHypothesis=hypotheses,contrary=[r['id'] for r in rows if r['claim']!=case['draft']],
            synchronizedTextForReview=[v for v in links.values() if len(v)>1],
            missing=sorted(set(case['expectedOrigins'])-{r['origin'] for r in rows}),
            changes=[b['id'] for a,b in zip(rows,rows[1:]) if a['claim']!=b['claim']]))
    return dict(unresolved=unresolved,groups=output,unobservedEntities=sorted(set(case['aliases'])-{e for e,r in observations}))
if __name__=='__main__':
    print(json.dumps(review(json.load(sys.stdin)),ensure_ascii=False,indent=2))
