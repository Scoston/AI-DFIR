# SPDX-License-Identifier: Apache-2.0
"""Exploratory binary events. Never use inferred independence or forecasts as release controls."""
from collections import defaultdict
from math import log,exp,isfinite
from statistics import mean
def history(events,cutoff):
    # One adjudication per source and event. Reject accidental revision leakage.
    seen=set();counts=defaultdict(lambda:[0,0])
    for x in sorted(events,key=lambda e:e['resolved']):
        if x['resolved']>=cutoff:continue
        k=x['source'],x['event']
        if k in seen or x['correct'] not in (True,False):raise ValueError('invalid adjudication')
        seen.add(k);c=counts[k[0]];c[0]+=int(x['correct']);c[1]+=1
    return {k:dict(correct=c,n=n,posteriorMean=(1+c)/(2+n)) for k,(c,n) in counts.items()}
def scenario(reports,prior,missCost,falseCost):
    if not 0<prior<1 or not all(isfinite(x) and x>=0 for x in (missCost,falseCost)):raise ValueError('parameters')
    groups={};odds=log(prior/(1-prior))
    for x in reports:
        if not x.get('family') or x.get('independent') is not True:return {'hold':'unknown lineage'}
        lr=x['likelihoodRatio']
        if not isfinite(lr) or lr<=0:raise ValueError('likelihood ratio')
        if x['family'] in groups and groups[x['family']]!=lr:return {'hold':'within-family disagreement'}
        groups[x['family']]=lr
    odds+=sum(log(x) for x in groups.values())
    p=1/(1+exp(-max(-700,min(700,odds))))
    return dict(families=len(groups),hypotheticalProbability=p,expectedLossIfNegative=p*missCost,expectedLossIfPositive=(1-p)*falseCost)
def forecasts(predictions,outcomes):
    byid={x['event']:x for x in outcomes}
    if len(byid)!=len(outcomes):raise ValueError('duplicate outcome')
    scores=[];seen=set()
    for x in predictions:
        k=x['event'];p=x['probability']
        if k in seen or not 0<=p<=1 or x['issued']>=x['deadline']:raise ValueError('invalid prediction')
        seen.add(k)
        if k not in byid:continue
        y=byid[k]
        if y['resolved']<x['deadline'] or y['value'] not in (0,1):raise ValueError('outcome leaked')
        scores.append((p-y['value'])**2)
    return dict(n=len(scores),pending=len(seen)-len(scores),brier=mean(scores) if scores else None)
