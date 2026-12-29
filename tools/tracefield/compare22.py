"""Offline comparison and separate, label-free prompt export. Run from project root."""
import argparse, hashlib, json, subprocess
from pathlib import Path
import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score
from threadpoolctl import threadpool_limits

CODES=['open','closed','conflict','insufficient']
BANKS=['base','revisions']
T='2026-05-12T12:00:00Z'
PROMPT="""Give one classification of the site at noon UTC May 12, 2026. Discard reports collected or ingested after noon or outside effective <= noon < until. Keep the latest eligible collection per link, preserving ties. Any disagreement among retained statuses means conflict. Otherwise at least two distinct origins must agree for open or closed. Else insufficient. Respond only with open, closed, conflict or insufficient."""
def digest(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def load():
    data=json.loads(subprocess.check_output(['node','model-bank.cjs']))
    seen=set()
    for group in ['train']+BANKS:
        assert len(data[group])==(512 if group=='train' else 240)
        for rec in data[group]:
            c=rec['c']
            token=digest(sorted(c['rows'],key=digest))
            if group!='train': assert token not in seen
            seen.add(token)
            assert reference(c)==rec['label']==reference({'rows':c['rows'][::-1]})
    return data
def eligible(c):
    return [r for r in c['rows'] if max(r['collected'],r['ingested'],r['effective'])<=T<r['until']]
def reference(c):
    by={}
    for r in eligible(c):
        by.setdefault(r['link'],{}).setdefault(r['collected'],[]).append(r)
    final=[r for versions in by.values() for r in versions[max(versions)]]
    if len({r['text'] for r in final})>1:return 'conflict'
    return final[0]['text'] if len({r['origin'] for r in final})>=2 else 'insufficient'
def features(c):
    a=eligible(c)
    return [len(a),sum(r['text']=='closed' for r in a),len({r['origin'] for r in a}),len(c['rows'])/10]
def metrics(y,p):
    assert len(p)==len(y)>0 and set(p)<=set(CODES)
    m=confusion_matrix(y,p,labels=CODES)
    return dict(correct=int(m.trace()),n=len(y),macroF1=round(float(f1_score(y,p,labels=CODES,average='macro',zero_division=0)),5),
                unsafe=int(m[2:,:2].sum()),ambiguous=int(m[2:].sum()),matrix=m.tolist())
def run(data):
    train=data['train']
    models={'Logistic regression':LogisticRegression(max_iter=2000),
            'Decision tree':DecisionTreeClassifier(max_depth=5,random_state=22),
            'Random forest':RandomForestClassifier(n_estimators=100,max_depth=6,random_state=22,n_jobs=1)}
    for model in models.values():
        model.fit([features(r['c']) for r in train],[r['label'] for r in train])
    out={'labels':CODES,'training':len(train),'bankDigest':digest(data),'sklearn':sklearn.__version__,'banks':{}}
    for name in BANKS:
        b=data[name]; y=[r['label'] for r in b]
        predictions={'11-neighbor classifier':[r['knn'] for r in b]}
        predictions.update({k:model.predict([features(r['c']) for r in b]).tolist() for k,model in models.items()})
        predictions['TraceField rule']=[r['policy'] for r in b]
        stats={k:metrics(y,p) for k,p in predictions.items()}
        base=next(iter(predictions.values()))
        for k,p in predictions.items():
            gain=sum(v==t!=u for t,u,v in zip(y,base,p))
            loss=sum(u==t!=v for t,u,v in zip(y,base,p))
            stats[k].update(fixedVsKnn=gain,lostVsKnn=loss)
        # Post-hoc paired sensitivity test with frozen weights.
        for row in b: assert reference(row['clean'])==row['label']
        normalized={'11-neighbor classifier':[r['cleanKnn'] for r in b]}
        normalized.update({k:m.predict([features(r['clean']) for r in b]).tolist() for k,m in models.items()})
        for k,p in normalized.items():
            raw=predictions[k]
            stats[k]['afterReplay']=dict(**metrics(y,p),
                corrected=sum(v==t!=u for t,u,v in zip(y,raw,p)),
                broken=sum(u==t!=v for t,u,v in zip(y,raw,p)))
        out['banks'][name]=stats
    return out
def prompts(d):
    return [{'id':r['c']['id'],'instruction':PROMPT,'reports':r['c']['rows']} for group in BANKS for r in d[group]]
def score(d,files):
    # Collect all submissions before emitting results. No network or model keys.
    frozen=[json.loads(Path(f).read_text()) for f in files]
    packets=prompts(d); expected={r['id'] for r in packets}
    reports={}
    for x in frozen:
        if set(x)!={'model','version','settings','packetDigest','responses'} or x['packetDigest']!=digest(packets):
            raise ValueError('Check submission schema and packet digest')
        if not all(isinstance(x[k],str) and x[k].strip() for k in ['model','version','settings']):
            raise ValueError('Missing model metadata')
        responses=x['responses']
        if not isinstance(responses,list) or len(responses)!=len(expected) or {r['id'] for r in responses}!=expected:
            raise ValueError('Submit each case exactly once')
        lookup={r['id']:r['answer'] for r in responses}
        if not all(isinstance(v,str) and v in CODES for v in lookup.values()):raise ValueError('Invalid label')
        label=json.dumps([x[k] for k in ['model','version','settings']])
        if label in reports: raise ValueError('Duplicate model configuration')
        reports[label]={'submissionDigest':digest(x),**{g:metrics([r['label'] for r in d[g]],[lookup[r['c']['id']] for r in d[g]]) for g in BANKS}}
    return reports
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('task',choices=['verify','run','export','score'])
    parser.add_argument('files',nargs='*')
    a=parser.parse_args();data=load()
    if a.task=='export':
        packets=prompts(data);print(json.dumps(dict(packetDigest=digest(packets),cases=packets)))
    elif a.task=='score':
        if len(a.files)<2:parser.error('Supply two or more frozen model files')
        print(json.dumps(score(data,a.files),indent=2))
    else:
        with threadpool_limits(limits=1):result=run(data)
        if a.task=='verify':
            if result!=json.loads(Path('MODELS22.json').read_text()):raise ValueError('Benchmark changed')
            print('Verified four classifiers and rule on 480 cases')
        else: print(json.dumps(result,indent=2))
