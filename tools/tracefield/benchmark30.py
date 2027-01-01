"""Run from the project root. Only sends the fixed public evidence bank to local proxies."""
import argparse,json,random,itertools
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from compare22 import load,prompts,eligible,reference,CODES,digest
from llm22 import local

FAMILIES=('GPT','Claude','Gemini','Llama')
def plan():
    packets=prompts(load())
    jobs=list(itertools.product(FAMILIES,range(5),('raw','prepared'),range(len(packets))))
    random.Random(300).shuffle(jobs)
    assert len(set(jobs))==len(jobs)==19200
    return packets,jobs

def prepare(packet):
    by={}
    for row in eligible({'rows':packet['reports']}):
        by.setdefault(row['link'],{}).setdefault(row['collected'],[]).append(row)
    return [row for series in by.values() for row in series[max(series)]]

def request_body(packet,arm,model):
    reports=packet['reports'] if arm=='raw' else prepare(packet)
    return {'model':model,'messages':[{'role':'user','content':packet['instruction']+'\n'+json.dumps(reports,sort_keys=True)}]}

def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate JSON field')
    return obj

def paired_report(path,packets,jobs,draws=2000):
    """Keep five repeats together and resample whole cases within each model."""
    import math
    lookup={p['id']:p for p in packets}
    expected={(f,r,a,packets[i]['id']) for f,r,a,i in jobs}
    observed={}
    versions={}
    with Path(path).open() as handle:
        for line in handle:
            item=json.loads(line, object_pairs_hook=unique_object)
            required={'family','repeat','arm','id','model','request','answer'}
            if not isinstance(item,dict) or not required.issubset(item):
                raise ValueError('Missing result fields')
            if type(item['repeat']) is not int or any(type(item[k]) is not str for k in required-{'repeat','answer'}):
                raise ValueError('Invalid schedule field type')
            if not item['model'].strip() or 'latest' in item['model'].lower():
                raise ValueError('Expected a pinned model')
            f,r,arm,cid=(item[k] for k in ['family','repeat','arm','id'])
            key=f,r,arm,cid
            model=item['model']
            if key not in expected or key in observed or versions.setdefault(f,model)!=model:
                raise ValueError('Unexpected, duplicate or mixed-model row')
            if digest(request_body(lookup[cid],arm,model))!=item['request']:
                raise ValueError('Request mismatch')
            answer=item['answer']
            if answer is not None and answer not in CODES:raise ValueError('Invalid code')
            if 'error' in item:
                if answer is not None or 'response' in item or not isinstance(item['error'],str) or not item['error'].strip():
                    raise ValueError('Inconsistent error row')
            else:
                fingerprint=item.get('response')
                if not isinstance(fingerprint,str) or len(fingerprint)!=64 or any(c not in '0123456789abcdef' for c in fingerprint):
                    raise ValueError('Missing or invalid response digest')
            if 'runVersion' in item:
                if item['runVersion']!=4 or item.get('body')!=request_body(lookup[cid],arm,model):
                    raise ValueError('Changed prompt or settings')
                if 'error' not in item:
                    if digest(item.get('reply'))!=item['response'] or item['reply']['model']!=model:
                        raise ValueError('Changed response')
                    raw=item['reply']['choices'][0]['message']['content'].strip().lower()
                    if answer!=(raw if raw in CODES else None):raise ValueError('Changed label')
            observed[key]=answer
    if observed.keys()!=expected or len(set(versions.values()))!=len(versions):
        raise ValueError('Incomplete schedule or reused model')
    result={}
    truth={cid:reference({'rows':p['reports']}) for cid,p in lookup.items()}
    for f in sorted(versions):
        totals={a:dict(valid=0,correct=0,unsupported=0) for a in ['raw','prepared']}
        gains=[]
        improved=worse=0
        for cid,label in truth.items():
            diff=0
            for r in range(5):
                correct=[]
                for arm in totals:
                    answer=observed[f,r,arm,cid]
                    correct.append(int(answer==label))
                    totals[arm]['valid']+=int(answer is not None)
                    totals[arm]['correct']+=correct[-1]
                    totals[arm]['unsupported']+=int(answer in ('open','closed') and label in ('conflict','insufficient'))
                diff+=correct[1]-correct[0]
                improved+=int(correct[1]>correct[0])
                worse+=int(correct[1]<correct[0])
            gains.append(diff/5)
        rng=random.Random(302)
        n=len(gains)
        bs=sorted(sum(rng.choices(gains,k=n))/n for _ in range(draws))
        result[f]=dict(model=versions[f],cases=n,perArm=n*5,arms=totals,improved=improved,worse=worse,
                       accuracyDelta=sum(gains)/n,caseBootstrap95=[bs[math.floor(.025*draws)],bs[math.ceil(.975*draws)-1]])
    return result

def collect(config,packets,jobs,path,send=local):
    if set(config)!=set(FAMILIES) or any(set(c)!={'model','port'} or type(c['port'])!=int or not 1024<=c['port']<=65535 or not isinstance(c['model'],str) or not c['model'].strip() or 'latest' in c['model'].lower() for c in config.values()):
        raise ValueError('Configure four pinned local routes')
    if len({c['model'] for c in config.values()})!=4:raise ValueError('Duplicate model')
    totals={}
    with Path(path).open('x') as out:
        for family,repeat,arm,i in jobs:
            p=packets[i]
            model=config[family]['model']
            body=request_body(p,arm,model)
            result={'family':family,'model':model,'repeat':repeat,'arm':arm,'id':p['id'],'request':digest(body)}
            result.update(runVersion=4,body=body,started=datetime.now(timezone.utc).isoformat(),
                          settings='provider defaults unless changed by proxy')
            try:
                reply=send(config[family]['port'],body)
                if reply['model']!=model:raise ValueError('Version mismatch')
                answer=reply['choices'][0]['message']['content'].strip().lower()
                result.update(reply=reply,response=digest(reply),answer=answer if answer in CODES else None)
            except (OSError,HTTPException,KeyError,ValueError,TypeError,IndexError,AttributeError) as err:
                result.update(error=type(err).__name__,answer=None)
            result['finished']=datetime.now(timezone.utc).isoformat()
            a=totals.setdefault((family,arm),[0,0,0])
            a[0]+=1
            a[1]+=int(result['answer'] is not None)
            a[2]+=int(result['answer']==reference({'rows':p['reports']}))
            out.write(json.dumps(result)+'\n')
            out.flush()
    return [{'family':k[0],'arm':k[1],'planned':n,'valid':v,'correct':c} for k,(n,v,c) in totals.items()]

def switches(rows):
    seen=set()
    totals={}
    for r in rows:
        key=(r['participant'],r['case'])
        if key in seen or not all(key) or r['arm'] not in ('unaided','AI','TraceField') or any(r[k] not in CODES for k in ['initial','final','truth']) or (r['arm']=='AI' and r['advice'] not in CODES):
            raise ValueError('Check paired responses')
        seen.add(key)
        a=totals.setdefault(r['arm'],dict(n=0,initialCorrect=0,finalCorrect=0,loss=0,rescue=0,wrongAdviceOpportunities=0,switchedToWrong=0))
        ok=r['initial']==r['truth']
        final=r['final']==r['truth']
        a['n']+=1
        a['initialCorrect']+=ok
        a['finalCorrect']+=final
        a['loss']+=ok and not final
        a['rescue']+=final and not ok
        if r['arm']=='AI' and ok and r['advice']!=r['truth']:
            a['wrongAdviceOpportunities']+=1
            a['switchedToWrong']+=r['final']==r['advice']
    return totals
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_mutually_exclusive_group()
    modes.add_argument('--config',type=Path)
    modes.add_argument('--score',type=Path)
    cli.add_argument('--out',type=Path)
    modes.add_argument('--paired',type=Path)
    args=cli.parse_args()
    if args.paired:
        print(json.dumps(switches(json.loads(args.paired.read_text()))))
    else:
        packets,jobs=plan()
        print(len(jobs),'planned requests',digest(packets))
        if args.score:print(json.dumps(paired_report(args.score,packets,jobs),indent=2))
        if args.config:
            if not args.out or args.out.resolve().is_relative_to(Path.cwd()):cli.error('Use new private output outside project')
            print(json.dumps(collect(json.loads(args.config.read_text()),packets,jobs,args.out)))
