"""Run from the project root. Only sends the fixed public evidence bank to local proxies."""
import argparse,json,random,itertools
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

def collect(config,packets,jobs,path,send=local):
    if set(config)!=set(FAMILIES) or any(set(c)!={'model','port'} or type(c['port'])!=int or not 1024<=c['port']<=65535 or not isinstance(c['model'],str) or not c['model'].strip() or 'latest' in c['model'].lower() for c in config.values()):
        raise ValueError('Configure four pinned local routes')
    if len({c['model'] for c in config.values()})!=4:raise ValueError('Duplicate model')
    totals={}
    with Path(path).open('x') as out:
        for family,repeat,arm,i in jobs:
            p=packets[i]
            reports=p['reports'] if arm=='raw' else prepare(p)
            model=config[family]['model']
            body={'model':model,'messages':[{'role':'user','content':p['instruction']+'\n'+json.dumps(reports,sort_keys=True)}]}
            result={'family':family,'model':model,'repeat':repeat,'arm':arm,'id':p['id'],'request':digest(body)}
            try:
                reply=send(config[family]['port'],body)
                if reply['model']!=model:raise ValueError('Version mismatch')
                answer=reply['choices'][0]['message']['content'].strip().lower()
                result.update(response=digest(reply),answer=answer if answer in CODES else None)
            except (OSError,KeyError,ValueError,TypeError,IndexError,AttributeError) as err:
                result.update(error=type(err).__name__,answer=None)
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
    cli.add_argument('--config',type=Path)
    cli.add_argument('--out',type=Path)
    cli.add_argument('--paired',type=Path)
    args=cli.parse_args()
    if args.paired:
        print(json.dumps(switches(json.loads(args.paired.read_text()))))
    else:
        packets,jobs=plan()
        print(len(jobs),'planned requests',digest(packets))
        if args.config:
            if not args.out or args.out.resolve().is_relative_to(Path.cwd()):cli.error('Use new private output outside project')
            print(json.dumps(collect(json.loads(args.config.read_text()),packets,jobs,args.out)))
