"""Optional local OpenAI-compatible chat collector for PUBLIC synthetic cases only."""
from datetime import datetime,timezone
from http.client import HTTPConnection, HTTPException
import json,argparse
from pathlib import Path
from compare22 import prompts,load,digest,CODES

def local(port,body):
    connection=HTTPConnection('127.0.0.1',port,timeout=120)
    try:
        connection.request('POST','/v1/chat/completions',json.dumps(body),{'Content-Type':'application/json'})
        response=connection.getresponse()
        if response.status!=200:raise ValueError('HTTP '+str(response.status))
        raw=response.read(1048577)
        if len(raw)>1048576:raise ValueError('Response too large')
        return json.loads(raw)
    finally:connection.close()

def collect(packets,models,dirpath,port,send=local):
    if len({m['model'] for m in models})!=len(models) or len(models)<2:
        raise ValueError('Provide at least two different model IDs')
    if not all(set(m)=={'model','version'} and all(isinstance(v,str) and v.strip() for v in m.values()) for m in models):
        raise ValueError('Specify model and version only')
    root=Path(dirpath).resolve()
    if root.is_relative_to(Path(__file__).resolve().parent): raise ValueError('Choose an output outside the repository')
    root.mkdir(mode=0o700,exist_ok=False)
    packetDigest=digest(packets)
    plan={'models':models,'packetDigest':packetDigest,'temperature':0,'max_tokens':32,'date':datetime.now(timezone.utc).isoformat()}
    (root/'plan.json').write_text(json.dumps(plan,indent=2))
    answers=[[] for _ in models]
    with (root/'raw.jsonl').open('x') as f:
        for j,p in enumerate(packets):
            for offset in range(len(models)):
                i=(j+offset)%len(models)
                model=models[i]['model']
                body={'model':model,'temperature':0,'max_tokens':32,'messages':[
                    {'role':'system','content':p['instruction']},
                    {'role':'user','content':json.dumps(p['reports'],sort_keys=True)}]}
                rec={'index':i,'id':p['id'],'requestDigest':digest(body),'utc':datetime.now(timezone.utc).isoformat()}
                try:
                    raw=send(port,body)
                    rec['output']=raw
                    if raw.get('model')!=model:raise ValueError('Returned model ID differs')
                    choice=raw['choices'][0]
                    if choice.get('finish_reason')!='stop' or choice['message'].get('refusal'):raise ValueError('Incomplete or refused')
                    answer=choice['message']['content'].strip()
                    if answer not in CODES:raise ValueError('Invalid response')
                    answers[i].append({'id':p['id'],'answer':answer})
                except (ValueError,KeyError,IndexError,TypeError,AttributeError,OSError,HTTPException) as e:
                    rec['error']=type(e).__name__+' '+str(e)[:120]
                f.write(json.dumps(rec)+'\n');f.flush()
    report=[]
    for i,m in enumerate(models):
        result={**m,'packetDigest':packetDigest,'settings':'local chat, temperature 0, max_tokens 32, '+plan['date'],'responses':answers[i]}
        report.append({'index':i,'model':m['model'],'valid':len(answers[i]),'total':len(packets),'digest':digest(result)})
        (root/f'model-{i}.json').write_text(json.dumps(result))
    (root/'coverage.json').write_text(json.dumps(report,indent=2))
    return report
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('config');parser.add_argument('output');parser.add_argument('--port',type=int,default=1234)
    a=parser.parse_args()
    result=collect(prompts(load()),json.loads(Path(a.config).read_text()),a.output,a.port)
    print(json.dumps(result,indent=2))
    if any(r['valid']!=r['total'] for r in result):raise SystemExit('Incomplete runs retained. No complete-case comparison.')
