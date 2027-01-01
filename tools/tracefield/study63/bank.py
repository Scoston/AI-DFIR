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
if __name__=='__main__':
    bank=list(cases())
    assert len({x['prompt'] for x in bank})==2400
    print(digest(bank))
    if len(sys.argv)==1:sys.exit()
    from llama_cpp import Llama
    weights=json.loads((base.parent/'validation40/weights.json').read_text())
    weights.update(json.loads((base/'weights.json').read_text()))
    assert digest(bank)==(base/'freeze.txt').read_text().strip()
    with (base/(sys.argv[2] if len(sys.argv)>2 else 'responses.jsonl')).open('x') as out:
        for file in sorted(Path(sys.argv[1]).glob('*.gguf')) if Path(sys.argv[1]).is_dir() else [Path(sys.argv[1])]:
            with file.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==weights[file.name]['sha256']
            llm=Llama(model_path=str(file),n_ctx=512,n_threads=3,n_threads_batch=3,seed=630001,verbose=False)
            for row in bank[:48]:
                result=llm.create_chat_completion(messages=[dict(role='user',content=row['prompt'])],temperature=0,max_tokens=8,seed=630001)
                answer=result['choices'][0]['message']['content'].strip().lower()
                print(json.dumps(dict(model=file.stem,id=row['id'],answer=answer if answer in ('open','closed','unknown','conflict') else 'invalid')),file=out,flush=True)
            llm.close()
