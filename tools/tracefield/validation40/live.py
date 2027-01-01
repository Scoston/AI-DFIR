"""Local open-weight, balanced pilot. Never inject keys or labels into model messages."""
from pathlib import Path
import json,random,hashlib,sys
import benchmark30 as b

def truth(p):return b.reference({'rows':p['reports']})
def sample():
    packets=b.plan()[0]
    rng=random.Random(4040)
    selected=[x for bank in 'BR' for label in b.CODES for x in rng.sample([p for p in packets if p['id'][0]==bank and truth(p)==label],3)]
    jobs=[(p,arm) for p in selected for arm in ['raw','prepared']]
    rng.shuffle(jobs)
    return jobs

def run(file):
    from llama_cpp import Llama
    llm=Llama(model_path=str(file),n_ctx=2048,n_threads=2,n_threads_batch=2,seed=4040,verbose=False)
    with file.open('rb') as f: sha=hashlib.file_digest(f,'sha256').hexdigest()
    with Path('validation40',file.stem+'.jsonl').open('x') as out:
        for p,arm in sample():
            msg=b.request_body(p,arm,file.stem)['messages']
            result=llm.create_chat_completion(messages=msg,temperature=0,max_tokens=12,seed=4040)
            choice=result['choices'][0]
            print(json.dumps(dict(id=p['id'],arm=arm,model=file.stem,sha256=sha,prompt=b.digest(msg),answer=choice['message']['content'],finish=choice['finish_reason'],usage=result['usage'])),file=out,flush=True)
if __name__=='__main__':run(Path(sys.argv[1]))
