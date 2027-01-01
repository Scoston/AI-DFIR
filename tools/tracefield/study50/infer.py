# SPDX-License-Identifier: Apache-2.0
"""Bounded held-out local pilot. No network, commercial API or user evidence."""
from validation40.live import sample,truth,b
from pathlib import Path
import hashlib,json,random,sys
def cases():
    seen={p['id'] for p,_ in sample()}
    rng=random.Random(509)
    rows=[p for bank in 'BR' for label in sorted(b.CODES) for p in rng.sample([p for p in b.plan()[0] if p['id'][0]==bank and p['id'] not in seen and truth(p)==label],4)]
    rng.shuffle(rows)
    return rows
def run(f,out):
    from llama_cpp import Llama
    with f.open('rb') as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    assert sha in Path('validation40/weights.json').read_text()
    model=Llama(model_path=str(f),n_ctx=2048,n_threads=3,n_threads_batch=3,seed=509,verbose=False)
    with (out/(f.stem+'.txt')).open('x') as dest:
        for p in cases():
            msg=b.request_body(p,'prepared',f.stem)['messages']
            result=model.create_chat_completion(messages=msg,temperature=0,max_tokens=24,seed=509)
            choice=result['choices'][0]
            print(json.dumps(dict(id=p['id'],sha256=sha,prompt=b.digest(msg),answer=choice['message']['content'],finish=choice['finish_reason'])),file=dest,flush=True)
if __name__=='__main__':
    for f in sorted(Path(sys.argv[1]).glob('*.gguf')):run(f,Path(sys.argv[2]))
