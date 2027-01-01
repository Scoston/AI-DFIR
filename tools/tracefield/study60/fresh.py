# SPDX-License-Identifier: Apache-2.0
"""New local smoke test outside the archived DOI. Run from TraceField root with PYTHONPATH=. and the model directory argument."""
from study50 import infer as pilot
from pathlib import Path
import sys,json,hashlib
from collections import Counter
from llama_cpp import Llama
b=pilot.b
seen={p['id'] for p,_ in pilot.sample()}|{p['id'] for p in pilot.cases()}
rows=[next(p for p in b.plan()[0] if p['id'] not in seen and pilot.truth(p)==label) for label in sorted(b.CODES)]
weights=json.loads(Path('validation40/weights.json').read_text())
results=[]
for f in sorted(Path(sys.argv[1]).glob('*.gguf')):
    with f.open('rb') as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    assert sha==weights[f.name]['sha256']
    model=Llama(model_path=str(f),n_ctx=2048,n_threads=3,n_threads_batch=3,seed=609,verbose=False)
    try:
        for p in rows:
            msg=b.request_body(p,'prepared',f.stem)['messages']
            result=model.create_chat_completion(messages=msg,temperature=0,max_tokens=24,seed=609)
            answer=result['choices'][0]['message']['content'].strip().lower()
            row=dict(model=f.stem,case=p['id'],prompt=b.digest(msg),answer=answer if answer in b.CODES else 'invalid',truth=pilot.truth(p))
            results.append(row)
            print(row,flush=True)
    finally:model.close()
assert len(results)==16
print(Counter(x['answer'] for x in results),sum(x['answer']==x['truth'] for x in results))
Path(sys.argv[2]).write_text(json.dumps(results,indent=2)+'\n')
