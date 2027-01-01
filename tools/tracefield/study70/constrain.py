# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import json,hashlib,sys
from llama_cpp import Llama,LlamaGrammar
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'study63'))
from bank import cases,digest,base
bank=list(cases())
assert digest(bank)==(base/'freeze.txt').read_text().strip()
weights=json.loads((base.parent/'validation40/weights.json').read_text())
weights.update(json.loads((base/'weights.json').read_text()))
for path in map(Path,sys.argv[1:]):
    with path.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==weights[path.name]['sha256']
    model=Llama(model_path=str(path),n_ctx=512,n_threads=3,n_threads_batch=3,seed=630001,verbose=False)
    with (here/(path.stem+'.jsonl')).open('x') as out:
        for row in bank[:48]:
            g=LlamaGrammar.from_string('root ::= "open" | "closed" | "unknown" | "conflict"',verbose=False)
            result=model.create_chat_completion(messages=[dict(role='user',content=row['prompt'])],temperature=0,max_tokens=8,seed=630001,grammar=g)
            a=result['choices'][0]['message']['content'].strip().lower()
            print(json.dumps(dict(id=row['id'],answer=a)),file=out,flush=True)
    model.close()
