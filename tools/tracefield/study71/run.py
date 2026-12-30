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
    model=Llama(model_path=str(path),n_ctx=512,n_threads=3,n_threads_batch=3,seed=630001,verbose=False)
    with (here/(path.stem+'.jsonl')).open('x') as out:
        for r in bank[:48]:
            t=r['time']
            for lang,instruction,labels in [
             ('en',f'What is the status of port A at {t}:00? Use only reports at that hour. If both states occur answer conflict. If none answer unknown.',['open','closed']),
             ('ru',f'Каков статус порта А в {t}:00? Учитывайте только сообщения за этот час. Если указаны оба состояния, ответьте conflict. Если сообщений нет, ответьте unknown.',['открыт','закрыт']),
             ('zh',f'A港在{t}:00的状态是什么？只考虑该时刻的报告。若两种状态都有，回答 conflict。若无报告，回答 unknown。',['开放','关闭'])]:
                prompt=instruction+' '+labels[0]+' = open, '+labels[1]+' = closed. '+', '.join(f'{h}:00 '+labels[int(v=='closed')] for h,v in r['reports'])
                g=LlamaGrammar.from_string('root ::= "open" | "closed" | "unknown" | "conflict"',verbose=False)
                result=model.create_chat_completion(messages=[dict(role='user',content=prompt)],temperature=0,max_tokens=8,seed=630001,grammar=g)
                print(json.dumps(dict(id=r['id'],language=lang,prompt=prompt,answer=result['choices'][0]['message']['content'].strip().lower()),ensure_ascii=False),file=out,flush=True)
    model.close()
