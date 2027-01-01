from zipfile import ZipFile,ZIP_DEFLATED
from pathlib import Path
from lab20 import make,dump,hashof
import json
cases=make(2048)
if hashof(cases)!=json.loads(Path('RESULTS20.json').read_text())['input']:raise ValueError('Case digest mismatch')
with ZipFile('dist/TraceField-replay-2.0.zip','w',ZIP_DEFLATED) as z:
    for name in ['REPLAY20.md','CITATION.cff','LICENSE.txt','lab20.py','RESULTS20.json','dist/evidence.js','dist/ledger.js','dist/sources.js','dist/observations.js']:
        z.write(name)
    z.writestr('cases.json',dump(cases)+'\n')
