"""Reproducible allowlisted research archive. No private data, environment or journal files."""
import hashlib,sys,zipfile,subprocess,tempfile
from pathlib import Path
files=['LICENSE.txt','dist/evidence.js','dist/science.js','dist/decision30.js','study30/baseline/evidence.js','study30/baseline/science.js','study30/run.cjs','study30/fixtures.cjs','study30/REPORT.md','study30/results.json','study30/decisions.csv','study30/pilot.json','archive30.py']
data={f:Path(f).read_bytes() for f in files}
for f in ('evidence.js','science.js','decision30.js'):data['dist/'+f]=Path('frozen30/'+f).read_bytes()
data['archive30.py']=Path('frozen30/archive30.py').read_bytes()
data['study30/run.cjs']=Path('frozen30/run.cjs').read_bytes()
data['SHA256SUMS']=''.join(hashlib.sha256(b).hexdigest()+'  '+f+'\n' for f,b in data.items()).encode()
path=Path(sys.argv[1])
with zipfile.ZipFile(path,'x') as z:
    for f,b in data.items():z.writestr(zipfile.ZipInfo(f,(2026,12,29,0,0,0)),b,zipfile.ZIP_DEFLATED)
with tempfile.TemporaryDirectory() as folder:
    with zipfile.ZipFile(path) as z:z.extractall(folder)
    subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=folder,check=True)
    subprocess.run(['node','study30/run.cjs','--verify'],cwd=folder,check=True)
print(hashlib.sha256(path.read_bytes()).hexdigest())
