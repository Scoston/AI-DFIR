"""Rebuild the frozen TraceField 4.0 research package at 63da9e4. Use a clean checkout of that commit."""
from pathlib import Path
import tempfile,hashlib,zipfile,sys,subprocess
files='LICENSE.txt study40/REPORT.md study40/results.json study40/run.cjs study40/scale.cjs study40/fixture.cjs study40/rehearsal.json study30/fixtures.cjs dist/studies40.json dist/insights40.js dist/reliability40.js dist/evidence.js dist/decision30.js dist/science.js frozen30/science.js frozen30/decision30.js frozen30/evidence.js frozen30/lab30.js frozen30/ledger.js frozen30/sources.js frozen30/observations.js followup30.json v4-test.cjs trial.cjs dist/trial.html TRIAL.md'.split()
data={f:Path(f).read_bytes() for f in files}
data['README.txt']=b"""TraceField 4.0 | When apparent corroboration fails
Stephen Coston, 29 December 2026
Study report and synthetic results CC BY 4.0 https://creativecommons.org/licenses/by/4.0/
Source code Apache 2.0 per LICENSE.txt. No participant or provider responses.
Read study40/REPORT.md. Source snapshot with supplementary files and earlier protocols:
https://github.com/Scoston/AI-DFIR/tree/63da9e4ad12af6ad6b45e2c5b43669b5c21f5cd3/tools/tracefield
TF-404 uses aggregate data from the prior v3 follow-up, included as followup30.json.
From this directory, use Node 24 without external packages:
sha256sum -c SHA256SUMS
node study40/run.cjs --verify
node v4-test.cjs
node study40/scale.cjs
node trial.cjs rehearse /new/unused/local/directory
Timing and memory are machine dependent. Rehearsal data are scripted.
"""
data['SHA256SUMS']=''.join(hashlib.sha256(b).hexdigest()+'  '+f+'\n' for f,b in data.items()).encode()
with zipfile.ZipFile(sys.argv[1],'x') as z:
 for f,b in data.items():z.writestr(zipfile.ZipInfo(f,(2026,12,29,0,0,0)),b,zipfile.ZIP_DEFLATED)
with tempfile.TemporaryDirectory() as folder,tempfile.TemporaryDirectory() as private:
 with zipfile.ZipFile(sys.argv[1]) as z:z.extractall(folder)
 for cmd in ['sha256sum -c SHA256SUMS','node study40/run.cjs --verify','node v4-test.cjs','node study40/scale.cjs','node trial.cjs rehearse '+private+'/test']:
  subprocess.run(cmd.split(),cwd=folder,check=True)
