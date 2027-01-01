# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import hashlib,json,sys,subprocess
from PIL import Image
import numpy as np
commit='adcd7aea6f234586ffffdd4e9959404f96271711'
base='https://raw.githubusercontent.com/justchenhao/BIT_CD/'+commit+'/samples/'
names='test_102_0512_0000 test_121_0768_0256 test_2_0000_0000 test_2_0000_0512 test_55_0256_0000 test_77_0512_0256 test_7_0256_0512 train_36_0512_0512 train_386_0512_0768 train_412_0512_0768 val_27_0000_0256'.split()
root=Path(sys.argv[1]);root.mkdir(parents=True,exist_ok=True)
def get(key):
    p=root/key.replace('/','_')
    if not p.exists():subprocess.run(['curl','-fsSL','--max-time','45','--retry','2',base+key,'-o',str(p)],check=True)
    return p
def measure(n):
    files=[get(c+'/'+n+'.png') for c in ['A','B','label']]
    a,b=[np.asarray(Image.open(p).convert('RGB'),dtype=float) for p in files[:2]]
    y=np.asarray(Image.open(files[2]).convert('L'))>0
    assert a.shape==b.shape and a.shape[:2]==y.shape
    diff=np.abs(a-b).mean(axis=2)
    positive=diff>=45
    return dict(tile=n,sha256=[hashlib.sha256(p.read_bytes()).hexdigest() for p in files],pixels=int(y.size),tp=int((positive&y).sum()),fp=int((positive&~y).sum()),fn=int((~positive&y).sum()))
with ThreadPoolExecutor(4) as pool:rows=list(pool.map(measure,names))
stats={k:sum(r[k] for r in rows) for k in ['pixels','tp','fp','fn']}
t=stats['tp'];stats.update(precision=t/(t+stats['fp']),recall=t/(t+stats['fn']),iou=t/(t+stats['fp']+stats['fn']))
print(stats)
Path('study50/imagery.json').write_text(json.dumps(dict(source=base,threshold=45,stats=stats,rows=rows),indent=2)+'\n')
