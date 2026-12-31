# SPDX-License-Identifier: Apache-2.0
import json,subprocess,sys,pathlib
from context import review
root=pathlib.Path(__file__).parent.resolve()
def run(*command,cwd=root):
    return subprocess.check_output(command,cwd=cwd,text=True)
run('node','check.cjs');run(sys.executable,'-B','cases.py')
for folder,file in [('ops8','experiment'),('lab8','lab'),('replay8','replay')]:
    assert json.loads(run(sys.executable,'-B',file+'.py',cwd=root/folder))==json.loads((root/folder/'results.json').read_text())
run(sys.executable,'-B','-m','unittest',cwd=root/'ops8')
case=dict(aliases={'A':['Порт А','甲港','North'],'B':['North']},draft='open',expectedOrigins=['a','b','c'],rows=[
dict(id=str(i),name=n,time=1000+i,period='day',unit='port',definition='access',origin=str(i),phrase='same text',claim='open' if i==0 else 'closed') for i,n in enumerate(['Порт А','甲港','North'])])
out=review(case)
assert out['unresolved']==['2'] and out['groups'][0]['changes']==['1'] and out['groups'][0]['synchronizedTextForReview']==[['0','1']]
print('All four result sets reproduced. Context, case roles and archive tests passed.')
