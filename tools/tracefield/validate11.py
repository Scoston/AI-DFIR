"""Use the published challenge generator and frozen model as a regression set."""
import runpy,json,subprocess
s=runpy.run_path('study.py')
packet=dict(replay=s['output']['replay'],pairs=s['pairs'][800:])
result=json.loads(subprocess.check_output(['node','-e',"""
const L=require('./dist/ledger.js'),data=JSON.parse(require('fs').readFileSync(0,'utf8'))
const ledger=L.create()
const rows=data.replay.flatMap(({input},i)=>input.map(([collected,text])=>({collected,text,link:'https://example.org/'+i})))
ledger.append(rows.slice().reverse())
let recovered=0
for(const r of rows){
 const found=ledger.asOf(Date.parse(r.collected)+1000).find(v=>v.link===r.link)
 if(found?.text===r.text)recovered++
}
const verdicts=data.pairs.map(pair=>L.compare(...pair.map((text,i)=>({text,link:'https://example.org/'+i}))))
console.log(JSON.stringify({recovered,verdicts}))
"""],input=json.dumps(packet).encode()))
assert result['recovered']==975
v=result['verdicts']
assert len(v)==400
assert [int(r['modelFlag']) for r in v]==s['p'].tolist()
for y in [1,0]:
    subset=[(r,m) for r,t,m in zip(v,s['y'],s['p']) if y==t]
    queued=sum(bool(r['signals']) for r,m in subset)
    additional=sum(bool(r['signals']) and not m for r,m in subset)
    print('Repeated' if y else 'Independent',dict(queued=queued,additional=additional,unresolved=len(subset)-queued))
print('Recovered',result['recovered'])
