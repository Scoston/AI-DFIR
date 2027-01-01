// SPDX-License-Identifier: Apache-2.0
const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict')
const ui={},document={getElementById:id=>ui[id]??={getContext(){return new Proxy({},{get:()=>()=>{}})},click(){this.onclick()}}}
vm.runInNewContext(['context60','review60'].map(x=>fs.readFileSync('dist/'+x+'.js','utf8')).join('\n'),{document})
const d=JSON.parse(ui.case.value),assess=require('../dist/review60.js')
const now=Date.now()
d.uncertaintyReason='Sparse reporting'
d.expectedReports=2
for(const r of d.reports)Object.assign(r,{definition:'access',scope:'port',period:'today'})
d.reports[1].alternativeStance='supports'
const run=x=>assess(x,now)
assert.deepEqual(run(d).reviews.map(r=>r.questions.length),[0,0,0])
for(let mask=0;mask<8;mask++){
 const x=structuredClone(d)
 if(mask&1)delete x.uncertaintyReason
 if(mask&2)x.expectedReports=3
 if(mask&4)x.reports[1].period='yesterday'
 const a=run(x)
 assert.deepEqual(a.reviews.map(r=>r.questions.length),[mask&1,(mask>>1)&1,(mask>>2)&1])
 assert.equal(a.status,run(d).status)
}
d.reports[1].stance='challenges'
assert.equal(run(d).status,'Hold')
assert(run(d).reviews[2].questions.length)
assert(ui.comparison.textContent.includes('Russia'))
console.log('Eight combinations, conflict hold and UI passed')
