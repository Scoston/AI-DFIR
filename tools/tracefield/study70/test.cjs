// SPDX-License-Identifier: Apache-2.0
const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict')
const ui={},document={getElementById:id=>ui[id]??={getContext(){return new Proxy({},{get:()=>()=>{}})},click(){this.onclick()}}}
vm.runInNewContext(['context60','review60'].map(x=>fs.readFileSync('dist/'+x+'.js','utf8')).join('\n'),{document})
const d=JSON.parse(ui.case.value),assess=require('../dist/review60.js')
d.reports[1].origin='Observer B'
const check=(patch,status='Hold')=>{
 const x=structuredClone(d);Object.assign(x.reports[1],patch)
 const a=assess(x,Date.now());assert.equal(a.status,status);return a.trace
}
check({},'Peer review only')
for(const text of ['Parking fees apply.','The cafeteria serves lunch.','Example Harbor may be open.','Example Harbor was open.','Other Harbor is open.','Example Harbor is open?'])check({document:text,quote:text})
for(const p of [{lr:.01},{lr:1},{acquisition:''},{acquisitionReviewer:'Exercise'},{model:'AI'},{media:{policy:'demo',status:'trusted',consistent:true,revocation:'good',contextVerified:false}},{language:'ru',translation:'Example Harbor is open.',translationVerified:true},{translatedFrom:'1'}])check(p)
assert.equal(check({document:'Example Harbor is closed.',quote:'Example Harbor is closed.'}).observation,'conflict')
assert.equal(check({corrects:'1'}).affected[0],'1')
assert.equal(assess({...d,reports:[]},Date.now()).trace.observation,'unknown')
d.reports[0].withdrawn=true
d.reports[1].translatedFrom='1'
d.reports.push({...d.reports[1],id:'3',translatedFrom:'2'})
assert.deepEqual(assess(d,Date.now()).trace.affected,['1','2','3'])
console.log('Claim, independence, media, translation, model, LR and correction checks passed')
