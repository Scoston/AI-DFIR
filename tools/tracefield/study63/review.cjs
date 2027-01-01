const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict')
const ui={},document={getElementById:id=>ui[id]??={getContext(){return new Proxy({},{get:()=>()=>{}})},click(){this.onclick()}}}
vm.runInNewContext(['context60','review60'].map(x=>fs.readFileSync('dist/'+x+'.js','utf8')).join('\n'),{document})
const d=JSON.parse(ui.case.value),assess=require('../dist/review60.js')
d.reports[1].origin='Other'
d.scenario={prior:.5,missCost:10,falseCost:4}
for(const r of d.reports)r.lr=2
let a=assess(d,Date.now())
assert.equal(a.scenario.posterior,.8)
assert.equal(a.scenario.ifRemoved[0],2/3)
assert.equal(a.matrix[1].sourceReliability,'unrated')
d.scenario.prior=2
assert.equal(assess(d,Date.now()).status,'Hold')
delete d.scenario
for(const r of d.reports)r.document+=' The same unusually specific passage appeared across both reports.'
a=assess(d,Date.now())
assert.deepEqual(a.leads,[[1,2]])
assert.equal(a.status,'Hold')
console.log('Prior, removal, invalid input and shared passage tests passed')
