const fs=require('fs'),vm=require('vm'),assert=require('assert/strict')
const controls={},document={getElementById:id=>controls[id]??={getContext(){return new Proxy({},{get:()=>()=>{}})},focus(){},click(){this.onclick()}},createElement:()=>({click(){}})}
vm.runInNewContext(fs.readFileSync('dist/context60.js','utf8')+'\n'+fs.readFileSync('dist/review60.js','utf8'),{document,Blob,URL,setTimeout:f=>f()})
const d=JSON.parse(controls.case.value)
assert.match(controls.out.textContent,/Shared document/)
const assess=require('../dist/review60.js')
d.reports[1].origin='Observer B'
assert.equal(assess(d,Date.now()).status,'Peer review only')
for(const x of [{expires:'2020-01-01'},{quote:'absent'},{entityVerified:false},{stance:'challenges'},{language:'zh'},{media:{}},{location:{}},{independent:false},{quote:d.reports[0].quote,document:d.reports[0].document}]){
 const changed=structuredClone(d);Object.assign(changed.reports[1],x)
 assert.equal(assess(changed,Date.now()).status,'Hold')
}
controls.save.onclick();controls.clear.onclick();assert(controls.save.disabled)
console.log('Draft, nine holds, export and clear passed')

const {validArea,alternatives}=require('../dist/context60.js')
assert.equal(controls.areas.hidden,true)
assert.equal(validArea({lat:91,lon:10,radiusKm:25}),false)
assert.equal(validArea({lat:90,lon:-180,radiusKm:0}),false)
assert.equal(validArea({lat:-90,lon:180,radiusKm:1}),true)
assert.match(alternatives(d).join(' '),/Nearby/)
controls.sample.click()
assert.match(controls.legend.textContent,/490 km/)
assert.match(controls.out.textContent,/One observer/)
console.log('Area checks, map reset and alternative prompts passed')
