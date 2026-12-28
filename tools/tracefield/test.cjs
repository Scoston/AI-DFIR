const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm')
const js=fs.readFileSync(__dirname+'/dist/index.html','utf8').split('<script>')[1].split('</script>')[0]
const ctx={};vm.runInNewContext(js.slice(0,js.indexOf('let rows='))+';this.api={parse,normalize,distance,demo,esc}',ctx)
const {parse,normalize,distance,demo,esc}=ctx.api
let a={title:'Report',source:'A',time:'2026-06-14T10:00:00-04:00',lat:0,lon:179,layer:'Test'}
let data=parse({type:'FeatureCollection',features:[{geometry:{type:'Point',coordinates:[179,0]},properties:a}]})
assert.equal(data[0].time,'2026-06-14T14:00:00.000Z')
assert.equal(data[0].origin,'A')
assert.equal(Math.round(distance(a,{lat:0,lon:-179})),222)
assert.equal(distance(a,a),0)
for(let bad of [{lat:91},{lon:-181},{time:'12:00'},{title:''},{lat:'0'}])assert.throws(()=>normalize({...a,...bad}))
assert.throws(()=>parse({events:Array(2001).fill(a)}))
assert(!esc('<img onerror="x">').includes('<'))
data[0].media.push({name:'example',sha256:'a'.repeat(64),bytes:123,at:a.time})
data[0].note='Needs review';data[0].origin='Port';data[0].review='Disputed'
assert.deepEqual(JSON.parse(JSON.stringify(parse(JSON.parse(JSON.stringify({events:data}))))),JSON.parse(JSON.stringify(data)))
assert.equal(demo.length,15)
console.log('13 checks passed')
