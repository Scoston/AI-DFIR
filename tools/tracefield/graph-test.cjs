const N=require('./dist/network.js'),T=require('./dist/analysis.js'),assert=require('node:assert/strict')
const rows=N.demo(['Port bulletin','Weather desk','Port bulletin'].map((origin,i)=>({...N.normalize({}),origin,source:i===2?'Transit desk':origin,title:'Test '+i,media:[],note:'',time:'2026-06-14T12:00:00Z',lat:1,lon:2})))
const [a,b,c]=rows,g=N.build(N.validate(rows)),p=N.key(a.links[0].from),o=N.key(c.links[0].from)
assert.deepEqual(N.path(g,p,o).map(x=>x.edge.verb),['signed','cites','affected by','operates'])
assert.equal(N.path(g,p,o,true),null)
assert.equal(N.path(N.build(rows,{policy:'supported'}),p,o),null)
assert.equal(N.build(rows,{omit:'port bulletin'}).nodes.has(o),false)
assert.equal(N.build(rows,{policy:'all'}).edges.length,g.edges.length+1)
assert.equal([...g.nodes.values()].filter(n=>n.label==='Mira Vale').length,2)
assert.equal(N.split(g,N.key(c.links[0].to)),2)
assert.equal(N.split(g,p),1)
assert.equal(N.build([]).components.length,0)
assert.throws(()=>N.validate([a,a]))
assert.throws(()=>N.validate([b]))
assert.throws(()=>N.normalize({links:[{}]}))
const copy=JSON.parse(JSON.stringify(rows));copy[0].links[1].from.label='Different'
assert.throws(()=>N.validate(copy))
assert.deepEqual(rows.map(N.normalize),JSON.parse(JSON.stringify(rows)).map(N.normalize))
assert.ok(T.report(rows,false).includes('Mira Vale'))
assert.ok(!T.report(rows,true).includes('Mira Vale'))
assert.ok(!T.report([b],false).includes('No cause stated'))
a.media=[{sha256:'a'.repeat(64)}];c.media=[{sha256:'A'.repeat(64)}]
assert.equal(N.path(N.build(rows,{origins:false}),'e:'+a.uid,'e:'+c.uid)[0].edge.verb,'contains')
assert.ok(!N.build(rows,{files:false}).nodes.has('h:'+'a'.repeat(64)))
async function run(){
 const data={events:rows,trail:[]},packet={data,...await T.seal(data)}
 assert.ok(await T.verify(packet,packet.root))
 a.links[0].state='Withdrawn'
 assert.ok(!await T.verify(packet,packet.root))
 assert.ok(!N.build(rows,{policy:'all'}).nodes.has(p))
 console.log('Graph checks passed')
}
run().catch(e=>{console.error(e);process.exitCode=1})
