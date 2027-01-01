// SPDX-License-Identifier: Apache-2.0
const A=require('../dist/assurance'),R=require('../dist/reliability40'),assert=require('node:assert/strict'),fs=require('node:fs')
const T=Date.UTC(2026,11,29,12),day=86400000,iso=x=>new Date(x).toISOString()
const fixture=()=>({
 inputs:{owner:'A',reviewer:'B',domain:'port',target:'Pier 7',expected:'closed',window:'12 UTC',alternative:'Partial restriction',challenge:'Check other berth',response:'Scope limited to this pier',trigger:'Correction',assumptions:'Registry correct'},
 targetId:'pier7',entities:[{id:'pier7',name:'Pier 7'}],
 items:[0,1].map(i=>({entity:'Pier 7',origin:'source'+i,acquisition:'receipt'+i,locator:'archive/'+i,reviewedBy:'B',period:'12 UTC',independenceStatus:'verified',independence:'Original observation',quote:'Pier 7 is closed',text:'Pier 7 is closed',value:'closed',digest:String(i+1).repeat(64),collected:iso(T-120000),ingested:iso(T-1000)}))
})
const evaluate=d=>A.review(d,T,R.interpret),result={}
const d=fixture();assert.equal(evaluate(d).state,'Peer review only')
const trials={control:{},shared:{originalId:'receipt0'},translated:{translatedFrom:'receipt0'},cited:{citedFrom:'receipt0'},syndicated:{syndicatedFrom:'receipt0'},sameMedia:{digest:'1'.repeat(64)},unknown:{acquisition:''},concealed:{}}
result.TF501={}
for(const [name,patch] of Object.entries(trials)){
 const x=fixture(); Object.assign(x.items[1],patch);const a=evaluate(x)
 result.TF501[name]=a.state;assert.equal(a.state,['control','concealed'].includes(name)?'Peer review only':'Hold')
}
let seed=502
function rand(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296}
let fixed=0,adapted=0,drift=0,total=0
for(let i=0;i<100;i++){
 const h=[]
 for(let t=0;t<180;t++){
  const correct=rand()<(t<90?.9:.35),r=A.drift(h,'s','p',T+t*day)
  if(t>=90){fixed+=(.9-Number(correct))**2;adapted+=(r.weighted-Number(correct))**2;drift+=+r.review;total++}
  h.push({origin:'s',domain:'p',eventId:'e'+t,resolved:iso(T+t*day),correct})
 }
}
result.TF502={total,fixedBrier:fixed/total,adaptiveBrier:adapted/total,reviewFlags:drift}
const groups=new Map()
for(const [l,i,src] of require('./languages.json').rows){
 if(!groups.has(src))groups.set(src,[])
 groups.get(src).push({origin:l+':'+i,originalId:src,language:l})
}
const multi=[...groups.values()].filter(g=>new Set(g.map(x=>x.language)).size>1)
result.TF503={reports:multi.flat().length,knownEnglishAlignment:multi.length,grouped:new Set(A.genealogy(multi.flat()).roots).size}
assert.equal(result.TF503.grouped,multi.length)
const collapse=files=>files.map(f=>A.collapse(fs.readFileSync(f,'utf8').trim().split('\n').map(v=>JSON.parse(v).answer)))
const dir=__dirname+'/logs/'
const train=collapse(fs.readdirSync(__dirname+'/../validation40').filter(f=>f.endsWith('.jsonl')).sort().map(f=>__dirname+'/../validation40/'+f))
const holdout=collapse(fs.readdirSync(dir).filter(x=>x.endsWith('.txt')).sort().map(x=>dir+x))
assert(train.length===4&&train.every(x=>x.hold)&&holdout.length===4&&holdout.every(x=>x.hold))
result.TF504={train,holdout,control:A.collapse(Array(8).fill(['open','closed','conflict','insufficient']).flat())}
const changes=[x=>x.items.pop(),x=>delete x.items[0].quote,x=>delete x.inputs.alternative,x=>x.items[0].collected=iso(T-2*day),x=>x.entities.push({id:'other',name:'Pier 7'}),x=>x.items[0].value='open',x=>x.items[0].quote='fake',x=>x.items[0].period='yesterday',x=>x.inputs.reviewer='A',x=>x.requirements=[{id:'satellite'}],x=>x.items[0].ingested=iso(T+1000),x=>x.outputs=Array(20).fill('open')]
result.TF505={challenges:changes.length,held:changes.filter(fn=>{const x=fixture();fn(x);return evaluate(x).state==='Hold'}).length}
assert.equal(result.TF505.held,changes.length)
result.TF507=require('./imagery.json').stats
result.TF509=require('./models.json')
result.TF510={batches:4,quarantined:holdout.filter(x=>x.hold).length,correctWithheld:0,errorsWithheld:0}
for(const v of Object.values(result.TF509.models)){
 result.TF510.correctWithheld+=v.correct;result.TF510.errorsWithheld+=32-v.correct
}
assert.equal(A.score([{id:'a',issued:iso(T-3*day),due:iso(T-day),resolved:iso(T),actual:1,evidence:'record',p:.75}],T).brier,.0625)
assert.throws(()=>A.score([{id:'b',issued:iso(T),due:iso(T-day),p:.5}],T))
const file=__dirname+'/results.json'
if(process.argv.includes('--verify'))assert.deepEqual(result,JSON.parse(fs.readFileSync(file)))
else fs.writeFileSync(file,JSON.stringify(result,null,2)+'\n')
console.log(result.TF502,result.TF503,result.TF505,result.TF510)

const mixed=fixture()
Object.assign(mixed.items[1],{value:'open',text:'Pier 7 is open',quote:'Pier 7 is open'})
const review=evaluate(mixed)
assert.equal(review.state,'Hold')
assert.deepEqual(review.hypotheses.competing[0].support,['E2'])
assert.deepEqual(review.hypotheses.competing[0].against,['E1'])
assert.equal(evaluate(fixture()).counterfactuals[0].withhold,true)
assert.equal(evaluate(fixture()).counterfactuals[1].withhold,false)
assert.equal(evaluate(fixture()).counterfactuals[2].withhold,true)
