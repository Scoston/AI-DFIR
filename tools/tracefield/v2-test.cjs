'use strict'
const a=require('node:assert/strict'),E=require('./dist/evidence'),S=require('./dist/sources'),L=require('./dist/ledger'),Q=require('./frozen30/science'),W=require('./dist/watch'),D=require('./dist/studio')
const tests=[]
function test(name,run){run();tests.push(name)}
const t=Date.UTC(2026,0,1),at=n=>new Date(t+n*1000).toISOString()
const row=(id,text='Status')=>({uid:String(id),link:'https://example.org/'+id,origin:'Publisher '+id,text,collected:at(1),time:at(0),ingested:at(2)})
const rows=[0,1,2].map(i=>({...row(i,'Notice https://example.org/ref?utm_campaign='+i),source:'https://example.org/ref'}))
test('01 shared family across modules',()=>{
 a.equal(E.graph(rows).families.size,1);a.equal(D.summary({ratings:rows.map(r=>({uid:r.uid,a:'Consistent'}))},rows)[0].consistent,1)
 a.equal(S.review(rows).graph.families.size,1)
 a.equal(Q.matrix(rows).families,1)
 a.equal(E.graph([row(1),row(2)]).families.size,2)
})
test('02 time, conflicts and arrival invariance',()=>{
 const pair=[row(1,'open'),row(1,'closed')]
 for(const order of [pair,[...pair].reverse()]){
  const l=L.create();l.append(order)
  a.deepEqual(l.asOf(t+1000).map(r=>r.text),['closed','open']);a(l.asOf(Infinity).every(p=>p.collision))
  a.equal(l.asOf(t).length,0);a.equal(l.asOf(Infinity,t,t+1000).length,0)
 }
 const l=L.create();l.append([{...row(3),effective:at(3),until:at(6)}])
 a.equal(l.asOf(Infinity,t+2000).length,0);a.equal(l.asOf(Infinity,t+3000).length,1);a.equal(l.asOf(Infinity,t+6000).length,0)
})
test('03 full archive index',()=>{
 for(const n of [200,201,10000]){
  const d=Array.from({length:n},(_,i)=>row(i,i&&i!==n-1?'unrelated':'https://example.net/cite'))
  const r=S.review(d);a.equal(r.shared.length,1);a.equal(r.graph.families.size,n-1)
 }
})
test('04 conflicting claims',()=>{
 const x=['open','closed'].map((value,i)=>({...row(i),subject:'port',period:'today',value}))
 a.equal(Q.matrix(x).issues.length,1);x[1].period='tomorrow';a.equal(Q.matrix(x).issues.length,0)
})
const scores=Array.from({length:40},(_,i)=>({study:'S',domain:'ports',model:'baseline',id:i.toString(16).padStart(32,'0'),resolved:at(-1),p:.9,y:+(i<20)}))
const f={target:'port',expected:'closed',window:'12:00',domain:'ports',comparable:'reviewed',confidence:'high',confidenceBasis:'verified',decision:'halt?',question:'closed?',owner:'A',deadline:'2027-01-01T00:00',requires:'notice,dispatch',assumptions:'scope',alternative:'partial',trigger:'new notice',model:'baseline',prob:'.9',reviewer:'B',challenge:'other report',response:'check scope'}
const cases=[{...row(1),category:'notice',subject:'port',value:'closed'},{...row(2),category:'dispatch'}].map(r=>({...r,subject:'port',value:'closed',period:'noon',basis:'checked',independence:'verified fixture'}))
const assess=(records=cases,changes={})=>Q.assess(records,{...f,...changes},scores.slice(0,20),'demo','test',t)
test('05 requirements',()=>{a.equal(assess().result.decision,'Leans yes');a.throws(()=>assess(cases,{question:''}))})
test('06 calibration and abstention',()=>{
 a.equal(Q.forecast([],0,[]).decision,'Abstain');a.equal(Q.forecast(scores,.8,[]).decision,'Abstain')
 a.equal(Q.forecast(scores.slice(0,20),.9,[]).decision,'Leans yes');a.throws(()=>Q.scores([{p:2,y:0}]))
})
test('07 challenge gate',()=>{a.throws(()=>assess(cases,{reviewer:'a'}));a.equal(assess(cases,{challenge:''}).result.decision,'Abstain')})
test('08 multilingual status cues',()=>{
 for(const s of ['Port closed','港口关闭','Порт закрыт','Puerto cerrado','Port fermé','Hafen geschlossen','Porto chiuso','Porto fechado','الميناء مغلق','港は閉鎖'])a.equal(E.meaning(s),'closed')
 for(const s of ['Not closed','Port open and closed','未关闭','не закрыт'])a.equal(E.meaning(s),'uncertain')
})
test('09 narrative timeline',()=>a.deepEqual(Q.matrix(rows.map((r,i)=>({...r,time:at(2-i),collected:at(2-i)}))).narratives[0].sequence,[2,1,0]))
test('10 missing categories withhold assessment',()=>a.equal(assess(cases.slice(0,1)).result.reasons[0],'Missing dispatch'))
test('11 journal digest integrity',()=>{
 const {digest,verify}=require('./verify20.cjs')
 const r={previous:null,model:'v1',brief:assess().brief};r.digest=digest(r)
 const packet={history:[r]};a.equal(verify(packet,r.digest),1)
 r.model='v2';a.throws(()=>verify(packet,r.digest))
})
test('12 source aggregation and prefix checks',()=>{
 const check=W.prefixCheck({prefixes:[{ipv4Prefix:'192.0.2.0/24'}]})
 a.equal(check('192.0.2.7'),'Range match');a.equal(check('192.0.3.7'),'Outside supplied ranges');a.equal(check('::1'),'Unverified')
 const signals=Array.from({length:60},(_,i)=>({source:'test',time:at(i),agent:i%2?'GPTBot':'Googlebot',status:200,clientIp:'192.0.2.8'}))
 const g=W.review(signals,check,'GPTBot');a.equal(g.length,1);a(g[0].priority);a.equal(g[0].peak,60);a(!JSON.stringify(g).includes('192.0.2'))
})
test('13 cyclic service dependency',()=>a.equal(Q.cascade(['ab','bc','ca'].map(s=>({provider:s[0],consumer:s[1],evidence:'exercise'})),'a').length,3))
test('14 abnormal returns',()=>{
 const x=Array.from({length:24},(_,i)=>({date:at(86400*i).slice(0,10),market:100+i,stock:100+i}))
 a(Math.abs(Q.market(x,x[22].date).car)<1e-10)
 x[23].stock+=5;a(Math.abs(Q.market(x,x[22].date).car-5/122)<1e-10);a.throws(()=>Q.market(x,x[2].date))
})
test('15 spatial change',()=>a.equal(Q.change([0,1,1].map(period=>({period,lat:1,lon:-2}))).cells[0].delta,1))
test('16 Brier scoring',()=>a(Math.abs(Q.scores(scores).brier-.41)<1e-9))
test('17 brief abstention rationale',()=>a.match(assess(cases.slice(0,1)).brief,/Missing dispatch/))
test('18 drift',()=>{a(Q.monitor(scores).alert);a(!Q.monitor(scores.map(r=>({...r,y:1}))).alert)})
test('19 suppressed and pooled summaries',()=>{
 a.throws(()=>Q.aggregate(scores.slice(0,19)));a.equal(Q.pool([Q.aggregate(scores.slice(0,20)),Q.aggregate(scores.slice(20))]).approxBrier,.41)
})
{
 const {prepare,reconcile}=require('./ops20.cjs'),{digest}=require('./verify20.cjs')
 const r={previous:null,items:cases,inputs:f,brief:'withheld'}
 r.digest=digest(r)
 const j={history:[r]},p=prepare(j,r.digest)
 a(!JSON.stringify(p).includes('withheld'))
 const reply={packet:digest(p),reviewer:'C',finding:'Uncertain',basis:'No confirmation'}
 a.equal(reconcile(j,r.digest,reply).finding,'Uncertain')
 a.throws(()=>reconcile(j,r.digest,{...reply,reviewer:'A'}))
 a.throws(()=>reconcile(j,r.digest,{...reply,packet:'other'}))
}
console.log(JSON.stringify({passed:tests.length,tests}))
