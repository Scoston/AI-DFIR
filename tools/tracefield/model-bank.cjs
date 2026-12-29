// Export deterministic public software fixtures only. No field packet inputs.
'use strict'
const T=require('./trial.cjs')
const train=T.generate(T.random('TF21-training-v1'),512)
const signature=c=>JSON.stringify(c.rows.map(r=>JSON.stringify(r)).sort())
const E=require('./dist/evidence.js')
const seen=new Set(train.map(signature))
function bank(shift){
 const rng=T.random('TF22-bank-'+shift),tests=[]
 for(let i=0;tests.length<240;i++){
  const c=T.generate(rng,8)[0]
  if(shift){
   // One or two earlier versions of one link. Revisions change status.
   const a=c.rows.find(r=>r.link.endsWith('/a'))
   if(!a)continue
   for(let h=5;h<6+(i%2);h++){
    const stamp=a.collected.slice(0,11)+'0'+h+':00:00Z'
    c.rows.splice(Math.floor(rng()*(c.rows.length+1)),0,{...a,text:a.text==='open'?'closed':'open',collected:stamp,ingested:stamp,effective:stamp})
   }
  }
  const s=signature(c)
  if(seen.has(s))continue
  seen.add(s)
  c.id=(shift?'R':'B')+String(tests.length+1).padStart(3,'0')
  const t=T.trace(c),policy=t.disagreement?'conflict':t.families<2?'insufficient':t.summary[0][1]
  const cutoff=Date.parse('2026-05-12T12:00:00Z')
  const clean={rows:E.replay(c.rows,cutoff,cutoff,cutoff)}
  tests.push({c,label:T.key(c),knn:T.predict(c).suggestion,policy,clean,cleanKnn:T.predict(clean).suggestion})
 }
 return tests
}
console.log(JSON.stringify({train:train.map(c=>({c,label:T.key(c)})),base:bank(false),revisions:bank(true)}))
