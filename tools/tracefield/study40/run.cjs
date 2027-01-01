// SPDX-License-Identifier: Apache-2.0
'use strict'
const fs=require('node:fs'),a=require('node:assert/strict')
const R=require('../dist/reliability40'),Q=require('../dist/science'),I=require('../dist/insights40'),old=require('../frozen30/science'),L=require('../frozen30/lab30')
const {fixture,now,cal}=require('./fixture.cjs')
let seed=4072026
const rand=()=>((seed=(Math.imul(seed,1664525)+1013904223)>>>0)/4294967296)
const assess=(engine,rows,f)=>engine.assess(rows,f,cal,'fixture','exercise',now).result.decision==='Leans yes'
const result={design:'Synthetic software exercises. Seed 4072026. No participants or live provider outputs.'}
const counts={}
for(const condition of ['independent','explicit denial','unknown','shared identifier','concealed and falsely verified','background only']){
 let before=0,after=0
 for(let i=0;i<100;i++){
  const {rows,f}=fixture(i)
  if(condition==='explicit denial')rows[1].independence='Not independent'
  if(condition==='unknown')rows[1].independenceStatus='unknown'
  if(condition==='shared identifier')rows.forEach(r=>r.originalId='a')
  if(condition==='background only')rows.forEach(r=>r.note='https://example.invalid/glossary')
  before+=+assess(old,rows,f);after+=+assess(Q,rows,f)
 }
 counts[condition]={n:100,before,after}
}
result.TF401=counts
const phrases=[
 ['port','closed','not closed','will be closed','airport closed'],
 ['порт','закрыт','не закрыт','будет закрыт','аэропорт закрыт'],
 ['港口','关闭','没有关闭','将关闭','机场关闭'],
 ['puerto','cerrado','no cerrado','mañana cerrado','aeropuerto cerrado'],
 ['port','fermé','pas fermé','demain fermé','aéroport fermé'],
 ['hafen','geschlossen','nicht geschlossen','morgen geschlossen','flughafen geschlossen'],
 ['ميناء','مغلق','غير مغلق','سوف مغلق','مطار مغلق']]
const language=[]
for(const [entity,status,negation,future,other] of phrases){
 const results=[]
 for(const text of [entity+' '+status,entity+' '+negation,entity+' '+future,other]){
  const {rows,f}=fixture()
  f.aliases=[entity]; Object.assign(rows[1],{text,entity})
  results.push([assess(old,rows,f),assess(Q,rows,f)])
 }
 language.push({entity,results})
}
result.TF402={order:['support','negation','future','other entity'],pairs:'v3,v4 positive',language}
const order=[]
for(const pos of [0,25,98,100,200,498]){
 const items=Array.from({length:500},(_,i)=>({text:i===pos||i===pos+1?'Same short text':'Separate '+i}))
 const ids=R.graph(items).ids
 order.push({pos,old:L.dependencyReview(items,ids).signals.length,current:R.screen(items,ids).signals.length})
}
result.TF403=order
const {repeat,independent}=require('../followup30.json').extension4000
result.TF404=[.01,.05,.1,.25,.5].map(prevalence=>{
 const tp=10000*prevalence*repeat.flagged/2000,fp=10000*(1-prevalence)*independent.flagged/2000
 return {prevalence,newFlags:tp+fp,precision:tp/(tp+fp),hoursIf3Minutes:(tp+fp)/20}
})
result.TF405={}
for(const key of ['collected','ingested','effective','time','resolved']){
 let before=0,after=0
 for(const offset of [1,1000,60000,86400000]){
  const {rows,f}=fixture(),c=structuredClone(cal),later=new Date(now+offset).toISOString()
  if(key==='resolved')c[0][key]=later
  else rows[1][key]=later
  const run=engine=>+(engine.assess(rows,f,c,'fixture','exercise',now).result.decision==='Leans yes')
  before+=run(old);after+=run(Q)
 }
 result.TF405[key]={n:4,before,after}
}
// One synthetic latent truth per draw. Naive majority is a binary baseline, not the v3 gate.
result.TF406=[]
for(const mode of ['independent','half copied','source drift']){
 const n=4000
 const methods=['majority','assumedBayes','familyBayes'].map(method=>({method,correct:0,brier:0}))
 for(let i=0;i<n;i++){
  const truth=rand()<.5,acc=[.9,.65,.65],copy=mode==='half copied'&&rand()<.5
  const votes=acc.map((accuracy,j)=>({accuracy,support:rand()<(mode==='source drift'&&j===0?.35:accuracy)?truth:!truth}))
  if(copy)votes[2].support=votes[1].support
  const probs=[+(votes.filter(x=>x.support).length>=2),I.bayes(votes),I.bayes(copy?votes.slice(0,2):votes)]
  probs.forEach((p,j)=>{methods[j].correct+=+((p>=.5)===truth);methods[j].brier+=(p-Number(truth))**2/n})
 }
 result.TF406.push({mode,n,methods})
}
for(const [path,data] of [['results.json',result],['../dist/studies40.json',result]]){
 const file=__dirname+'/'+path,s=JSON.stringify(data,null,2)+'\n'
 if(process.argv.includes('--verify'))a.equal(fs.readFileSync(file,'utf8'),s)
 else fs.writeFileSync(file,s)
}
console.log('TF401–406 complete')
