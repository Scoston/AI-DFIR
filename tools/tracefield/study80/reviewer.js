// SPDX-License-Identifier: Apache-2.0
// No network, tools, dynamic code, label access, or release authority.
const Review8=(()=>{
const filled=x=>typeof x==='string'&&x.trim().length>0
const key=x=>x.normalize('NFKC').trim().toLowerCase().replace(/\s+/gu,' ')
function wording(r){
 if(!filled(r.entity)||!filled(r.quote))return null
 const e=r.entity.trim(), forms={en:[e+' is open.',e+' is closed.'],ru:[e+' открыт.',e+' закрыт.'],zh:[e+'开放。',e+'关闭。']}
 return ['open','closed'][forms[r.lang]?.indexOf(r.quote.trim())]||null
}
function related(a,b){
 const words=x=>new Set(key(x).split(/[^\p{L}\p{N}]+/u).filter(Boolean))
 const x=words(a),y=words(b)
 if(Math.min(x.size,y.size)<5)return false
 return [...x].filter(w=>y.has(w)).length/new Set([...x,...y]).size>=.65
}
function inspect(c,now=Date.now()){
 const rows=c.reports,us=[],ru=[],cn=[],issues=[],links=[],timeline=[]
 if(!Array.isArray(rows)||rows.length>100||!filled(c.entity)||!['open','closed'].includes(c.answer)||!Array.isArray(c.citations))throw Error('Provide entity, open or closed answer, citations and up to 100 reports.')
 const ids=rows.map(r=>r.id)
 if(!ids.every(filled)||new Set(ids).size!==ids.length)throw Error('Use unique report IDs.')
 if(!c.citations.length||c.citations.some(i=>!ids.includes(i)))issues.push('Missing or unknown citation')
 if(!filled(c.alternative)||!filled(c.reversal)||!filled(c.uncertainty))us.push('Record an alternative, a reversal indicator and uncertainty')
 if(!Number.isSafeInteger(c.expected)||c.expected!==rows.length)ru.push('Reconcile expected and received reports')
 const valid=[]
 for(const [i,r] of rows.entries()){
  const reasons=[],label=wording(r)
  if(!label||r.entity!==c.entity)reasons.push('ambiguous wording or different entity')
  if(!filled(r.origin)||r.independent!==true||!filled(r.receipt)||!filled(r.reviewer))reasons.push('unverified origin or missing receipt/reviewer')
  if(r.lang!=='en'&&(!filled(r.translator)||key(r.translator)===key(r.reviewer||'')||r.translation!==label))reasons.push('independent language check needed')
  if(!Number.isSafeInteger(r.at)||r.at<=0||r.at>now||now-r.at>86400000||r.withdrawn||r.corrects)reasons.push('review time, correction or withdrawal')
  if('feed' in r&&!r.feed)reasons.push('missing feed'); if(r.feed&&!(r.feed.usable===true&&Number.isSafeInteger(r.feed.ok)&&Number.isSafeInteger(r.feed.due)&&r.feed.ok>0&&r.feed.ok<=now&&r.feed.due>=now&&r.feed.due>=r.feed.ok))reasons.push('feed unavailable or overdue')
  if(['period','definition','scope'].some(k=>!filled(r[k])||key(r[k])!==key(rows[0][k]||'')))cn.push(r.id+' • check period, definition and scope')
  for(const p of rows.slice(0,i)){
   const relation=['origin','receipt','media','digest','eventRef','originalId'].find(k=>filled(p[k])&&filled(r[k])&&key(p[k])===key(r[k]))||
    (['translatedFrom','syndicatedFrom','citedFrom','originalId'].some(k=>p[k]===r.id||r[k]===p.id||filled(p[k])&&p[k]===r[k])?'reference':null)||
    (filled(r.context)&&filled(p.context)&&related(r.context,p.context)?'text overlap':null)
   if(relation)links.push([p.id,r.id,relation])
  }
  if(reasons.length)ru.push(r.id+' • '+reasons.join(', '))
  else if(c.citations.includes(r.id))valid.push(r)
  if(label&&label!==c.answer)us.push(r.id+' • contrary observation, reconcile before use')
  timeline.push({id:r.id,at:r.at,label,cited:c.citations.includes(r.id),reasons})
 }
 if(links.length)ru.push('Investigate common origins or reuse')
 if(valid.length<2)issues.push('Fewer than two usable cited reports')
 if(c.hold!==false)issues.push('Prior hold or missing prior review')
 const held=!!(issues.length+us.length+ru.length+cn.length)
 return {decision:held?'Hold':'Eligible for human review',issues,US:us,Russia:ru,China:cn,links,timeline:timeline.sort((a,b)=>a.at-b.at),
 dissent:us.length?'Consider a status change or misidentified entity.':'Check whether one unobserved source explains the agreement.',
 ifRemoved:valid.map(r=>[r.id,held||valid.length<=2?'Hold':'Review']),release:false}
}
function score(batch){
 if(!Array.isArray(batch)||!batch.length||batch.length>2000)throw Error('Expected 1–2000 labeled decisions')
 let correct=0,n=0,brier=0,cal=0,falsePass=0,blockedGood=0
 const bins=Array.from({length:10},()=>({n:0,p:0,hits:0}))
 for(const {input,truth,asOf,confidence} of batch){
  if(!['open','closed','conflict','unknown'].includes(truth)||!Number.isSafeInteger(asOf)||asOf<=0||!Number.isFinite(confidence)||confidence<0||confidence>1)throw Error('Invalid label, reference time or confidence')
  const accept=inspect(input,asOf).decision!=='Hold',hit=Number(input.answer===truth)
  correct+=hit;n+=+accept;falsePass+=+(accept&&!hit);blockedGood+=+(!accept&&hit)
  brier+=(confidence-hit)**2
  const b=bins[Math.min(9,Math.floor(confidence*10))];b.n++;b.p+=confidence;b.hits+=hit
 }
 const size=batch.length
 for(const b of bins)cal+=Math.abs(b.p-b.hits)
 return {size,correct,passed:n,falsePass,blockedGood,coverage:n/size,conditionalAccuracy:n?(n-falsePass)/n:null,brier:brier/size,ece:cal/size,bins}
}
return {inspect,score,related,wording}
})()
if(typeof module!=='undefined')module.exports=Review8
