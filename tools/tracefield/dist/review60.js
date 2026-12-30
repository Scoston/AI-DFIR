// SPDX-License-Identifier: Apache-2.0
const context60=typeof module!=='undefined'?require('./context60.js'):{validArea,alternatives,plotAreas,auditFamilies}
// Exploratory only. Never changes a hold into permission.
function scenario63(d,audit){
 const p=d.scenario
 if(!p)return null
 if(![p.prior,p.missCost,p.falseCost].every(Number.isFinite)||p.prior<=0||p.prior>=1||Math.min(p.missCost,p.falseCost)<=0||p.missCost>1e12||p.falseCost>1e12)
  throw Error('scenario')
 const families=audit.groups.map(g=>{
  const rows=g.map(x=>d.reports[x.report-1])
  if(rows.some(r=>!r.independent||!Number.isFinite(r.lr)||r.lr<0.001||r.lr>1000||r.lr!==rows[0].lr))throw Error('family')
  return Math.log(rows[0].lr)
 })
 const logit=Math.log(p.prior/(1-p.prior))+families.reduce((a,b)=>a+b,0)
 const prob=x=>1/(1+Math.exp(-x)),posterior=prob(logit)
 return {posterior,ifRemoved:families.map(x=>prob(logit-x)),expectedMiss:posterior*p.missCost,expectedFalse:(1-posterior)*p.falseCost}
}
function assess(d,now){
 const holds=new Set(),flag=t=>holds.add(t),origin=new Set(),quotes=[],docs=new Set(),ids=new Set(),sides=new Map()
 const clean=x=>String(x??'').toLowerCase().normalize('NFKC').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
 const required=(o,keys)=>keys.split(' ').every(k=>typeof o[k]==='string'&&o[k].trim())
 if(!required(d,'question owner deadline consequence reversal alternative hypothesis entity dissent missing'))flag('Complete the decision record')
 if(!(Date.parse(d.deadline)>now))flag('Decision deadline missing or elapsed')
 if(clean(d.hypothesis)===clean(d.alternative))flag('Add a distinct competing explanation')
 if(!Array.isArray(d.reports)||d.reports.length>1000)throw Error('Use an array of up to 1,000 reports')
 const aliases=new Map()
 for(const r of d.reports){
  if(!required(r,'id origin source acquired observed expires document quote language entity stance method custody rights reviewer')){flag('Incomplete evidence record');continue}
  if(ids.has(r.id))flag('Repeated report identifier')
  ids.add(r.id)
  const t=['observed','acquired','expires'].map(k=>Date.parse(r[k]))
  if(!(t[0]<=t[1]&&t[1]<=now&&now<t[2]))flag('Expired or inconsistent observation times')
  // A correctly copied quote can still contradict the recorded stance.
  const wanted=clean(d.hypothesis)
  if(['open','closed'].includes(wanted)&&r.language==='en'&&r.stance==='supports'){
   const q=clean(r.quote),entity=clean(d.entity)
   const other=wanted==='open'?'closed':'open'
   if(q.split(' ').includes(other)||/\b(?:not|never|might|may|possibly|could|was|were|will|reportedly|if|yesterday)\b/u.test(q)||/[?]/u.test(r.quote))
    flag('Check quoted status, uncertainty and time against the hypothesis')
   if(/\d/u.test(entity)&&/\d/u.test(q)&&!(' '+q+' ').includes(' '+entity+' '))
    flag('Check the numbered entity in the quotation')
  }
  if(!r.document.includes(r.quote)||!clean(r.quote))flag('Quotation unavailable in supplied document')
  if(r.language!=='en'&&(!r.translation?.trim()||r.translationVerified!==true))flag('Translation requires review')
  if(!['supports','challenges'].includes(r.stance))flag('Unknown evidence stance')
  if(clean(r.entity)!==clean(d.entity)&&!(d.aliases||[]).map(clean).includes(clean(r.entity)))flag('Unresolved entity')
  if(r.entityVerified!==true)flag('Confirm entity mapping')
  if(r.media&&(!r.media.policy||r.media.status!=='trusted'||r.media.consistent!==true))flag('Check media policy and consistency')
  if('location' in r&&!context60.validArea(r.location))flag('Provide latitude, longitude and a positive uncertainty radius in km')
  if(r.independent!==true)flag('Verify acquisition independence')
  if(docs.has(clean(r.document))||origin.has(clean(r.origin)))flag('Shared document or origin')
  docs.add(clean(r.document));origin.add(clean(r.origin))
  const tokens=new Set(clean(r.quote).split(' '))
  for(const p of quotes){
   const j=[...tokens].filter(w=>p.has(w)).length/new Set([...tokens,...p]).size
   if(j>=0.8)flag('Possible repeated reporting')
  }
  quotes.push(tokens);sides.set(r.stance,(sides.get(r.stance)||0)+1)
 }
 if(origin.size<2)flag('Fewer than two declared origins')
 if(sides.size>1)flag('Resolve contradictory reports')
 if(d.dissent?.trim().toLowerCase()!=='none')flag('Review recorded dissent')
 if(d.missing?.trim().toLowerCase()!=='none')flag('Review evidence gaps')
 const audit=context60.auditFamilies(d.reports,now)
 audit.issues.forEach(flag)
 if(!sides.get('supports'))flag('No evidence supports the proposed judgment')
 if(!/(Z|[+-]\d\d:\d\d)$/.test(d.deadline||''))flag('Specify decision deadline time zone')
 const brief={owner:d.owner,question:d.question,hypothesis:d.hypothesis,alternative:d.alternative,consequence:d.consequence,reverseIf:d.reversal,gaps:d.missing,dissent:d.dissent,reassessBy:[d.deadline,audit.recheck].filter(Boolean).sort((a,b)=>Date.parse(a)-Date.parse(b))[0]}
 const matrix=d.reports.map(r=>({id:r.id,sourceReliability:r.sourceReliability||'unrated',claimCredibility:r.claimCredibility||'unrated',stance:r.stance,alternativeStance:r.alternativeStance||'unassessed'}))
 const leads=[]
 const passages=new Map()
 for(const [i,r] of d.reports.entries()){
  const words=clean(r.document).slice(0,4000).split(' ')
  for(let k=0;k<=words.length-7;k++){
   const key=words.slice(k,k+7).join(' ')
   if(passages.has(key)&&passages.get(key)!==i){leads.push([passages.get(key)+1,i+1]);break}
   passages.set(key,i)
  }
 }
 if(leads.length)flag('Review repeated seven-word passages for a common source')
 let scenario=null
 try{if(!holds.size)scenario=scenario63(d,audit)}catch{flag('Check scenario costs, prior and family likelihood ratios')}
 return {brief,matrix,leads,scenario,audit,prompts:context60.alternatives(d),time:new Date(now).toISOString(),status:holds.size?'Hold':'Peer review only',holds:[...holds],origins:origin.size,stances:Object.fromEntries(sides)}
}
if(typeof module!=='undefined')module.exports=assess
else{
 const el=id=>document.getElementById(id),input=el('case'),out=el('out')
 let record,timer
 function reset(){if(timer)clearTimeout(timer);el('areas').hidden=true;el('legend').textContent='';record=null;el('save').disabled=true;out.textContent='Run review to check this draft.'}
 input.oninput=reset
 el('clear').onclick=()=>{input.value='';reset();input.focus()}
 el('run').onclick=()=>{
  reset()
  try{
   const d=JSON.parse(input.value),r=assess(d,Date.now())
   record={schema:'TraceField-6.3-preview.1',assessment:r,input:d}
   out.textContent=[r.status,r.origins+' declared origins',...r.holds.map(h=>'• '+h)].join('\n')
   out.textContent+='\n\n'+r.audit.groups.length+' evidence families from supplied identifiers. Independence requires verification.\nRecheck by '+(r.audit.recheck||'unknown')+'\n\nIf you remove one family\n'+r.audit.removal.slice(0,20).map(x=>'Remove reports '+x.remove.join(', ')+' → '+x.support+' supporting, '+x.challenge+' challenging families remain').join('\n')+(r.audit.removal.length>20?'\nFull list in export.':'')
   out.textContent+='\n\nAlternatives to test\n'+r.prompts.join('\n')
   out.textContent+='\n\nDecision brief\n'+[d.question,d.hypothesis+' vs '+d.alternative,'Owner · '+d.owner,'Consequence · '+d.consequence,'Reverse if · '+d.reversal,'Gaps · '+d.missing,'Dissent · '+d.dissent].join('\n')
   if(r.leads.length)out.textContent+='\nShared text in reports '+r.leads.map(pair=>pair.join(' and ')).join(', ')
   if(r.scenario)out.textContent+='\n\nAssumption check only · '+(100*r.scenario.posterior).toFixed(1)+'% under supplied inputs. Expected losses for a miss / false alarm · '+r.scenario.expectedMiss.toFixed(2)+' / '+r.scenario.expectedFalse.toFixed(2)+'\nProbability after removing each family · '+r.scenario.ifRemoved.map(x=>(100*x).toFixed(1)+'%').join(', ')
   const delay=Date.parse(r.brief.reassessBy)-Date.now()
   if(typeof window!=='undefined'&&delay>0&&delay<2147483646)timer=setTimeout(()=>el('run').click(),delay+5)
   const lines=d.reports.map(({location:l},i)=>context60.validArea(l)?(i+1)+'. '+l.lat+'°, '+l.lon+'° ± '+l.radiusKm+' km':'').filter(Boolean)
   if(lines.length){
    el('areas').hidden=false
    el('legend').textContent=lines.join('\n')
    context60.plotAreas(el('map'),d.reports)
   }
   el('save').disabled=false
  }catch{out.textContent='Check JSON syntax, required text fields and reports array.'}
 }
 el('save').onclick=()=>{
  if(!record)return
  el('run').click()
  if(!record)return
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(record,null,2)],{type:'application/json'}));a.download='tracefield-review.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
 }
 el('sample').onclick=()=>{
  const stamp=n=>new Date(Date.now()+n*60000).toISOString()
  const reports=['The port has resumed cargo transfers after inspection.','An inbound ship unloaded goods at berth four.'].map((document,i)=>({id:String(i+1),location:{lat:12,lon:155+i*7,radiusKm:490},origin:'Observer A',source:'Training log '+i,method:'Direct observation',observed:stamp(-20),acquired:stamp(-10),expires:stamp(20),document,quote:document,language:'en',entity:'Example Harbor',entityVerified:true,independent:true,stance:'supports',custody:'Training fixture',rights:'Synthetic',reviewer:'Exercise'}))
  input.value=JSON.stringify({question:'Is Example Harbor operating?',entity:'Example Harbor',owner:'Duty analyst',deadline:stamp(30),hypothesis:'Open',alternative:'Restricted access',consequence:'Delay delivery',reversal:'Closure notice',dissent:'none',missing:'none',reports},null,2)
  el('run').click()
 }
 el('sample').click()
}
