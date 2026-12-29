// SPDX-License-Identifier: Apache-2.0
'use strict'
const Insights40=(()=>{
 const R=typeof module==='undefined'?Reliability40:require('./reliability40')
 const Q=typeof module==='undefined'?Science:require('./science')
 const D=typeof module==='undefined'?Decision30:require('./decision30')
 const ok=(b,m)=>{if(!b)throw Error(m)}
 const rate=x=>Number.isFinite(x)&&x>=0&&x<=1
 const avg=a=>a.reduce((s,v)=>s+v,0)/a.length
 const logistic=x=>1/(1+Math.exp(-x))
 const logit=p=>Math.log(p/(1-p))
 // Beta shrinkage. Hyperparameters are assumptions, never estimated from current labels.
 function reliability(history,origin,domain){
  const eligible=history.filter(x=>x.domain===domain)
  const own=eligible.filter(x=>x.origin===origin)
  const rest=eligible.filter(x=>x.origin!==origin)
  const mean=(2+rest.filter(x=>x.correct).length)/(4+rest.length)
  return (4*mean+own.filter(x=>x.correct).length)/(4+own.length)
 }
 function bayes(families,prior=.5){
  ok(rate(prior)&&prior>0&&prior<1,'Prior must be strictly between zero and one')
  let odds=logit(prior)
  for(const {accuracy,support,dependence=0} of families){
   ok(rate(accuracy)&&accuracy>0&&accuracy<1&&rate(dependence)&&typeof support==='boolean','Check likelihoods')
   // A dependent observation repeats the previous vote with probability one in this conditional model.
   const yes=support?accuracy:1-accuracy
   odds+=Math.log((dependence+(1-dependence)*yes)/(dependence+(1-dependence)*(1-yes)))
  }
  return logistic(odds)
 }
 function cost({fp,fn,delay,review,miss,falseAlarm},p){
  ok(rate(p)&&[fp,fn,delay,review].every(x=>Number.isFinite(x)&&x>=0)&&rate(miss)&&rate(falseAlarm),'Supply costs and conditional error rates')
  const expected={act:(1-p)*fp,wait:p*fn,check:review+delay+p*miss*fn+(1-p)*falseAlarm*fp}
  return {p,expected,best:Object.keys(expected).filter(k=>expected[k]===Math.min(...Object.values(expected)))}
 }
 function causal(data){
  const groups=new Map()
  for(const {stratum,x,y} of data){
   ok(typeof stratum==='string'&&stratum.trim()&&[0,1].includes(x)&&[0,1].includes(y),'Binary x,y and pre-exposure stratum required')
   if(!groups.has(stratum))groups.set(stratum,[[],[]])
   groups.get(stratum)[x].push(y)
  }
  ok(groups.size,'No causal data')
  let standardized=0
  for(const [a,b] of groups.values()){
   ok(a.length&&b.length,'No overlap within stratum')
   standardized+=(avg(b)-avg(a))*(a.length+b.length)/data.length
  }
  const marginal=x=>avg(data.filter(r=>r.x===x).map(r=>r.y))
  return {crude:marginal(1)-marginal(0),standardized,assumptions:'Requires exchangeability given strata, consistency, positivity and no interference. No causal identification by software.'}
 }
 function drift(cal){
  const sorted=R.events(cal)
  if(sorted.length<40)return {status:'insufficient',events:sorted.length}
  const k=Math.floor(sorted.length/2),early=Q.scores(sorted.slice(0,k)),late=Q.scores(sorted.slice(k))
  const mix=x=>x.bands.map(b=>(b.n||0)/x.n).concat(1-x.coverage)
  const tv=mix(early).reduce((s,v,i)=>s+Math.abs(v-mix(late)[i]),0)/2
  return {early,late,tv,alert:tv>=.15||early.brier===null||late.brier===null||late.brier-early.brier>=.05||early.coverage-late.coverage>=.1}
 }
 function analyze({items,inputs,cal=[],calOrigin='',source='Scenario',history=[],prior=.5,costs,causalData,previous},now=Date.now()){
  ok(items.length>=1&&items.length<=500,'Supply 1–500 records')
  const base=Q.assess(items,inputs,cal,calOrigin,source,now)
  const {scope,graph,result}=base
  const cutoff=inputs.asOf?Math.min(now,Date.parse(inputs.asOf)):now
  const keys=new Set()
  for(const h of history){
   const key=JSON.stringify([h.domain,h.origin,h.eventId])
   ok(!keys.has(key)&&h.eventId&&h.origin&&typeof h.correct==='boolean'&&R.validDate(h.resolved)&&Date.parse(h.resolved)<cutoff,'Supply unique prior source events before cutoff')
   keys.add(key)
  }
  const scoped=scope.index.map(i=>items[i]),g=R.graph(scoped)
  const votes=[],timeline=[],nodes=[],edges=[]
  for(const [id,indices] of g.families){
   const a=indices.map(i=>scoped[i]),labels=new Set(a.map(r=>R.norm(r.value)))
   const family=scope.index[id]+1
   const valid=labels.size===1&&a.every(r=>!R.check(r,inputs,now).length&&r.integrity!=='disputed'&&r.origin&&r.basis&&!r.collision)
   const sourceRate=Math.min(...a.map(r=>reliability(history,r.origin,inputs.domain)))
   const credibility=Math.min(...a.map(r=>r.credibility??1))
   const dep=Math.max(...a.map(r=>r.dependence??0))
   ok(a.every(r=>rate(r.credibility??1)&&rate(r.dependence??0)),'Check dependency and credibility probabilities')
   if(valid)votes.push({family,sourceRate,credibility,accuracy:.5+credibility*(sourceRate-.5),support:R.norm(a[0].value)===R.norm(inputs.expected),dependence:dep,translated:a.some(x=>x.english)})
   for(const j of indices){
    const r=scoped[j],record=scope.index[j]+1
    timeline.push({record,family,at:r.collected,claim:r.subject,value:r.value,language:r.language,interpretation:R.interpret(r,inputs)})
    nodes.push({id:'E'+record,kind:'observation',locator:r.locator||r.link,original:r.text,translation:r.english,translator:r.translator,acquired:r.collected})
    edges.push({from:'E'+record,to:'F'+family,kind:'family',assumedDependence:r.dependence??0})
    if(r.english)edges.push({from:'T'+record,to:'E'+record,kind:'translation',tool:r.translator||'unknown'})
    for(const m of r.media||[])edges.push({from:'E'+record,to:m.sha256,kind:m.type||'media',locator:m.locator,verified:false})
   }
  }
  timeline.sort((a,b)=>String(a.at).localeCompare(String(b.at)))
  // Do not treat unresolved textual duplicates as distinct Bayesian votes.
  if(scope.coverage.signals.length)votes.length=0
  const posterior=bayes(votes,prior)
  const alignment=timeline.map(t=>({record:t.record,canonical:inputs.target,aligned:t.interpretation==='supports',value:t.value,language:t.language,polarity:R.norm(t.value)===R.norm(inputs.expected)?'supports':'opposes'}))
  const scenarios=[{name:'Baseline',p:posterior},{name:'Exclude translations',p:bayes(votes.filter(v=>!v.translated),prior)},
    {name:'Uncertain common origin',p:bayes(votes.map(v=>({...v,dependence:1})),prior)}]
  for(const id of new Set(graph.ids)){
   const rest=items.filter((r,i)=>graph.ids[i]!==id)
   scenarios.push({name:'Remove family '+(id+1),p:bayes(votes.filter(v=>graph.ids[v.family-1]!==id),prior),
    decision:rest.length?Q.assess(rest,inputs,cal,calOrigin,source,now).result.decision:'Abstain'})
  }
  const transitions=timeline.slice(1).map((r,i)=>({from:timeline[i].record,to:r.record,changed:R.norm(r.value)!==R.norm(timeline[i].value),crossLanguage:!!(r.language&&timeline[i].language&&r.language!==timeline[i].language),sameFamily:r.family===timeline[i].family}))
  const quality={sourceBasis:scoped.length>0&&scoped.every(r=>r.basis&&r.locator||r.basis&&r.link),alternative:!!inputs.alternative?.trim(),challenge:!!inputs.challenge?.trim(),
   clearUncertainty:!!inputs.confidenceBasis?.trim(),independence:scope.families.length>=2&&!scope.coverage.signals.length&&scoped.every(r=>!R.check(r,inputs,now).length),
   translationTrace:scoped.every(r=>!r.english||r.translator),mediaTrace:scoped.every(r=>(r.media||[]).every(m=>/^[a-f0-9]{64}$/i.test(m.sha256)&&m.locator))}
  const requirements=scope.required.map(category=>({question:inputs.question,category,records:scope.index.filter(i=>R.norm(items[i].category)===category).map(i=>i+1),missing:scope.missing.includes(category)}))
  return {base,alignment,quality,requirements,timeline,transitions,nodes,edges,links:graph.links,background:scope.coverage.references,
   hypotheses:{claim:inputs.expected,complement:'Other than '+inputs.expected,prior,posterior,votes,assumption:'Exploratory symmetric likelihoods. No learned independence or automatic action.'},
   scenarios,costSensitivity:costs?scenarios.map(s=>({name:s.name,...cost(costs,s.p)})):undefined,
   causal:causalData?causal(causalData):undefined,drift:drift(cal),
   changed:previous?{before:previous.result.decision,after:result.decision,newGaps:result.reasons.filter(x=>!previous.result.reasons.includes(x)),resolved:previous.result.reasons.filter(x=>!result.reasons.includes(x))}:undefined}
 }
 return {reliability,bayes,cost,causal,drift,analyze}
})()
if(typeof module!=='undefined')module.exports=Insights40
