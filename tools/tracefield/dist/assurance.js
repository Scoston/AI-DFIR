// SPDX-License-Identifier: Apache-2.0
'use strict'
const Assurance=(()=>{
 const day=86400000, clean=s=>String(s??'').normalize('NFKC').toLowerCase().replace(/\s+/gu,' ').trim()
 const when=x=>typeof x==='string'&&/(Z|[+-]\d\d:\d\d)$/.test(x)?Date.parse(x):NaN
 const id=x=>typeof x==='string'&&clean(x)&&!['unknown','unverified','n/a','none','?'].includes(clean(x))
 const unique=x=>[...new Set(x)]
 function genealogy(items){
  const parent=items.map((_,i)=>i),seen=new Map(),edges=[]
  function root(i){while(parent[i]!==i){parent[i]=parent[parent[i]];i=parent[i]}return i}
  items.forEach((r,i)=>{
   const tokens=[['publisher',r.origin],['source',r.originalId],['source',r.acquisition],['source',r.translatedFrom],['source',r.syndicatedFrom],['source',r.citedFrom],['digest',r.digest],...((r.media||[]).map(m=>['digest',m.sha256]))]
   for(const [type,value] of tokens)if(id(value)){
    const key=type+':'+clean(value)
    if(seen.has(key)){
     const j=seen.get(key);if(root(i)!==root(j)){edges.push([j+1,i+1,type]);parent[root(i)]=root(j)}
    }else seen.set(key,i)
   }
  })
  return {edges,roots:items.map((_,i)=>root(i)+1)}
 }
 function drift(history,origin,domain,now){
  const h=new Map()
  for(const r of history)if(r.origin===origin&&r.domain===domain&&typeof r.correct==='boolean'&&id(r.eventId)&&when(r.resolved)<=now)h.set(r.eventId,r)
  const a=[...h.values()].sort((x,y)=>when(x.resolved)-when(y.resolved))
  let s=1,n=2
  for(const x of a){const w=2**(-(now-when(x.resolved))/(30*day));s+=w*x.correct;n+=w}
  const rate=x=>x.reduce((s,v)=>s+v.correct,0)/x.length
  const drop=a.length>=20?rate(a.slice(-20,-10))-rate(a.slice(-10)):null
  return {origin,n:a.length,weighted:s/n,drop,review:drop!==null&&drop>=.3-1e-9}
 }
 function collapse(outputs){
  const valid=outputs.map(clean).filter(v=>['open','closed','conflict','insufficient'].includes(v))
  const peak=Math.max(0,...unique(valid).map(v=>valid.filter(x=>x===v).length))
  return {n:outputs.length,valid:valid.length,distinct:unique(valid).length,peak,hold:outputs.length<8||valid.length<8||peak/valid.length>=.9}
 }
 function score(rows,now=Date.now()){
  const seen=new Set(),scored=[],errors=[]
  for(const r of rows){
   if(!id(r.id)||seen.has(r.id))throw Error('Each forecast needs a unique ID')
   seen.add(r.id)
   if(!Number.isFinite(r.p)||r.p<0||r.p>1||!(when(r.issued)<when(r.due)&&when(r.issued)<=now))throw Error('Check forecast probability or dates')
   if(r.actual==null)continue
   if(![0,1].includes(r.actual)||!(when(r.resolved)>=when(r.due)&&when(r.resolved)<=now)||!id(r.evidence))throw Error('Outcome needs dated evidence after the forecast window')
   scored.push((r.p-r.actual)**2)
   if((r.p>=.5)!==!!r.actual)errors.push(r.id)
  }
  return {n:scored.length,pending:rows.length-scored.length,brier:scored.length?scored.reduce((a,b)=>a+b)/scored.length:null,errors}
 }
 function context(text,base){
  const s=clean(text).replaceAll('關','关').replaceAll('閉','闭').replaceAll('開','开').replaceAll('營','营')
  if(/(?:^|\s)(?:no|nunca|tampoco|ليس|ليست|لم|لن|لا|قد)(?:\s|$)/u.test(s.normalize('NFD').replace(/\p{M}/gu,'')))return 'uncertain'
  if(/^(?:el puerto está cerrado|le port est fermé)[.!]?$/u.test(s))return 'closed'
  if(/[?？¿]|\b(?:might|may|was|not|if|will|reported|allegedly|apparently)\b|(?:^|\s)(?:не|был[аио]?|если|может|будет|якобы|сообщили)(?:\s|$)|如果|尚未|没有|沒有|未|不|据称|可能|吗|嗎|曾经|曾經|将|將|昨天|据报道|«|»|“|”/u.test(s))return 'uncertain'
  if(/^(?:порт|причал|терминал|гавань|ворота) (?:сейчас )?открыт[аыо]?[.!]?$/u.test(s)||/^(?:港口|码头|碼頭)(?:目前|现在|現在)?(?:开放|恢复通行|恢復通行)[。!]?$/u.test(s))return 'open'
  if(/^(?:порт|причал|терминал|гавань|ворота) (?:сейчас )?закрыт[аыо]?[.!]?$/u.test(s)||/^(?:港口|码头|碼頭)(?:目前|现在|現在)?(?:关闭|暂停运营)[。!]?$/u.test(s))return 'closed'
  return base(s).label
 }
 function review(data,now=Date.now(),interpret){
  const {items,inputs:f}=data
  if(!Array.isArray(items)||!items.length||items.length>2000||!f)throw Error('Provide 1–2,000 reports and an assessment question')
  if(f.asOf){if(!Number.isFinite(when(f.asOf)))throw Error('Invalid assessment date');now=Math.min(now,when(f.asOf))}
  const graph=genealogy(items),issues=[],timeline=[],families=new Set(),sources=new Map()
  const add=s=>issues.push(s)
  const target=clean(f.target),expected=clean(f.expected),ttl=data.freshHours??24
  if(!target||!['open','closed'].includes(expected)||!Number.isFinite(ttl)||ttl<=0||ttl>8760)throw Error('Check target, expected status or freshness window')
  const registry=data.entities||[],resolutions=[]
  items.forEach((r,i)=>{
   const ref='E'+(i+1),t=when(r.collected),ingested=when(r.ingested),fail=[]
   const candidates=registry.filter(e=>[e.name,...(e.aliases||[])].some(v=>clean(v)===clean(r.entity))&&(!r.region||!e.region||clean(e.region)===clean(r.region)))
   if(candidates.length!==1||!id(data.targetId)||data.targetId!==candidates[0].id)fail.push('ambiguous or different entity')
   if(!(t<=ingested&&ingested<=now&&now-t<=ttl*3600000)||r.until&&!(when(r.until)>now)||r.effective&&!(when(r.effective)<=now))fail.push('stale or invalid chronology')
   if(!id(r.origin)||!id(r.locator)||!id(r.acquisition)||!id(r.reviewedBy)||clean(r.reviewedBy)===clean(f.owner)||!id(r.independence)||/unknown|unverified|not independent|shared|disputed|неизвест|未知/i.test(r.independence)||r.independenceStatus!=='verified'||!/^[a-f0-9]{64}$/i.test(r.digest||''))fail.push('independence or acquisition evidence incomplete')
   if(r.published&&!(when(r.published)<=t))fail.push('publication chronology unresolved')
   if(clean(r.period)!==clean(f.window)||!id(f.window)||!r.text||!id(r.quote)||!r.text.includes(r.quote)||clean(r.quote)!==clean(r.text)||!interpret||interpret(r,f)!=='supports')fail.push('claim requires verification')
   if(clean(r.value)!==expected)fail.push('contrary evidence')
   if(!sources.has(r.origin))sources.set(r.origin,drift(data.history||[],r.origin,f.domain,now))
   if(sources.get(r.origin).review)fail.push('source accuracy declined')
   if(!fail.length)families.add(graph.roots[i])
   if(fail.length)add(ref+' · '+fail.join(', '))
   resolutions.push({ref,family:graph.roots[i],candidates:candidates.map(c=>c.id),fail})
   timeline.push({ref,origin:r.origin,acquired:r.collected,published:r.published||null,period:r.period})
  })
  if(families.size<2)add('Fewer than two eligible origin families')
  for(const k of ['alternative','challenge','response','trigger','assumptions','reviewer','owner'])if(!id(f[k]))add('Missing '+k)
  if(clean(f.owner)===clean(f.reviewer))add('Separate reviewer required')
  const model=data.outputs?collapse(data.outputs):null
  if(model?.hold)add('Model output is concentrated or the sample is insufficient')
  const gaps=(data.requirements||[]).filter(q=>!items.some((r,i)=>!resolutions[i].fail.length&&r.requirements?.includes(q.id)&&(!q.categories?.length||q.categories.includes(r.category)))).map(q=>q.id)
  if(gaps.length)add('Unmet collection requirements · '+gaps.join(', '))
  // Compare only mutually exclusive status predicates. Keep narrative alternatives separate.
  const eligible=resolutions.filter(x=>x.fail.every(y=>y==='contrary evidence'))
  const competing=['open','closed'].map(status=>{
   const supports=eligible.filter(x=>clean(items[+x.ref.slice(1)-1].value)===status)
   const opposes=eligible.filter(x=>!supports.includes(x))
   return {status,support:supports.map(x=>x.ref),against:opposes.map(x=>x.ref),origins:unique(supports.map(x=>x.family)).length}
  })
  const hypotheses={competing,unresolved:resolutions.filter(x=>!eligible.includes(x)).map(x=>x.ref),alternative:f.alternative,discriminator:f.trigger}
  const count=xs=>unique(xs.map(x=>x.family)).length
  const agreed=resolutions.filter(x=>!x.fail.length)
  function branch(assumption,remaining){
   return {assumption,remaining,withhold:remaining<2||issues.length>0}
  }
  const counterfactuals=[
   branch('All reported origins share one upstream source',Math.min(1,families.size)),
   branch('Reports expire after half the chosen window',count(agreed.filter(x=>now-when(items[+x.ref.slice(1)-1].collected)<=ttl*1800000))),
   branch('Any source with fewer than 20 known outcomes is unavailable',count(agreed.filter(x=>sources.get(items[+x.ref.slice(1)-1].origin).n>=20)))
  ]
  const influence=[...families].map(family=>({family,remaining:families.size-1,belowMinimum:families.size<=2}))
  return {state:issues.length?'Hold':'Peer review only',issues,graph,resolutions,hypotheses,counterfactuals,families:families.size,influence,gaps,model,sources:[...sources.values()],timeline:timeline.sort((a,b)=>when(a.acquired)-when(b.acquired)),forecast:score(data.forecasts||[],now),release:false}
 }
 return {genealogy,drift,collapse,score,context,review}
})()
if(typeof module!=='undefined')module.exports=Assurance
