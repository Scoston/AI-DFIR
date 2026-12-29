// SPDX-License-Identifier: Apache-2.0
'use strict'
const Review40=(()=>{
 const norm=s=>String(s??'').normalize('NFKC').toLowerCase().replace(/\s+/gu,' ').trim()
 const requireThat=(x,m)=>{if(!x)throw Error(m)}
 // Inverted alias index over analyst-curated entities. Never choose the first ambiguous match.
 function registry(entities){
  const index=new Map(),byId=new Map()
  for(const ent of entities){
   requireThat(typeof ent.id==='string'&&ent.id.trim()&&!byId.has(ent.id)&&ent.name?.trim(),'Unique entity ID and name required')
   byId.set(ent.id,ent)
   for(const label of [ent.name,...(ent.aliases||[])]){
    const k=norm(label);requireThat(k,'Empty alias')
    if(!index.has(k))index.set(k,new Set())
    index.get(k).add(ent.id)
   }
  }
  return (text,region)=>{
   const body=norm(text),found=new Map()
   for(const [alias,ids] of index){
    let at=body.indexOf(alias)
    while(at>=0){
     const end=at+alias.length
     if(/[一-鿿]/u.test(alias)||(!/[\p{L}\p{N}]/u.test(body[at-1]||'')&&!/[\p{L}\p{N}]/u.test(body[end]||''))){
      for(const id of ids)if(!region||norm(byId.get(id).region)===norm(region))found.set(id,alias)
     }
     at=body.indexOf(alias,end)
    }
   }
   const candidates=[...found.keys()].sort()
   return {candidates,id:candidates.length===1?candidates[0]:null,matched:candidates.length===1?found.get(candidates[0]):null}
  }
 }
 // Curated phrases fit a character n-gram centroid model at load time. For triage only.
 const phrases=[
 ['open|is operating|has reopened|accepting vessels|in service','closed|is shut|operations suspended|no entry|out of service','may open|will close|not closed|not open|expected to reopen'],
 ['открыт|возобновил работу|принимает суда','закрыт|движение прекращено|работа приостановлена','будет закрыт|не закрыт|может открыться'],
 ['开放|正常运营|恢复通行','关闭|暂停运营|停止通行','没有关闭|计划开放|将关闭'],
 ['abierto|en servicio|ha reabierto','cerrado|fuera de servicio|operaciones suspendidas','no está cerrado|podría abrir|cerrará mañana'],
 ['ouvert|en activité|a rouvert','fermé|hors service|activité suspendue','pas fermé|pourrait ouvrir|fermera demain'],
 ['geöffnet|in betrieb|wieder offen','geschlossen|außer betrieb|betrieb eingestellt','nicht geschlossen|könnte öffnen|wird schließen'],
 ['مفتوح|يعمل الآن|استأنف العمل','مغلق|خارج الخدمة|توقفت العمليات','غير مغلق|قد يفتح|سوف يغلق']]
 const grams=s=>{const t=' '+norm(s)+' ',out=new Set()
  for(let n=2;n<=4;n++)for(let i=0;i+n<=t.length;i++)out.add(t.slice(i,i+n))
  return out}
 const dictionary=new Map()
 for(const [i,lang] of phrases.entries())for(const [j,s] of lang.entries())for(const word of s.split('|'))dictionary.set(word,{lang:['en','ru','zh','es','fr','de','ar'][i],label:['open','closed','uncertain'][j]})
 const model=phrases.flatMap((set,i)=>set.map((s,j)=>{
  const counts=new Map()
  for(const phrase of s.split('|'))for(const token of grams(phrase))counts.set(token,(counts.get(token)||0)+1)
  return {lang:['en','ru','zh','es','fr','de','ar'][i],label:['open','closed','uncertain'][j],counts,size:Math.hypot(...counts.values())}
 }))
 function classify(text){
  if(dictionary.has(norm(text)))return {...dictionary.get(norm(text)),method:'phrase'}
  // Restrict this shortcut to a complete present-tense port statement.
  const body=norm(text)
  const rest=body.replace(/^(?:порт |港口|el puerto está |der hafen ist |le port est |the port is |الميناء )/u,'')
  if(rest!==body&&dictionary.has(rest))return {...dictionary.get(rest),method:'port statement'}
  const tokens=[...grams(text)]
  const scores=model.map(m=>({lang:m.lang,label:m.label,score:tokens.reduce((s,k)=>s+(m.counts.get(k)||0),0)/(m.size*Math.sqrt(tokens.length||1))})).sort((a,b)=>b.score-a.score)
  const states=scores.filter(s=>s.label!=='uncertain'),best=states[0],gap=best.score-states.find(s=>s.label!==best.label).score
  const qualified=/\b(not|may|might|could|never|will|if|was|no longer|no está|nicht|pas|не|будет|peut|podría)\b|не |будет |没有|未|计划|将|可能|曾经|غير |سوف |قد |[?？؟]|(?:^| )(?:war|waren|был|была|было|были|était|étaient|estaba|estaban|كان|كانت|هل|pourrait|könnte|может)(?: |$)/iu.test(body)
  return {...best,method:'trigram and adjacent lengths',label:qualified||scores[0].label==='uncertain'&&scores[0].score>best.score+.12||gap<.08||best.score<.22?'uncertain':best.label,gap}
 }
 function align(rows,entities){
  const resolve=registry(entities)
  requireThat(rows.length<=500,'Use at most 500 reports for pairwise language review')
  const claims=rows.map((r,i)=>{
   const t=norm(r.text),entity=resolve(t,r.region)
   const label=classify(entity.id?t.replaceAll(entity.matched,' '):t)
   return {record:i+1,...entity,...label,period:norm(r.period),review:true}
  })
  const links=[]
  for(const [i,b] of claims.entries())for(const a of claims.slice(0,i)){
   if(!a.id||a.id!==b.id||!a.period||a.period!==b.period)continue
   const relation=[a.label,b.label].includes('uncertain')?'unresolved':a.label===b.label?'agreement':'contradiction'
   links.push({pair:[a.record,b.record],relation,crossLanguage:a.lang!==b.lang})
  }
  return {claims,links}
 }
 function plan(rows,requirements,now){
  const ids=new Set(),sources=new Set()
  for(const r of requirements){
   requireThat(r.id?.trim()&&!ids.has(r.id)&&r.question?.trim()&&r.owner?.trim()&&Number.isInteger(r.priority)&&r.priority>=1&&r.priority<=5&&Array.isArray(r.categories)&&r.categories.length&&r.categories.every(x=>norm(x))&&Number.isFinite(Date.parse(r.due))&&r.due.endsWith('Z'),'Check requirement ID, owner, 1–5 priority, categories and UTC deadline')
   ids.add(r.id)
  }
  for(const r of requirements)for(const parent of r.parents||[])requireThat(ids.has(parent),'Unknown requirement parent')
  const remaining=new Map(requirements.map(r=>[r.id,r])),out=[]
  while(remaining.size){
   const next=[...remaining.values()].filter(r=>(r.parents||[]).every(p=>!remaining.has(p))).sort((a,b)=>a.priority-b.priority||Date.parse(a.due)-Date.parse(b.due))[0]
   requireThat(next,'Cyclic requirements')
   const coverage=next.categories.map(category=>({category,records:rows.flatMap((r,i)=>r.requirements?.includes(next.id)&&norm(r.category)===norm(category)?[i+1]:[])}))
   const gaps=coverage.filter(x=>!x.records.length).map(x=>x.category)
   const blocked=(next.parents||[]).filter(p=>!sources.has(p))
   if(!gaps.length&&!blocked.length)sources.add(next.id)
   out.push({...next,coverage,gaps,blocked,overdue:Date.parse(next.due)<=now,readyForReview:sources.has(next.id)})
   remaining.delete(next.id)
  }
  return out
 }
 // Back-door criterion via ancestral moralization of G minus outgoing treatment edges.
 function backdoor({edges,treatment:x,outcome:y,adjust:z=[]}){
  const unique=new Set(edges.flat()),children=new Map(),parents=new Map()
  requireThat(unique.has(x)&&unique.has(y)&&x!==y&&z.every(v=>unique.has(v)&&v!==x&&v!==y)&&unique.size<=200,'Check graph variables')
  for(const v of unique){children.set(v,new Set());parents.set(v,new Set())}
  for(const edge of edges){const [a,b]=edge;requireThat(edge.length===2&&typeof a==='string'&&typeof b==='string','Check directed edge');children.get(a).add(b);parents.get(b).add(a)}
  const closure=(start,adj,skip=new Set())=>{const seen=new Set(start);for(const a of seen)for(const b of adj.get(a))if(!skip.has(b))seen.add(b);return seen}
  for(const a of unique)requireThat(!closure(children.get(a),children).has(a),'Cycle in causal diagram')
  const descendants=closure([x],children)
  requireThat(!z.some(a=>descendants.has(a)),'Adjustment includes treatment descendant')
  for(const p of parents.values())p.delete(x)
  const anc=closure([x,y,...z],parents),m=new Map([...anc].map(k=>[k,new Set()]))
  for(const v of anc){const family=[v,...parents.get(v)];for(const a of family)for(const b of family)if(a!==b)m.get(a).add(b)}
  return {admissible:!closure([x],m,new Set(z)).has(y),adjust:z,assumption:'Correct supplied causal diagram with no omitted common causes'}
 }
 function causal(spec,estimate){
  const result=backdoor(spec)
  if(!result.admissible)return {...result,effect:null}
  const data=spec.observations.map(r=>{
   const values=result.adjust.map(k=>r[k])
   requireThat(values.every(x=>typeof x==='string'||Number.isFinite(x)),'Missing adjustment variable')
   return {stratum:JSON.stringify(values),x:r[spec.treatment],y:r[spec.outcome]}
  })
  const fitted=estimate(data)
  const cells=new Map()
  for(const r of data){if(!cells.has(r.stratum))cells.set(r.stratum,[[],[]]);cells.get(r.stratum)[r.x].push(r.y)}
  const mean=a=>a.reduce((s,n)=>s+n,0)/a.length
  let variance=0
  for(const pair of cells.values()){
   const weight=(pair[0].length+pair[1].length)/data.length
   for(const a of pair){
    requireThat(a.length>=2,'Need two observations per arm and stratum for uncertainty')
    const p=mean(a);variance+=weight**2*p*(1-p)/(a.length-1)
   }
  }
  return {...result,...fitted,conditionalSE:Math.sqrt(variance),effect:fitted.standardized}
 }
 return {registry,classify,align,plan,backdoor,causal}
})()
if(typeof module!=='undefined')module.exports=Review40
