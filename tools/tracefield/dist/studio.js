'use strict'
const studioEvidence=typeof module!=="undefined"?require("./evidence.js"):Evidence
const Studio=(()=>{
 const need=(ok,msg)=>{if(!ok)throw Error(msg)}
 const day=s=>{if(s==null||s==='')return ''
  need(typeof s==='string'&&/^\d{4}-\d\d-\d\d$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s,'Invalid calendar date')
  return s}
 const txt=(s,n=200)=>{need(typeof s==='string'&&s.length<=n,'Invalid or overlong text');return s.trim()}
 function detail(x){
  const start=day(x.start),end=day(x.end),locator=txt(x.locator??'',240)
  need(!start||!end||start<=end,'End precedes start')
  return {start,end,locator}
 }
 const active=(x,date,strict=false)=>!date||((!strict||x.start&&x.end)&&(!x.start||x.start<=date)&&(!x.end||date<=x.end))
 function interval(edges){
  const start=edges.map(x=>x.start||'').sort().pop(),end=edges.map(x=>x.end).filter(Boolean).sort()[0]
  if(start&&end&&start>end)return 'No shared effective date. Do not infer a simultaneous connection.'
  return 'Possible overlap · '+(start||'unknown start')+' to '+(end||'unknown end')+(edges.some(x=>!x.start||!x.end)?' · incomplete dates':'')
 }
 function entities(rows){
  const map=new Map()
  for(const r of rows)for(const c of r.links)for(const n of [c.from,c.to])if(n.type!=='Event')map.set(n.id,n)
  return map
 }
 const states=['Intake','Investigating','Peer review','Closed']
 const levels=['Restricted','Internal','Cleared summary']
 const marks=['Unknown','Consistent','Contradicts','Neutral']
 function settings(obj={},rows){
  const {owner='',reviewer='',due='',stage='Intake',level='Restricted',retain='',hold=false,merges=[],ideas=['',''],ratings=[],tasks=[]}=obj
  need(states.includes(stage)&&levels.includes(level)&&typeof hold==='boolean','Unknown case controls')
  need(Array.isArray(merges)&&merges.length<=1000&&Array.isArray(ideas)&&ideas.length===2&&Array.isArray(ratings)&&ratings.length<=2000&&Array.isArray(tasks)&&tasks.length<=500,'Invalid case dimensions')
  const used=new Set(),map=entities(rows),ids=new Set(rows.map(r=>r.uid))
  const clean=merges.map(({from,to,reason,by,check})=>{
   need(map.has(from)&&map.has(to)&&from!==to&&map.get(from).type===map.get(to).type&&!used.has(from)&&!used.has(to),'Select two unmerged entities of the same type')
   need(txt(by)&&txt(check)&&txt(by).toLowerCase()!==txt(check).toLowerCase()&&txt(reason,500),'Supply two distinct reviewers and a reason')
   used.add(from);used.add(to);return {from,to,reason,by,check}
  })
  return {owner:txt(owner),reviewer:txt(reviewer),due:day(due),stage,level,retain:day(retain),hold,merges:clean,ideas:ideas.map(s=>txt(s,500)),
   ratings:ratings.map(({uid,a,b,why})=>{need(ids.has(uid)&&marks.includes(a)&&marks.includes(b),'Invalid assessment');return {uid,a,b,why:txt(why,500)}}),
   tasks:tasks.map(({name,assignee,deadline,done})=>{need(txt(name)&&txt(assignee)&&typeof done==='boolean','Task and assignee required');return {name,assignee,deadline:day(deadline),done}})}
 }
 function aliases(rows,cfg){
  const map=entities(rows),result=new Map()
  for(const m of cfg?.merges||[])if(map.has(m.to))result.set(m.from,map.get(m.to))
  return result
 }
 function summary(cfg,rows){
  const {ids}=studioEvidence.graph(rows),groups=new Map(rows.map((r,i)=>[r.uid,ids[i]]))
  return ['a','b'].map(key=>{
   const contradict=new Set(),support=new Set()
   for(const x of cfg.ratings)if(groups.has(x.uid)){
    if(x[key]==='Contradicts')contradict.add(groups.get(x.uid))
    if(x[key]==='Consistent')support.add(groups.get(x.uid))
   }
   return {against:contradict.size,consistent:support.size,conflict:[...support].filter(k=>contradict.has(k)).length}
  })
 }
 // Deterministic asynchronous label propagation with stable ties on a simple graph.
 function clusters(g){
  const order=[...g.nodes.keys()].sort(),label=new Map(order.map(k=>[k,k]))
  for(let pass=0;pass<30;pass++){
   let changed=false
   for(const v of order){
    const counts=new Map()
    for(const w of g.adj.get(v).keys())if(w!==v){let l=label.get(w);counts.set(l,(counts.get(l)||0)+1)}
    let best=label.get(v),max=counts.get(best)||0
    for(const [key,n] of counts)if(n>max){best=key;max=n}
    if(best!==label.get(v)){changed=true;label.set(v,best)}
   }
   if(!changed)break
  }
  const groups=new Map()
  for(const k of order){let l=label.get(k);if(!groups.has(l))groups.set(l,[]);groups.get(l).push(k)}
  return [...groups.values()].sort((a,b)=>b.length-a.length)
 }
 function compare(rows,a,b,strict){
  need(day(a)&&day(b)&&a<=b,'Choose two dates in chronological order')
  let added=[],lost=[],unknown=0,stable=0
  for(const r of rows)for(const x of r.links)if(x.state==='Supported'){
   if(!x.start||!x.end)unknown++
   const before=active(x,a,strict),after=active(x,b,strict)
   if(before!==after)(before?lost:added).push({r,x})
   else if(before)stable++
  }
  return {added,lost,unknown,stable}
 }
 // Fit TF-IDF on the current case. A nearest-neighbor suggestion never asserts identity.
 function suggest(rows,r){
  const tokens=s=>new Set((s.toLowerCase().match(/[\p{L}\d]{3,}/gu)||[]).filter(t=>!['the','and','for','with','from','that','this','was','are','has'].includes(t)))
  const docs=rows.map(q=>tokens((q.title+' '+q.note).slice(0,4000))),freq=new Map()
  for(const d of docs)for(const t of d)freq.set(t,(freq.get(t)||0)+1)
  const weight=t=>(1+Math.log((rows.length+1)/(1+freq.get(t))))**2
  const size=d=>Math.sqrt([...d].reduce((s,t)=>s+weight(t),0))
  const base=docs[rows.indexOf(r)],norm=size(base)
  return rows.map((q,i)=>{
   const shared=[...docs[i]].filter(t=>base.has(t)).sort((a,b)=>weight(b)-weight(a))
   return {q,shared,score:shared.reduce((s,t)=>s+weight(t),0)/(norm*size(docs[i])||1)}
  }).filter(x=>x.q!==r&&x.score>0).sort((a,b)=>b.score-a.score).slice(0,5)
 }
 function blind(rows){
  const items=[],answers=[],batch=crypto.randomUUID(),labels=new Map(rows.map(r=>[r.uid,r.title]))
  for(const r of rows)for(const x of r.links){
   if(!['Supported','Disputed'].includes(x.state))continue
   const name=n=>n.type==='Event'?labels.get(n.id):n.label
   if(!name(x.from)||!name(x.to))continue
   const id=crypto.randomUUID()
   items.push({id,claim:[name(x.from),x.verb,name(x.to)].join(' → '),report:r.title,source:r.source,time:r.time,locator:x.locator||'',excerpt:r.note})
   answers.push({id,decision:x.state,claimId:x.id})
  }
  need(items.length,'No supported or disputed claims in scope')
  items.sort((a,b)=>a.id.localeCompare(b.id))
  return {packet:{kind:'TF-review',batch,items},key:{kind:'TF-key',batch,answers}}
 }
 function score(key,submission){
  need(key.kind==='TF-key'&&submission.kind==='TF-response'&&key.batch&&key.batch===submission.batch&&key.answers.length>0&&key.answers.length===submission.answers.length,'Mismatched or incomplete forms')
  let m=new Map(key.answers.map(x=>[x.id,x.decision])),agree=0,over=0,miss=0,unsure=0
  for(const x of submission.answers){
   const expected=m.get(x.id)
   need(['Supported','Disputed'].includes(expected)&&['Supported','Disputed','Unsure'].includes(x.decision),'Invalid or repeated answer')
   m.delete(x.id)
   if(x.decision==='Unsure')unsure++
   else if(x.decision===expected)agree++
   else if(expected==='Supported')miss++
   else over++
  }
  return {agree,over,miss,unsure,total:key.answers.length}
 }
 function release(rows,c,today){
  need(c.level==='Cleared summary'&&c.stage==='Closed'&&c.owner&&c.reviewer&&c.owner.toLowerCase()!==c.reviewer.toLowerCase()&&c.retain&&c.retain>=today&&!c.hold&&!c.tasks.some(t=>!t.done),'Close tasks and case, clear summary, record separate reviewers and a current retention date. Holds block release.')
  return {records:rows.length,relationships:rows.reduce((s,r)=>s+r.links.filter(x=>x.state==='Supported').length,0)}
 }
 return {day,detail,active,interval,entities,settings,aliases,summary,clusters,compare,suggest,blind,score,release,states,levels,marks}
})()
if(typeof module!=='undefined')module.exports=Studio
