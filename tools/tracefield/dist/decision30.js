'use strict'
// Scope comes from reviewed tags, never from an inferred identity or a text similarity score.
const Decision30=(()=>{
const R=typeof module==='undefined'?Reliability40:require('./reliability40')
const E=typeof module==='undefined'?Evidence:require('./evidence.js')
const norm=x=>String(x??'').normalize('NFKC').toLowerCase().trim().replace(/\s+/g,' ')
const ok=(b,m)=>{if(!b)throw Error(m)}
const unique=a=>[...new Set(a)]
const present=x=>typeof x==='string'&&!!x.trim()
function period(raw){
 const s=norm(raw).replace(/\bnoon\b/g,'12:00').replace(/\bmidnight\b/g,'00:00').replace(/\s*utc$/,'').replace(/[–—]/g,'-')
 function point(v){
  const time=/^([01]?\d|2[0-3]):([0-5]\d)$/.exec(v)
  if(time)return ['clock',(+time[1]*60+ +time[2])*60000]
  if(!/^\d{4}-\d\d-\d\d[t ]\d\d:\d\d(:\d\d(\.\d{1,3})?)?(z|[+-]\d\d:\d\d)$/.test(v))return null
  const date=Date.parse(v)
  if(!Number.isFinite(date)||new Date(v.slice(0,10)).toISOString().slice(0,10)!==v.slice(0,10))return null
  return ['instant',date]
 }
 const pair=s.includes('/')?s.split('/'):s.match(/^\d{1,2}:\d\d\s*-\s*\d{1,2}:\d\d$/)?s.split('-'):[s]
 const [a,b]=pair.map(x=>point(x.trim()))
 if(!a||pair.length>2||pair.length===2&&(!b||b[0]!==a[0]||b[1]<=a[1]))return null
 return {type:a[0],start:a[1],end:b?b[1]:a[1]+1}
}
const overlaps=(a,b)=>!!a&&!!b&&a.type===b.type&&a.start<b.end&&b.start<a.end
function conflict(rows){
 const groups=new Map(),issues=[]
 rows.forEach((r,i)=>{
  const k=norm(r.subject),v=norm(r.value||E.meaning(r.text||r.title))
  if(!k||!v||v==='uncertain')return
  const time=period(r.period)||{type:'literal:'+norm(r.period),start:0,end:1}
  const key=JSON.stringify([k,time.type])
  if(!groups.has(key))groups.set(key,[])
  groups.get(key).push({i,k,v,...time})
 })
 // Retain the two longest active intervals with distinct values.
 for(const group of groups.values()){
  let top=[]
  for(const row of group.sort((a,b)=>a.start-b.start||a.i-b.i)){
   const rival=top.find(a=>a.v!==row.v&&a.end>row.start)
   if(rival)issues.push({reason:'Opposing values · '+row.k,records:[rival.i,row.i]})
   top=[...top,row].sort((a,b)=>b.end-a.end).filter((r,i,a)=>!i||r.v!==a[0].v).slice(0,2)
  }
 }
 return issues
}
function cohort(a){
 ok(a.length>0,'Empty cohort')
 const ids=a.map(r=>r.id)
 ok(ids.every(v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v))&&unique(ids).length===ids.length,'Use unique study-wide opaque IDs (32 lowercase hex digits)')
 const {study,domain,model}=a[0]
 ok([study,domain,model].every(present)&&a.every(x=>x.study===study&&x.domain===domain&&x.model===model),'Require one study, domain and model')
 return {ids,study,model,domain}
}
function forecast(scores,a,p,gaps){
 ok(Number.isFinite(p)&&p>=0&&p<=1,'Enter a probability from zero to one.')
 const band=a.length?scores(a).bands[Math.min(4,Math.floor(5*p))]:{n:0}
 const reasons=[...gaps]
 if(band.n<20)reasons.push('Fewer than 20 resolved examples in band')
 else if(band.low<=.5&&band.high>=.5)reasons.push('Interval spans 50%')
 else if((p>.5)!==(band.observed>.5)||p===.5||band.forecast<band.low||band.forecast>band.high)reasons.push('Calibration mismatch · review cohort')
 return {p,band,decision:reasons.length?'Abstain':p>.5?'Leans yes':'Leans no',reasons}
}
function scoped(items,f){
 const subject=norm(f.target),target=period(f.window),want=norm(f.expected)
 const gaps=[],rows=[],index=[],excluded=[],warnings=[]
 if(!subject||!target||!want||want==='uncertain')gaps.push('Specify claim key, valid UTC period and expected value')
 items.forEach((r,i)=>{
  if(!subject||norm(r.subject)!==subject){excluded.push(i);return}
  const t=period(r.period)
  if(!target||!t||t.type!==target.type){gaps.push('Unresolved time E'+(i+1));return}
  if(!overlaps(target,t)){excluded.push(i);return}
  rows.push(r);index.push(i)
  if(!present(r.value)||norm(r.value)==='uncertain'||r.collision)gaps.push('Unresolved evidence E'+(i+1))
  if(!present(r.independence))gaps.push('Document source independence E'+(i+1))
  if(!present(r.origin)||!present(r.basis))gaps.push('Missing origin or verification basis E'+(i+1))
  if(t.start>target.start||t.end<target.end)gaps.push('Partial period E'+(i+1))
  if(present(r.value)&&norm(r.value)!==want)gaps.push('Contrary value E'+(i+1))
  const cue=E.meaning(r.text||r.title)
  if(['open','closed'].includes(cue)&&['open','closed'].includes(norm(r.value))&&cue!==norm(r.value))gaps.push('Text and tag disagree E'+(i+1))
  if(cue==='uncertain')warnings.push('Manual interpretation E'+(i+1))
  if(r.integrity==='disputed')gaps.push('Disputed authenticity E'+(i+1))
 })
 const all=R.graph(rows),groups={families:new Map()},families=[]
 index.forEach((n,i)=>{const k=all.ids[i];if(!groups.families.has(k))groups.families.set(k,[]);groups.families.get(k).push(i)})
 for(const members of groups.families.values()){
  const supporting=members.filter(i=>norm(rows[i].value)===want&&present(rows[i].origin)&&present(rows[i].basis)&&present(rows[i].independence))
  if(supporting.length)families.push(supporting.map(i=>index[i]))
 }
 const required=unique(f.requires.split(',').map(norm).filter(Boolean))
 ok(required.length,'Supply a required category.')
 const missing=required.filter(k=>!rows.some(r=>norm(r.category)===k&&norm(r.value)===want))
 if(families.length<2)gaps.push('Fewer than two reviewed supporting families')
 if(conflict(rows).length)gaps.push('Unresolved conflicts')
 return {gaps:[...missing.map(k=>'Missing '+k),...gaps],families,index,excluded,missing,required,warnings}
}
function assess(matrix,scores,items,f,cal,calOrigin,source,now=Date.now()){
 ok(items.length&&[f.owner,f.question,f.decision,f.deadline,f.requires].every(present)&&String(f.prob??'').trim(),'Provide evidence, analyst, question, decision, deadline, categories and probability.')
 if(norm(f.owner)===norm(f.reviewer))throw Error('Use a different reviewer.')
 const graph=matrix(items),scope=scoped(items,f),gaps=[...scope.gaps]
 if(![f.reviewer,f.challenge,f.response].every(present))gaps.push('Challenge incomplete')
 if(![f.trigger,f.assumptions,f.alternative,f.model,f.confidence,f.domain].every(present))gaps.push('Analysis incomplete')
 if(!['low','moderate','high'].includes(norm(f.confidence))||!present(f.confidenceBasis))gaps.push('Explain evidence confidence')
 if(norm(f.confidence)==='low')gaps.push('Low evidence confidence')
 if(!(Date.parse(f.deadline+'Z')>now))gaps.push('Expired')
 if(+f.prob<=.5)gaps.push('Positive claim lacks analyst support. Test the alternative separately.')
 if(cal.length){
  try{
   const c=cohort(cal)
   if(norm(c.domain)!==norm(f.domain)||norm(c.model)!==norm(f.model)||!present(calOrigin)||!present(f.comparable))gaps.push('Inapplicable calibration cohort')
   if(cal.some(x=>!(Date.parse(x.resolved)<=now&&/Z$/i.test(x.resolved))))gaps.push('Missing or future resolution date')
  }catch(e){gaps.push(e.message)}
 }
 const asOf=f.asOf?Math.min(now,Date.parse(f.asOf)):now
 const win=period(f.window)
 if(win?.type==='instant'&&win.end-1>asOf)gaps.push('Claim period extends beyond cutoff')
 const review=R.audit(items,f,cal,scope,now)
 scope.coverage=review.coverage
 scope.events=review.unique.length
 gaps.push(...review.gaps)
 const result=forecast(scores,review.unique,+f.prob,gaps),band=result.band
 const brief=[source,f.question,result.decision+' · analyst estimate '+f.prob,
 'Claim · '+[f.target,f.expected,f.window].join(' / '),'Decision · '+f.decision,
 'Evidence · '+scope.index.length+' in scope / '+items.length+' total · '+scope.families.length+' supporting families',
 'Supporting records · '+scope.families.map(a=>a.map(i=>'E'+(i+1)).join(',')).join(' / '),
 'Confidence · '+(f.confidence||'unset')+' · '+(f.confidenceBasis||'unexplained'),
 'Calibration · '+(calOrigin||'none')+' · n='+band.n+(band.n?' · observed '+band.observed.toFixed(2)+' · Wilson 95% '+band.low.toFixed(2)+'–'+band.high.toFixed(2):''),
 'Screening · '+review.coverage.pairs+' in-scope cross-family pairs under exact rules · '+review.coverage.signals.length+' unresolved groups',
 'Calibration · '+review.unique.length+' events from '+cal.length+' observations',
 ...result.reasons,...scope.warnings,'Assumptions · '+f.assumptions,'Alternative · '+f.alternative,'Challenge · '+f.challenge,'Response · '+f.response,
 'Reassess · '+f.trigger,'Due · '+f.deadline+' UTC','Analyst · '+f.owner+' / challenger · '+f.reviewer,'Method · '+f.model,
 'Unsigned local draft. Origin and review assertions require independent verification.'].join('\n')
 return {graph,scope,result,brief}
}
function aggregate(scores,a){
 const {n,rated,brier}=scores(a),c=cohort(a)
 ok(n>=20&&rated>=20,'Aggregate release requires 20 rated observations.')
 return {schema:'TF3',...c,count:rated,brier:+brier.toFixed(3)}
}
function pool(packets){
 ok(Array.isArray(packets)&&packets.length>=2,'Supply two or more packets')
 const seen=new Set(),base=packets[0]
 for(const p of packets){
  ok(p.schema==='TF3'&&[p.study,p.domain,p.model].every(present)&&p.study===base.study&&p.model===base.model&&p.domain===base.domain&&Array.isArray(p.ids)&&p.ids.length>=p.count&&Number.isSafeInteger(p.count)&&p.count>=20&&Number.isFinite(p.brier)&&p.brier>=0&&p.brier<=1,'Incompatible study packet')
  for(const id of p.ids){ok(typeof id==='string'&&/^[a-f0-9]{32}$/.test(id)&&!seen.has(id),'Invalid or overlapping study IDs');seen.add(id)}
 }
 const rated=packets.reduce((s,p)=>s+p.count,0)
 return {rated,approxBrier:+(packets.reduce((s,p)=>s+p.count*p.brier,0)/rated).toFixed(12)}
}
return {period,overlaps,conflict,cohort,forecast,assess,scoped,aggregate,pool,norm}
})()
if(typeof module!=='undefined')module.exports=Decision30
