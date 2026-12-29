'use strict'
const Science=(()=>{
 const E=typeof module==='undefined'?Evidence:require('./evidence.js')
 const need=(ok,msg)=>{if(!ok)throw Error(msg)}
 const mean=a=>a.reduce((x,y)=>x+y,0)/a.length
 const group=(a,f)=>{const m=new Map();for(const x of a){const k=f(x);if(!m.has(k))m.set(k,[]);m.get(k).push(x)}return m}
 function matrix(rows){
  const g=E.graph(rows),issues=[],claims=new Map(),concepts=new Map()
  for(const [i,r] of rows.entries()){
   const text=r.text||r.title||'',subject=E.words(r.subject||'')
   const concept=E.meaning(text),claim=String(r.value||concept).trim().toLowerCase()
   if(concept!=='uncertain'){
    if(!concepts.has(concept))concepts.set(concept,[])
    concepts.get(concept).push(i)
   }
   if(r.collision)issues.push({reason:'Time collision',records:[i]})
   if(subject&&claim!=='uncertain'){
    const key=subject+'|'+(r.period||'unspecified period')
    if(!claims.has(key))claims.set(key,new Map())
    claims.get(key).set(claim,i)
   }
  }
  for(const [key,v] of claims)if(v.size>1)issues.push({reason:'Opposing values · '+key,records:[...v.values()]})
  const narratives=[]
  for(const [id,indices] of g.families){
   const ordered=indices.slice().sort((a,b)=>Date.parse(rows[a].collected||rows[a].time)-Date.parse(rows[b].collected||rows[b].time))
   narratives.push({id,first:ordered[0],reports:ordered.length,sequence:ordered})
  }
  return {families:g.families.size,links:g.connections,ids:g.ids,issues,narratives,concepts:Object.fromEntries(concepts)}
 }
 function scores(a){
  need(Array.isArray(a)&&a.length>0&&a.length<=50000,'Supply 1–50,000 forecasts.')
  const bins=Array.from({length:5},()=>[])
  for(const {p,y} of a){
   need([0,1].includes(y)&&(p===null||Number.isFinite(p)&&p>=0&&p<=1),'Each row needs p in [0,1] or null and binary y.')
   if(p!==null)bins[Math.min(4,Math.floor(p*5))].push({p,y})
  }
  const rated=bins.flat()
  return {n:a.length,rated:rated.length,coverage:rated.length/a.length,brier:rated.length?mean(rated.map(r=>(r.p-r.y)**2)):null,
   bands:bins.map((b,i)=>{
    if(!b.length)return {n:0}
    const n=b.length,f=mean(b.map(r=>r.y)),z=1.96,den=1+z*z/n,c=(f+z*z/2/n)/den,w=z*Math.sqrt(f*(1-f)/n+z*z/(4*n*n))/den
    return {n,forecast:mean(b.map(r=>r.p)),observed:f,low:Math.max(0,c-w),high:Math.min(1,c+w)}
   })}
 }
 function forecast(a,p,gaps){
  need(Number.isFinite(p)&&p>=0&&p<=1,'Enter a probability from zero to one.')
  const band=a.length?scores(a).bands[Math.min(4,Math.floor(5*p))]:{n:0}
  const reasons=[...gaps]
  if(band.n<20)reasons.push('Fewer than 20 resolved examples in band')
  else if(band.low<=.5&&band.high>=.5)reasons.push('Interval spans 50%')
  return {p,band,decision:reasons.length?'Abstain':band.low>.5?'Leans yes':'Leans no',reasons}
 }
 function monitor(a){
  need(a.length>=40,'Use at least 40 ordered forecasts.')
  const n=Math.floor(a.length/2),base=scores(a.slice(0,n)),recent=scores(a.slice(n))
  const alert=base.brier===null||recent.brier===null||recent.brier-base.brier>=.05||base.coverage-recent.coverage>=.1
  return {base,recent,alert}
 }
 function market(a,date){
  const valid=s=>/^\d{4}-\d\d-\d\d$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s
  need(valid(date)&&Array.isArray(a)&&a.length<=5000,'Expected dated daily observations.')
  a.forEach((r,i)=>need(valid(r.date)&&(!i||r.date>a[i-1].date)&&[r.stock,r.market].every(v=>Number.isFinite(v)&&v>0),'Use positive prices and ascending unique dates.'))
  const k=a.findIndex(r=>r.date===date)
  need(k>=22&&a.length>k+1,'Use an exact session with 22 preceding closes and one following close.')
  const ret=a.slice(1).map((r,i)=>({x:r.market/a[i].market-1,y:r.stock/a[i].stock-1,date:r.date}))
  const fit=ret.slice(0,k-2),x=mean(fit.map(r=>r.x)),y=mean(fit.map(r=>r.y)),variance=mean(fit.map(r=>(r.x-x)**2))
  need(variance>1e-14,'Benchmark variation too low.')
  const beta=mean(fit.map(r=>(r.x-x)*(r.y-y)))/variance,alpha=y-beta*x
  const window=ret.slice(k-2,k+1).map(r=>({...r,abnormal:r.y-alpha-beta*r.x}))
  return {alpha,beta,estimation:fit.length,window,car:window.reduce((s,r)=>s+r.abnormal,0)}
 }
 function cascade(edges,start){
  need(Array.isArray(edges)&&edges.length<=5000&&start?.trim(),'Supply dependencies and a starting service.')
  for(const e of edges)need([e.provider,e.consumer,e.evidence].every(v=>typeof v==='string'&&v.trim()),'Each dependency needs a provider, consumer and evidence.')
  const adj=group(edges,e=>e.provider),seen=new Set([start]),paths=[{service:start,depth:0}]
  need(adj.has(start),'No downstream links for this service.')
  for(const p of paths)for(const edge of adj.get(p.service)||[]){
   if(!seen.has(edge.consumer)){seen.add(edge.consumer);paths.push({service:edge.consumer,via:p.service,depth:p.depth+1,evidence:edge.evidence})}
  }
  return paths
 }
 function change(points){
  need(Array.isArray(points)&&points.length>1&&points.length<=50000,'Supply two observation periods.')
  const cells=new Map(),totals=[0,0]
  for(const {lat,lon,period} of points){
   need([0,1].includes(period)&&Number.isFinite(lat)&&Math.abs(lat)<=90&&Number.isFinite(lon)&&Math.abs(lon)<=180,'Invalid point or period.')
   const k=[Math.floor(lat*10)/10,Math.floor(lon*10)/10].join(', ')
   if(!cells.has(k))cells.set(k,[0,0])
   cells.get(k)[period]++;totals[period]++
  }
  need(totals.every(Boolean),'Both periods need observations.')
  return {totals,cells:[...cells].map(([cell,[before,after]])=>({cell,before,after,delta:after-before})).sort((a,b)=>Math.abs(b.delta)-Math.abs(a.delta))}
 }
 function aggregate(a){
  const {n,rated,brier}=scores(a)
  need(n>=20&&rated>=20,'Aggregate release requires 20 rated observations.')
  return {schema:'TraceField pooled scores 1',count:rated,brier:+brier.toFixed(3)}
 }
 function pool(packets){
  need(Array.isArray(packets)&&packets.length>=2&&packets.every(p=>p.schema==='TraceField pooled scores 1'&&Number.isSafeInteger(p.count)&&p.count>=20&&Number.isFinite(p.brier)&&p.brier>=0&&p.brier<=1),'Use two or more valid aggregate packets.')
  const n=packets.reduce((s,p)=>s+p.count,0)
  return {rated:n,approxBrier:packets.reduce((s,p)=>s+p.count*p.brier,0)/n}
 }
 function assess(items,f,cal,calOrigin,source,now=Date.now()){
  if(!items.length||!f.owner||!f.question||!f.decision||!f.deadline||!f.requires||!f.prob)throw Error('Provide evidence, a decision, question, analyst, deadline, categories and probability.')
  if(f.reviewer&&f.owner.toLowerCase()===f.reviewer.toLowerCase())throw Error('Use a different reviewer.')
  const required=[...new Set(f.requires.toLowerCase().split(',').map(x=>x.trim()).filter(Boolean))]
  if(!required.length)throw Error('Supply a required category.')
  const have=new Set(items.map(r=>r.category?.toLowerCase())),missing=required.filter(k=>!have.has(k)),gaps=missing.map(k=>'Missing '+k),graph=matrix(items)
  if(graph.issues.length)gaps.push('Unresolved conflicts')
  if(graph.families<2)gaps.push('Only one source family')
  if(!items.some(r=>r.subject&&r.value&&r.value!=='uncertain'))gaps.push('No explicit claims reviewed')
  if(!f.reviewer||!f.challenge||!f.response)gaps.push('Challenge incomplete')
  if(!f.trigger||!f.assumptions||!f.alternative||!f.model)gaps.push('Analysis incomplete')
  if(!(Date.parse(f.deadline+'Z')>now))gaps.push('Expired')
  const result=forecast(cal,+f.prob,gaps),band=result.band
  const brief=[source,f.question,result.decision+' · analyst estimate '+f.prob,'Decision · '+f.decision,'Evidence · '+items.length+' reports / '+graph.families+' possible families','Completeness · '+(required.length-missing.length)+' of '+required.length+' categories','Calibration · '+(calOrigin||'none')+' · n='+band.n+(band.n?' · observed '+band.observed.toFixed(2)+' · Wilson 95% '+band.low.toFixed(2)+'–'+band.high.toFixed(2):''),...result.reasons,'Assumptions · '+f.assumptions,'Alternative · '+f.alternative,'Challenge · '+f.challenge,'Response · '+f.response,'Reassess · '+f.trigger,'Due · '+f.deadline+' UTC','Analyst · '+f.owner+' / reviewer · '+f.reviewer,'Method · '+f.model,'Draft for human review'].join('\n')
  return {graph,result,brief}
 }
 return {assess,matrix,scores,forecast,monitor,market,cascade,change,aggregate,pool}
})()
if(typeof module!=='undefined')module.exports=Science
