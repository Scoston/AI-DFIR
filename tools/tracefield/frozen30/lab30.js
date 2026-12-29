'use strict'
const Lab30=(()=>{
 const Q=typeof module==='undefined'?Science:require('./science'),D=typeof module==='undefined'?Decision30:require('./decision30')
 const need=(x,t)=>{if(!x)throw Error(t)}
 function geo({lat,lon,km,dates}){
  need([lat,lon,km].every(Number.isFinite)&&Math.abs(lat)<=90&&Math.abs(lon)<=180&&km>0&&km<10000,'Check coordinates and radius')
  need(dates.length===2&&dates[0]<dates[1]&&dates.every(x=>/^\d{4}-\d\d-\d\d$/.test(x)&&new Date(x).toISOString().startsWith(x)),'Use two ordered ISO dates')
  const dy=km/6371*180/Math.PI,dx=Math.abs(lat)+dy>=90?180:Math.asin(Math.sin(dy*Math.PI/180)/Math.cos(lat*Math.PI/180))*180/Math.PI
  const wrap=x=>(x+540)%360-180
  const bounds=[dx===180?-180:wrap(lon-dx),Math.max(-90,lat-dy),dx===180?180:wrap(lon+dx),Math.min(90,lat+dy)]
  const views=bounds[0]>bounds[2]?[[bounds[0],bounds[1],180,bounds[3]],[-180,bounds[1],bounds[2],bounds[3]]]:[bounds]
  return {bounds,links:dates.flatMap(t=>views.map(v=>'https://worldview.earthdata.nasa.gov/?t='+t+'&v='+v.join(',')))}
 }
 function costs({fp,fn,defer,p}){
  need([fp,fn,defer,p].every(x=>Number.isFinite(x)&&x>=0)&&p<=1,'Check costs and probability')
  const expected={act:(1-p)*fp,wait:p*fn,review:defer}
  return {expected,lowest:Object.keys(expected).filter(k=>expected[k]===Math.min(...Object.values(expected)))}
 }
 function drift(rows){
  const by=new Map()
  for(const r of rows){
   const k=JSON.stringify([r.study,r.domain,r.model])
   if(!by.has(k))by.set(k,[])
   by.get(k).push(r)
  }
  return [...by].map(([group,a])=>{
   D.cohort(a)
   need(a.every(x=>Date.parse(x.resolved)<=Date.now()&&/Z$/.test(x.resolved)),'Check resolution time')
   a.sort((x,y)=>Date.parse(x.resolved)-Date.parse(y.resolved))
   return {group,n:a.length,...(a.length>=40?Q.monitor(a):{alert:null})}
  })
 }
 function dependencyReview(items,ids){
  const ledger=typeof module==='undefined'?Ledger:require('./ledger')
  const signals=[],limit=5000
  let pairs=0
  for(let i=0;i<items.length;i++)for(let j=0;j<i;j++){
   if(ids[i]===ids[j])continue
   if(pairs===limit)return {pairs,truncated:true,signals}
   pairs++
   const pair=[j,i].map(k=>({text:String(items[k].text||items[k].title||''),english:String(items[k].english||''),link:'record-'+k}))
   const r=ledger.compare(...pair)
   if(r.signals.length)signals.push({records:[j+1,i+1],signals:r.signals})
  }
  return {pairs,truncated:false,signals}
 }
 function analyze({items,inputs,cal=[],source='Scenario',calOrigin='',hypotheses,exclude=[],reconcile=[],location,cost,replace=[]}){
  need(items.length&&items.length<=500&&hypotheses.length>=2&&hypotheses.length<=8,'Use 1–500 records and 2–8 competing values')
  const g=Q.matrix(items),s=D.scoped(items,inputs),ids=[...new Set(g.ids)]
  const edges=items.map((r,i)=>({record:i+1,family:g.ids[i]+1,claim:r.subject,value:r.value,valid:r.period,collected:r.collected||r.time,scope:s.index.includes(i)}))
  const ach=hypotheses.map(h=>{
   const ratings=items.map((r,i)=>!s.index.includes(i)||!r.value||D.norm(r.value)==='uncertain'?'?':D.norm(r.value)===D.norm(h)?'+':'−')
   return {h,ratings,contradictingFamilies:new Set(g.ids.filter((_,i)=>ratings[i]==='−')).size}
  })
  const dispositions=reconcile.map(({issue,reason,keep})=>{
   const pair=g.issues[issue]?.records
   need(pair?.length===2&&pair.includes(keep-1)&&reason?.trim(),'Supply issue index, retained record number and rationale')
   return {issue,reason,keep,drop:pair.find(i=>i!==keep-1)+1}
  })
  const outcome=rows=>{
   if(!rows.length)return {decision:'Abstain',reasons:['No records']}
   return Q.assess(rows,inputs,cal,calOrigin,source).result
  }
  const removal=ids.map(id=>{
   const remaining=items.filter((_,i)=>g.ids[i]!==id)
   const r=outcome(remaining)
   return {family:id+1,decision:r.decision,remaining:remaining.length?D.scoped(remaining,inputs).families.length:0}
  })
  const changed=structuredClone(items)
  for(const {record,value} of replace){need(changed[record-1]&&typeof value==='string','Check replacement');changed[record-1].value=value}
  const scenario=outcome(changed.filter((_,i)=>!exclude.includes(i+1)&&!dispositions.some(d=>d.drop===i+1)))
  const media=g.links.filter(x=>x.basis==='hash').map(x=>({records:x.members.map(i=>i+1),contextMismatch:new Set(x.members.map(i=>JSON.stringify([items[i].subject,items[i].period,items[i].value]))).size>1}))
  const target=D.period(inputs.window),uncovered=[]
  if(target){
   let cursor=target.start
   for(const t of s.index.map(i=>D.period(items[i].period)).sort((a,b)=>a.start-b.start)){
    if(cursor<t.start)uncovered.push([cursor,t.start])
    cursor=Math.max(cursor,t.end)
   }
   if(cursor<target.end)uncovered.push([cursor,target.end])
  }
  return {dependencyReview:dependencyReview(items,g.ids),baseline:outcome(items),scenario,dispositions,ach,missing:s.missing,uncoveredMs:uncovered,clock:target?.type,edges,connections:g.links,issues:g.issues,media,removal,imagery:location&&geo(location),loss:cost&&costs(cost),monitor:drift(cal)}
 }
 return {geo,costs,drift,analyze,dependencyReview}
})()
if(typeof module!=='undefined')module.exports=Lab30
else (()=>{
 const section=document.createElement('article')
 section.innerHTML=`<div class=row><h2>Decision stress test · 3.0</h2><a class=mint href="./research/index.html#v3">Study results ↗</a><a class=mint href="https://doi.org/10.5281/zenodo.25738164" target=_blank rel=noreferrer>DOI 10.5281/zenodo.25738164 ↗</a></div>
 <p>Compare competing values, remove source families and inspect time gaps. Cross-family checks flag possible copying for review. No signal establishes independence. Edits here only change the scenario. Use one-based record numbers and zero-based issue indices. Imagery links send dates and bounds to NASA when opened.</p>
 <div class=row><button id=example30>Load scenario</button><button id=current30>Copy assessment</button><button class=primary id=run30>Compare scenarios</button><button id=save30 disabled>Export analysis</button></div>
 <div class=skygrid><label>Scenario JSON<textarea id=input30 rows=15 style="width:100%"></textarea></label><div><p id=summary30 role=status></p><div id=maps30></div><pre style="white-space:pre-wrap;overflow:auto;max-height:390px" id=output30></pre></div></div>`
 $('lab20').prepend(section)
 let report
 const reset=()=>{report=null;$('save30').disabled=true;$('maps30').replaceChildren();$('summary30').textContent=$('output30').textContent=''}
 $('input30').oninput=reset
 function set(data){reset();$('input30').value=JSON.stringify(data,null,2)}
 $('current30').onclick=()=>{const {history,...x}=window.snapshot30();set({...x,hypotheses:[x.inputs.expected,'alternative'],exclude:[],replace:[],reconcile:[]})}
 $('example30').onclick=()=>set({source:'Synthetic',inputs:{target:'port',expected:'closed',window:'10:00-12:00',owner:'Exercise',reviewer:'Peer',question:'Closed?',decision:'Delay?',deadline:'2030-01-01T00:00',prob:'.7',requires:'dispatch,notice'},items:['closed','open','closed'].map((value,i)=>({subject:'port',value,period:i===1?'11:00':'10:00-11:30',origin:['Bulletin','Desk','Translation'][i],category:i===1?'dispatch':'notice',originalId:i===1?'B':'A',basis:'Fixture',text:['Closed','Open','港口关闭'][i],media:[{sha256:'a'.repeat(64)}]})),hypotheses:['closed','open'],exclude:[],replace:[],reconcile:[{issue:0,keep:1,reason:'Suppose dispatch was outdated'}],location:{lat:28.4,lon:-80.6,km:20,dates:['2026-01-01','2026-02-01']},cost:{p:.7,fp:5000,fn:12000,defer:250}})
 $('run30').onclick=()=>{
  reset()
  try{
   const input=JSON.parse($('input30').value),r=Lab30.analyze(input)
   $('summary30').textContent=r.baseline.decision+' → '+r.scenario.decision+' · '+r.issues.length+' conflict(s) · '+r.uncoveredMs.length+' time gap(s) · '+r.dependencyReview.signals.length+' possible cross-family links'+(r.dependencyReview.truncated?' (partial, first 5,000 pairs)':'')
   for(const u of r.imagery?.links||[]){const a=document.createElement('a');a.href=u;a.textContent='Worldview '+new URL(u).searchParams.get('t')+' ↗ ';a.target='_blank';a.rel='noreferrer';$('maps30').append(a)}
   $('output30').textContent=JSON.stringify(r,null,2).slice(0,50000)
   report={input,result:r};$('save30').disabled=false
  }catch(e){$('summary30').textContent=e.message}
 }
 $('save30').onclick=()=>{if(report)saveJSON('scenario.json',report)}
 const clear=window.reset20
 window.reset20=()=>{clear();reset();$('input30').value=''}
 if(!['localhost','127.0.0.1'].includes(location.hostname)&&location.pathname!=='/team-workspace')return
 const peer=document.createElement('article')
 peer.innerHTML=`<h2>Team review</h2><p>Send the full journal, including evidence and calibration, only to your authorized case. A different editor decides once. Readers see approval metadata only.</p><button id=submit30>Submit latest journal</button> <button id=list30>List reviews</button><label>Digest<input id=anchor30></label><button id=read30>Inspect journal</button><label>Rationale<input id=why30></label><button id=approve30>Approve</button><button id=dissent30>Dissent</button><pre style="white-space:pre-wrap;max-height:350px;overflow:auto" id=verdict30></pre>`
 $('assess20').append(peer)
 for(const action of ['list','submit','read','approve','dissent'])$(action+'30').onclick=async()=>{
  try{
   const anchor=$('anchor30').value.trim(),history=window.snapshot30().history
   const body=action==='submit'?{journal:{history},anchor:history.at(-1)?.digest}:['approve','dissent'].includes(action)?{anchor,verdict:action,reason:$('why30').value}:null
   const res=await fetch('/team/decisions'+(action==='read'?'?anchor='+encodeURIComponent(anchor):''),{method:body?'POST':'GET',headers:{...workspaceHeaders($('key').value),'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined})
   if(!res.ok)throw Error('Request blocked · '+res.status+' · check access, revision, abstention and reviewer.')
   const data=await res.json()
   for(const row of Array.isArray(data)?data:[])if(row.journal)row.journal=JSON.parse(row.journal)
   $('verdict30').textContent=JSON.stringify(data,null,2)
  }catch(e){$('verdict30').textContent=e.message}
 }
})()
