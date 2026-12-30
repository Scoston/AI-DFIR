import {timing,usable} from './timing.mjs'
// SPDX-License-Identifier: Apache-2.0
// Read-through cache. No visitor-supplied URL, snapshot, token or change endpoint.
import {sources} from './sources.mjs'
export const origin='https://raw.githubusercontent.com/Scoston/AI-DFIR/tracefield-data/tracefield-public.json'
const minute=60000
function verify(state,now){
 if(!Number.isSafeInteger(state?.last)||state.last<=0||state.last>now+5*minute||!Array.isArray(state.alerts)||state.alerts.length>50||!Array.isArray(state.feeds))throw Error('Invalid snapshot')
 if(state.secCooldown!=null&&(!Number.isSafeInteger(state.secCooldown.until)||state.secCooldown.until<=state.last||!["HTTP 403","HTTP 429","HTTP 503"].includes(state.secCooldown.reason)))throw Error("Invalid cooldown")
 const fixed=sources(state.last,state.feeds.some(x=>x.id==='youtube')?{TRACE_YOUTUBE_KEY:'configured'}:{})
 if(fixed.length!==state.feeds.length)throw Error('Unexpected feed count')
 for(const f of fixed){
  const item=state.feeds.find(x=>x.id===f.id)
  if(!item||item.url!==f.url||item.name!==f.name||!Array.isArray(item.sample)||item.sample.length>12||!item.sample.every(x=>typeof x==='string'&&x.length<=256)||![item.attempt,item.due,item.ok,item.failures,item.polls,item.successes].every(x=>Number.isSafeInteger(x)&&x>=0)||item.ok>state.last||item.attempt>state.last||!['ok','failed','stale'].includes(item.state)||typeof item.reason!=='string'||typeof item.signal!=='string')throw Error('Unexpected feed')
 }
 if(!state.alerts.every(x=>Number.isSafeInteger(x.stamp)&&typeof x.message==='string'&&fixed.some(f=>f.id===x.source)))throw Error('Invalid alert')
 return state
}
export async function mirror(db,now=Date.now(),fetcher=fetch){
 const q=(sql,...args)=>db.prepare(sql).bind(...args)
 const old=(await db.prepare("SELECT sample,attempt FROM tf_status WHERE id='mirror'").all()).results[0]
 let state=old?JSON.parse(old.sample):null,delayed=false
 const refresh=state&&now-state.last>25*minute?75000:2*minute
 if(!old||now-old.attempt>refresh){
  try{
   let d
   const window=Math.floor(now/refresh)
   try{
    const r=await fetcher(origin+'?window='+window,{headers:{Accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(8000)})
    if(r.ok)d=verify((await r.json()).state,now)
   }catch{/* try the fixed repository API below */}
   if(!d||now-d.last>25*minute||(state&&d.last<state.last)){
    try{
     const alt=await fetcher('https://api.github.com/repos/Scoston/AI-DFIR/contents/tracefield-public.json?ref=tracefield-data',{headers:{Accept:'application/vnd.github.raw+json','User-Agent':'TraceField-Mirror','Cache-Control':'no-cache'},redirect:'error',signal:AbortSignal.timeout(5000)})
     if(alt.ok){
      const candidate=verify((await alt.json()).state,now)
      if(!d||candidate.last>d.last)d=candidate
     }
    }catch{/* retain the newest verified copy */}
   }
   if(!d)throw Error('No valid upstream snapshot')
   if(state&&d.last<state.last)throw Error('Older snapshot')
   await db.batch([
    q("INSERT INTO tf_status VALUES ('mirror',?,?,?,0,'',?,?,'') ON CONFLICT(id) DO UPDATE SET attempt=excluded.attempt,ok=excluded.ok,due=excluded.due,total=excluded.total,sample=excluded.sample WHERE excluded.ok>=tf_status.ok",now,d.last,now+2*minute,d.feeds.length,JSON.stringify(d)),
    q("INSERT INTO tf_pulse VALUES ('main',?,?) ON CONFLICT(id) DO UPDATE SET started=excluded.started,finished=excluded.finished WHERE excluded.finished>tf_pulse.finished",d.last,d.last)
   ])
   state=d
  }catch{delayed=true}
 }
 if(!state)throw Error('Not synchronized')
 state.now=now;state.mirror=delayed?'delayed':'available'
 state.heartbeat=now-state.last>60*minute?'overdue':'current'
 state.monitoring=timing(state.monitoring,state.last,now)
 state.recoveryDue=now-state.last>25*minute
 for(const f of state.feeds){
  f.usable=usable(state,f)
  if(f.state==='ok'&&now>f.due+45*minute)f.state='stale'
  if(Array.isArray(f.active)){
   f.active=f.active.filter(e=>e.until>now)
   f.signal=f.active.map(e=>e.label).join(' | ')
  }
 }
 return state
}
export async function serveMonitor(request,env){
 const json=(v,status=200)=>Response.json(v,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}})
 if(new URL(request.url).pathname!=='/api/health'||request.method!=='GET')return json({error:'Read only'},405)
 try{return json(await mirror(env.DB))}
 catch{return json({error:'Monitor unavailable'},503)}
}
