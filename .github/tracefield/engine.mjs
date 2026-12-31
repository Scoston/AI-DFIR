import {timing,usable} from './timing.mjs'
// SPDX-License-Identifier: Apache-2.0
import {sources,readFeed} from './sources.mjs'
const minute=60000
// A single provider-level block pauses all SEC tickers. Do not hammer a restricted host.
const secBlock=(reason)=>['HTTP 403','HTTP 429','HTTP 503'].includes(reason)
function secDelay(reason,fails,retry){
 const base=reason==='HTTP 403'?360:reason==='HTTP 429'?60:30
 return Math.max(Math.min(1440,base*2**Math.min(5,fails-1))*minute,retry||0)
}
function decode(s){try{return JSON.parse(s)}catch{return null}}
export async function collect(env,now=Date.now(),fetcher=fetch){
 const db=env.DB,q=(sql,...args)=>db.prepare(sql).bind(...args)
 const lease=await q("INSERT INTO tf_pulse VALUES ('main',?,0) ON CONFLICT(id) DO UPDATE SET started=excluded.started WHERE tf_pulse.started<=?",now,now-5*minute).run()
 if(!lease.meta.changes)return {status:'recent',updated:0}
 const previous=new Map((await db.prepare('SELECT * FROM tf_status').all()).results.map(x=>[x.id,x]))
 const pending=sources(now,env).filter(f=>!previous.has(f.id)||previous.get(f.id).due<=now)
 const writes=[],updates=[]
 let host=previous.get('@sec')||{fails:0,due:0,reason:''}
 const history=(id,total,msg,flag)=>writes.push(q('INSERT INTO tf_history(source,stamp,total,message,alert) VALUES (?,?,?,?,?)',id,now,total,msg,flag))
 async function step(f){
  const old=previous.get(f.id)||{fails:0,total:0,ok:0,sample:'[]',signal:''}
  let {sample,total,signal,ok}=old,reason='',fails=0,delay=f.minutes*minute,retry=0
  try{
   const data=await readFeed(f,fetcher)
   total=data.total;sample=JSON.stringify(data.sample);ok=now
   if(old.fails&&!old.reason?.startsWith('SEC host cooldown'))history(f.id,total,'Recovered after '+old.fails+' failed poll(s)',1)
   signal=data.signal
   if(data.events||data.filings){
    const past=decode(old.signal)
    if(data.filings){
     const seen=new Set(past?.filings||JSON.parse(old.sample))
     const anchor=data.filings.findIndex(x=>seen.has(x))
     if(old.ok)for(const filing of data.filings.slice(0,anchor<0?undefined:anchor).reverse())
      history(f.id,total,'Filing changed · '+filing,1)
     signal=JSON.stringify({filings:data.filings})
    }else{
     const prev=new Map((past?.events||[]).map(x=>[x.id,x]))
     for(const event of data.events){
      const before=prev.get(event.id)
      if(JSON.stringify(event)!==JSON.stringify(before))
       history(f.id,total,(before?'Updated':'New')+' · '+event.id+' · '+event.label,1)
      prev.delete(event.id)
     }
     for(const e of prev.values())history(f.id,total,'Event threshold cleared · '+e.id+' · '+e.label,1)
     signal=JSON.stringify({events:data.events})
    }
   }else if(signal!==old.signal)history(f.id,total,signal||'Event threshold cleared',1)
  }catch(e){
   reason=/^(HTTP [1-5]\d\d|schema|outdated)$/.test(e.message)?e.message:e.name==='TimeoutError'?'timeout':e.name==='SyntaxError'?'format':'connection'
   fails=old.fails+1
   delay=Math.max(delay,Math.min(360,15*2**Math.min(5,fails-1))*minute,e.retry||0)
   retry=e.retry||0
   if(reason==='HTTP 429')delay=Math.max(delay,60*minute)
   if(f.id.startsWith('sec')&&secBlock(reason)){
    const strikes=host.fails+1
    delay=Math.max(delay,secDelay(reason,strikes,retry))
    host={fails:strikes,due:now+delay,reason}
    writes.push(q("INSERT OR REPLACE INTO tf_status VALUES ('@sec',?,0,?,?,?,0,'[]','')",now,host.due,host.fails,host.reason))
   }
   if(fails===1||reason!==old.reason)history(f.id,total,'Fetch failed · '+reason,1)
  }
  const due=now+delay-(fails?0:2*minute)
  writes.push(q('INSERT OR REPLACE INTO tf_status (id,attempt,ok,due,fails,reason,total,sample,signal) VALUES (?,?,?,?,?,?,?,?,?)',f.id,now,ok,due,fails,reason,total,sample,signal))
  history(f.id,fails?0:total,reason||'OK',0);updates.push({id:f.id,status:reason||'OK'})
  if(f.id.startsWith('sec')&&!reason&&host.fails){host={fails:0,due:0,reason:''};writes.push(q("DELETE FROM tf_status WHERE id='@sec'"))}
 } 
 function deferSec(f){
  const old=previous.get(f.id)||{attempt:0,ok:0,total:0,sample:'[]',signal:'',fails:0}
  const reason='SEC host cooldown · '+host.reason
  // A deferred poll is neither a new failure nor an independent provider alert.
  // Keep the actual last request timestamp/count unchanged; no request was made.
  writes.push(q('INSERT OR REPLACE INTO tf_status (id,attempt,ok,due,fails,reason,total,sample,signal) VALUES (?,?,?,?,?,?,?,?,?)',f.id,old.attempt,old.ok,host.due,Math.max(1,old.fails),reason,old.total,old.sample,old.signal))
  updates.push({id:f.id,status:reason})

 }
 // SEC traffic is serialized and spaced independently of the other feeds.
 const sec=pending.filter(f=>f.id.startsWith('sec')),work=pending.filter(f=>!f.id.startsWith('sec'))
 await Promise.all([...(Array.from({length:3},async()=>{while(work.length)await step(work.shift())})),(async()=>{for(const f of sec){if(host.due>now){deferSec(f);continue}await step(f);if(fetcher===fetch)await new Promise(r=>setTimeout(r,300))}})()])
 history('@heartbeat',updates.length,'OK',0)
 writes.push(q('DELETE FROM tf_history WHERE stamp<?',now-30*86400000))
 writes.push(q("UPDATE tf_pulse SET finished=? WHERE id='main' AND started=?",now,now))
 await db.batch(writes)
 return {status:'complete',updated:updates.length,updates}
}
export async function overview(env,now=Date.now()){
 const [pulse,raw,alarms,counts]=await env.DB.batch([
  env.DB.prepare("SELECT * FROM tf_pulse WHERE id='main'"),env.DB.prepare('SELECT * FROM tf_status'),
  env.DB.prepare('SELECT id,source,stamp,total,message FROM tf_history WHERE alert=1 ORDER BY id DESC LIMIT 50'),
  env.DB.prepare('SELECT source,count(*) polls,sum(message=\'OK\') successes FROM tf_history WHERE alert=0 AND stamp>=? GROUP BY source').bind(now-86400000)])
 const last=pulse.results[0]?.finished||0
 const stamps=(await env.DB.prepare("SELECT stamp FROM tf_history WHERE source='@heartbeat' ORDER BY stamp").all()).results.map(x=>x.stamp)
 const gaps=stamps.slice(1).map((t,i)=>t-stamps[i])
 const monitoring={first:stamps[0]||null,checks:stamps.length,maxGapMinutes:gaps.length?Math.ceil(Math.max(...gaps)/minute):null,missedHours:gaps.filter(t=>t>60*minute).length,observedDays:stamps.length?(last-stamps[0])/86400000:0}

 // Count each fully closed UTC window once, even after manual reruns.
 const slot=t=>Math.floor((t-420000)/900000)
 if(stamps.length){
  const start=slot(stamps[0])+1,end=slot(now)
  monitoring.closedSlots=Math.max(0,end-start)
  monitoring.coveredSlots=new Set(stamps.map(slot).filter(x=>x>=start&&x<end)).size
 }
 const feeds=sources(now,env).map(({id,name,url,minutes})=>{
  const v=raw.results.find(x=>x.id===id),stats=counts.results.find(x=>x.source===id)
  const state=!v?'waiting':v.reason?.startsWith('SEC host cooldown · ')?'stale':v.fails?'failed':now>v.due+2*minute?'stale':'ok'
  const meta=decode(v?.signal),active=(meta?.events||[]).filter(e=>e.until>now)
  return {active,id,name,minutes,url,state,...(v?.reason?.startsWith("SEC host cooldown")?{deferred:true}:{}),attempt:v?.attempt||0,ok:v?.ok||0,due:v?.due||0,reason:v?.reason||'',total:v?.total??null,sample:JSON.parse(v?.sample||'[]'),failures:v?.fails||0,signal:meta?active.map(e=>e.label).join(' | '):v?.signal||'',polls:stats?.polls||0,successes:stats?.successes||0}
 })
 const secHost=raw.results.find(x=>x.id==='@sec')
 const result={now,last,secCooldown:secHost&&secHost.due>now?{until:secHost.due,reason:secHost.reason}:null,monitoring:timing(monitoring,last,now),heartbeat:last===0?'waiting':now-last>60*minute?'overdue':'current',recoveryDue:!last||now-last>25*minute,feeds,alerts:alarms.results}
 for(const f of feeds)f.usable=usable(result,f)
 // The deployed mirror validates an exact fixed feed list and alert source IDs.
 const marketFeeds=feeds.filter(f=>f.id.startsWith('fdn'))
 if(marketFeeds.length)result.marketFeeds=marketFeeds
 result.feeds=feeds.filter(f=>!f.id.startsWith('fdn'))
 result.marketAlerts=result.alerts.filter(a=>a.source.startsWith('fdn'))
 result.alerts=result.alerts.filter(a=>!a.source.startsWith('fdn'))
 return result
}
