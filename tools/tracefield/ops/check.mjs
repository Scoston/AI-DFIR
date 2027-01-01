import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {overview,collect} from './engine.mjs'
import {mirror,serveMonitor} from './service.mjs'
import {cycle} from './job.mjs'
import {sources,readFeed} from './sources.mjs'
const sql=new DatabaseSync(':memory:')
sql.exec(readFileSync('drizzle/0000_tracefield.sql','utf8'))
const DB={prepare(s){
 const stmt=sql.prepare(s)
 let args=[]
 return {bind(...a){args=a;return this},all(){return {results:stmt.all(...args)}},run(){return {meta:stmt.run(...args)}}}
},batch(stmts){
 sql.exec('BEGIN');try{const results=stmts.map(s=>s.all());sql.exec('COMMIT');return results}catch(e){sql.exec('ROLLBACK');throw e}
}}
const now=Date.now(),env={DB},url='https://tracefield.stephencoston27.chatgpt.site/api/collect'
assert.equal((await serveMonitor(new Request(url,{method:'POST'}),env)).status,405)
assert.equal((await serveMonitor(new Request(url),env)).status,405)
assert.equal((await overview(env)).heartbeat,'waiting')
let good=false
const fake=async link=>{
 if(link.includes('earthquake')&&good)return Response.json({metadata:{generated:now},features:[{id:'f',properties:{time:now,mag:6.1,place:'Fixture'}}]})
 if(link.includes('weather.gov'))return Response.json({features:[]})
 if(link.includes('eonet'))return new Response('bad')
 if(link.includes('adsb'))return new Response(null,{status:429,headers:{'Retry-After':'7200'}})
 throw Error('do not expose provider details')
}
assert.equal((await collect(env,now,fake)).updated,16)
assert.equal((await collect(env,now+1000,fake)).updated,0)
let state=await overview(env,now)
assert.equal(state.alerts.length,15);assert.equal(state.feeds.find(f=>f.id==='weather').state,'ok')
assert.equal(state.feeds.find(f=>f.id==='air').due,now+7200000)
assert(!JSON.stringify(state).includes('do not expose'))
good=true;await collect(env,now+900000,fake);state=await overview(env,now+900000)
assert.equal(state.alerts.length,17);assert(state.alerts.some(x=>x.message.startsWith('Recovered')))
assert.equal((await overview(env,now+6000000)).heartbeat,'overdue')
assert.equal((await overview(env,now+6000000)).feeds[0].state,'stale')
good=false;await collect(env,now+1800000,fake)
assert.equal((await overview(env,now+1800000)).feeds[0].total,1)
assert.equal((await overview(env,now+1800000)).feeds[0].state,'failed')
await collect(env,now+31*86400000,fake)
assert.equal(sql.prepare('select count(*) n from tf_history where stamp<?').get(now+86400000).n,0)
const keyed={DB,TRACE_ADSB_KEY:'fake-air-token',TRACE_YOUTUBE_KEY:'fake-tube-token'}
assert(!JSON.stringify(await overview(keyed)).includes('fake-'))
for(const feed of sources(now,keyed).filter(x=>['youtube','air'].includes(x.id))){
 await assert.rejects(readFeed(feed,async(url,options)=>{assert(!url.includes('fake-'));assert(JSON.stringify(options.headers).includes('fake-'));return Response.json({})}),/schema|outdated/)
}
const run=await cycle(null,now,{},fake)
const run2=await cycle(run,now+900000,{},fake)
assert.equal(run2.state.feeds[2].polls,2)
const first=await mirror(DB,now,async()=>Response.json(run))
assert.equal(first.last,now)
assert.equal((await mirror(DB,now+180000,async()=>new Response('',{status:500}))).mirror,'delayed')
const broken=structuredClone(run)
broken.state.feeds[0].url='https://wrong.invalid/'
assert.equal((await mirror(DB,now+500000,async()=>Response.json(broken))).mirror,'delayed')
assert.equal((await mirror(DB,now+900000,async()=>Response.json(run2))).last,now+900000)
assert.equal((await mirror(DB,now+6000000,async()=>Response.json(run))).heartbeat,'overdue')
const newer=await cycle(run2,now+6100000,{},fake)
let calls=0
const recovered=await mirror(DB,now+6100000,async url=>{
 calls++
 if(url.startsWith('https://raw.githubusercontent.com/'))throw Error('simulated outage')
 assert(url.startsWith('https://api.github.com/repos/Scoston/AI-DFIR/contents/'))
 return Response.json(newer)
})
assert.equal(calls,2)
assert.equal(recovered.last,now+6100000)
assert.equal(recovered.mirror,'available')
assert.equal((await mirror(DB,now+6300000,async()=>Response.json(run))).last,recovered.last)
console.log('Verified fallback on primary outage and rejected older copies')
console.log('Monitor checks passed: read-only, cache, lease, empty vs failure, retry, redaction, incident, recovery, last good data, overdue and retention.')

// Exercise an entire retention window without contacting providers.
import {gzipSync,gunzipSync} from 'node:zlib'
assert.equal(readFileSync('ops/tables.sql','utf8').trim(),readFileSync('drizzle/0000_tracefield.sql','utf8').trim())
const day=86400000, tick=900000, start=Date.UTC(2026,10,30,23,55)
const previous={archive:''}, history=[]
for(const f of sources(start)){
 for(let t=start-31*day;t<start;t+=f.minutes*60000)
  history.push([history.length+1,f.id,t,history.length%123,'OK',0])
}
previous.archive=gzipSync(JSON.stringify({tf_history:history,tf_status:[],tf_pulse:[]})).toString('base64')
let time=start
async function scenarios(url){
 if(url.includes('weather.gov'))return Response.json({features:time<start+2*tick?[{properties:{id:'alert1',status:'Actual',sent:new Date(start).toISOString(),expires:new Date(start+day).toISOString(),severity:'Severe',headline:'Test warning'}}]:[]})
 if(url.includes('usgs.gov'))return Response.json({metadata:{generated:time},features:[{id:'q',properties:{time:start,mag:time<start+2*tick?6.1:4,place:'Test region'}}]})
 if(url.includes('data.sec.gov')){
  const cik=Number(url.match(/CIK(\d+)/)[1])
  return Response.json({cik,filings:{recent:{form:['8-K'],filingDate:['2026-11-30'],accessionNumber:[time===start?'A':'B']}}})
 }
 return new Response('',{status:503})
}
let batch=await cycle(previous,time,{},scenarios)
const decode=b=>JSON.parse(gunzipSync(Buffer.from(b.archive,'base64')))
const rows=decode(batch).tf_history
assert(rows.length>12000&&rows.every(row=>row[2]>=start-30*day))
assert(JSON.stringify(batch).length<1000000)
assert.equal(batch.state.alerts.filter(x=>['weather','quake'].includes(x.source)).length,2)
const firstId=batch.state.alerts[0].id
time+=tick
batch=await cycle(batch,time,{},scenarios)
assert.equal(batch.state.alerts[0].id,firstId)
time+=tick
batch=await cycle(batch,time,{},scenarios)
assert.equal(batch.state.alerts.filter(x=>x.message.startsWith('Event threshold cleared')).length,2)
time=start+12*tick
batch=await cycle(batch,time,{},scenarios)
assert.equal(batch.state.alerts.filter(x=>x.message.startsWith('Filing changed')).length,6)
await assert.rejects(cycle({archive:'invalid'},time,{},scenarios))
console.log('Synthetic rollover passed:',rows.length,'retained rows,',JSON.stringify(batch).length,'bytes. Threshold, duplicate, clearing, filing and corrupt checkpoint checks passed.')
