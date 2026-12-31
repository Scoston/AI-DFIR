// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {sources,readFeed} from './sources.mjs'
import {cycle} from './job.mjs'
import {inspectSnapshot} from './checkpoint.mjs'
import {gunzipSync} from 'node:zlib'
const now=Date.UTC(2026,11,31,23),env={TRACE_FDN_KEY:'fixture-secret&+',TRACE_FDN_PUBLIC:'true'}
const markets=e=>sources(now,e).filter(f=>f.id.startsWith('fdn'))
assert.equal(markets({TRACE_FDN_KEY:env.TRACE_FDN_KEY}).length,0)
assert.equal(markets({TRACE_FDN_PUBLIC:'true'}).length,0)
assert.equal(markets(env).length,6)
const feed=markets(env).find(f=>f.id==='fdnMSFT')
const row=(date,close,trading_symbol='MSFT')=>({date,close,trading_symbol})
const good=[row('2026-12-29',100),row('2026-12-30',105)]
assert.match(feed.parse([...good]).sample[1],/^5\.00%/)
for(const bad of [[],[good[0],good[0]],[null,good[0]],...[
 row('2026-12-30',0),row('2026-12-30',1,'T'),row('2027-01-01',1),row('2026-02-30',1)
].map(x=>[x,good[0]]),[row('2026-12-01',1),row('2026-12-02',2)]])assert.throws(()=>feed.parse(bad))
let calls=0
const mock=async(url,opts)=>{
 const u=new URL(url)
 if(u.hostname!=='financialdata.net')return new Response('',{status:403})
 calls++
 assert.equal(opts.redirect,'error')
 assert.equal(u.searchParams.get('key'),env.TRACE_FDN_KEY)
 return Response.json(good.map(r=>({...r,trading_symbol:u.searchParams.get('identifier')})))
}
await assert.rejects(readFeed(feed,async()=>new Response('',{status:429,headers:{'Retry-After':'60'}})),e=>e.retry===60000)
const a=await cycle(null,now,env,mock)
inspectSnapshot(a,now)
assert.equal(calls,6)
assert.equal(a.state.marketFeeds.filter(f=>f.id.startsWith('fdn')&&f.state==='ok').length,6)
assert.equal(a.state.secCooldown.reason,'HTTP 403')
for(const s of [JSON.stringify(a),gunzipSync(Buffer.from(a.archive,'base64')).toString(),JSON.stringify(feed)])assert(!s.includes('fixture-secret'))
await cycle(a,now+3600000,env,mock)
assert.equal(calls,6)
console.log('FinancialData.Net offline checks passed')
