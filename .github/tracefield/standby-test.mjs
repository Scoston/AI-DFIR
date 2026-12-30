// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {standby,blobSha} from './standby.mjs'
const minute=60000, now=Date.UTC(2026,11,30),env={TRACE_GITHUB_TOKEN:'fixture-token',TRACE_SEC_CONTACT:'operator@example.org'}
let raw=JSON.stringify({state:{last:now-12*minute},archive:'fixture'}),mode='normal',writes=0,collects=0
function fixture(last){return JSON.stringify({state:{last},archive:'fixture'})}
const github=async(url,opts)=>{
 assert(url.startsWith('https://api.github.com/repos/Scoston/AI-DFIR/contents/tracefield-public.json'))
 assert.equal(opts.headers.Authorization,'Bearer fixture-token')
 if(opts.method==='PUT'){
  writes++;const body=JSON.parse(opts.body)
  assert.equal(body.branch,'tracefield-data')
  assert.equal(body.sha,blobSha(raw))
  if(mode==='race'){raw=fixture(now-1);return new Response('',{status:409})}
  if(mode==='denied')return new Response('',{status:403})
  raw=Buffer.from(body.content,'base64').toString();return Response.json({ok:true})
 }
 if(opts.headers.Accept==='application/vnd.github.raw+json')return new Response(raw)
 return Response.json({sha:mode==='bad-hash'?'0'.repeat(40):blobSha(raw)})
}
const collect=async(previous,t,cfg)=>{
 collects++;assert.equal(cfg.TRACE_SEC_CONTACT,'operator@example.org');assert(!('TRACE_GITHUB_TOKEN' in cfg))
 return {state:{last:t},archive:previous.archive}
}
assert.equal((await standby(env,now,github,collect)).status,'recent')
assert.equal(writes,0);assert.equal(collects,0)
raw=fixture(now-26*minute)
assert.equal((await standby(env,now,github,collect)).status,'published')
assert.equal(JSON.parse(raw).state.last,now)
assert.equal(writes,1);assert.equal(collects,1)
raw=fixture(now-40*minute);mode='race'
assert.equal((await standby(env,now,github,collect)).status,'checkpoint-advanced')
assert.equal(JSON.parse(raw).state.last,now-1)
raw=fixture(now-40*minute);mode='bad-hash'
await assert.rejects(standby(env,now,github,collect),/Concurrent checkpoint read/)
assert.equal(writes,2)
mode='denied';await assert.rejects(standby(env,now,github,collect),/Conditional checkpoint write failed/)
await assert.rejects(standby({},now,github,collect),/credential not configured/)
assert(!raw.includes('fixture-token'))
console.log('Standby tests passed: scoped auth, no-op, checkpoint hash, compare-and-swap, conflict, readback, access denial, secret isolation.')
