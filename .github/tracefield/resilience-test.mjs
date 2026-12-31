// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {cycle} from './job.mjs'
import {collectionDue} from './gate.mjs'
const minute=60000,t=Date.UTC(2026,11,30)
assert.equal(collectionDue(t,t+12*minute,'schedule',1),false)
assert.equal(collectionDue(t,t+13*minute,'schedule',1),true)
assert.equal(collectionDue(t,t+minute,'schedule',2),true)
assert.equal(collectionDue(t,t+minute,'workflow_dispatch',1),true)
assert.throws(()=>collectionDue(t+6*minute,t,'schedule',1))
let now=t, calls=0,code=403,retry='0'
const fake=async(url)=>{
 if(url.includes('data.sec.gov')){
  calls++
  if(code)return new Response('',{status:code,headers:{'Retry-After':retry}})
  const cik=Number(url.match(/CIK(\d+)/)[1])
  return Response.json({cik,filings:{recent:{form:['8-K'],filingDate:['2026-12-30'],accessionNumber:['A']}}})
 }
 if(url.includes('weather.gov'))return Response.json({features:[]})
 return new Response('',{status:503})
}
let r=await cycle(null,now,{},fake)
const sec=()=>r.state.feeds.filter(f=>f.id.startsWith('sec'))
assert.equal(calls,1)
assert.equal(r.state.secCooldown.until,t+360*minute)
assert.equal(sec().filter(f=>f.attempt===0).length,5)
assert.equal(sec().reduce((n,f)=>n+f.polls,0),1)
assert(sec().every(f=>!f.usable))
const ids=r.state.alerts.filter(a=>a.source.startsWith('sec')).map(a=>a.id)
assert.equal(ids.length,1)
assert.equal(sec().filter(f=>f.state==='stale'&&f.deferred).length,5)
assert.equal(sec().filter(f=>f.state==='failed').length,1)
now+=180*minute;r=await cycle(r,now,{},fake)
assert.equal(calls,1)
assert.deepEqual(r.state.alerts.filter(a=>a.source.startsWith('sec')).map(a=>a.id),ids)
assert(r.state.feeds.find(f=>f.id==='weather').usable)
now=t+360*minute;code=429;retry='90000';r=await cycle(r,now,{},fake)
assert.equal(calls,2)
assert.equal(r.state.secCooldown.until,now+1500*minute)
now=r.state.secCooldown.until;code=0;r=await cycle(r,now,{},fake)
assert.equal(calls,8)
assert.equal(r.state.secCooldown,null)
assert(sec().every(f=>f.usable))
assert.equal(r.state.alerts.filter(a=>a.source.startsWith('sec')&&a.message.startsWith('Recovered')).length,1)
assert(!JSON.stringify(r).includes('operator@example.org'))
console.log('Verified 5-minute opportunity gate, shared SEC cooldown, Retry-After, no duplicate polls/alerts, other feeds independent, checkpoint recovery and six successful SEC probes (fixtures).')

await import('./checkpoint-test.mjs')
