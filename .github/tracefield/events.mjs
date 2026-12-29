// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {cycle} from './job.mjs'
import {sources} from './sources.mjs'
const now=Date.now(),minute=60000
const warning=(id,expires=now+360*minute,extra={})=>({properties:{id,sent:new Date(now).toISOString(),expires:new Date(expires).toISOString(),headline:'Flood',severity:'Severe',status:'Actual',...extra}})
const a=warning('a'),b=warning('b'),old=warning('old',now-1),test=warning('test',now+minute,{status:'Test'})
const parse=features=>sources(now).find(f=>f.id==='weather').parse({features}).events.map(x=>x.id)
assert.deepEqual(parse([a,b,old,test,a]),['a','b'])
assert.deepEqual(parse([b,a]),['a','b'])
assert.deepEqual(parse([a,warning('c',now+minute,{messageType:'Cancel',references:[{identifier:'a'}]})]),[])
assert.deepEqual(parse([warning('d',now+minute,{messageType:'Update',references:[{identifier:'a'}]}),a]),['d'])
let t=now,features=[a,b],q=['a','b'],r
async function poll(){
 r=await cycle(r,t,{},async url=>{
 if(url.includes('weather.gov')&&features)return Response.json({features})
 if(url.includes('usgs.gov'))return Response.json({metadata:{generated:t},features:q.map(id=>({id,properties:{time:now,mag:id==='a'?7:6,place:'Test'}}))})
 return new Response('',{status:503})
 })
 t+=15*minute
 return r.state.alerts.filter(x=>['weather','quake'].includes(x.source))
}
assert.equal((await poll()).length,4)
features.reverse();q.reverse();assert.equal((await poll()).length,4)
features=null;q=['b'];assert.equal((await poll()).filter(x=>x.message.includes('cleared')).length,1)
features=[];assert.equal((await poll()).filter(x=>x.message.includes('cleared')).length,3)
console.log('Lifecycle tests passed')

assert.equal(r.state.monitoring.checks,4)
assert.equal(r.state.monitoring.maxGapMinutes,15)
t+=2*3600000
await poll()
assert.equal(r.state.monitoring.missedHours,1)
console.log('Heartbeat gap checks passed')
