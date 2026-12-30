// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {cycle} from './job.mjs'
import {inspectSnapshot} from './checkpoint.mjs'
import {gzipSync,gunzipSync} from 'node:zlib'
const now=Date.UTC(2026,11,30,13,7)
let snapshot=null
for(const minutes of [0,16,23,46,61]){
 const time=now+minutes*60000
 snapshot=await cycle(snapshot,time,{},async()=>new Response('',{status:503}))
 inspectSnapshot(snapshot,time)
}
assert.equal(snapshot.state.monitoring.closedSlots,3)
assert.equal(snapshot.state.monitoring.coveredSlots,2)
const time=now+61*60000
for(const mutate of [
 (s,a)=>s.state.last++,
 (s,a)=>a.tf_history.pop(),
 (s,a)=>a.tf_status.push(a.tf_status[0]),
 (s,a)=>a.tf_pulse[0].pop(),
 (s,a)=>a.tf_status[0][7]='{}',
 (s,a)=>s.state.feeds[0].due++,
 (s,a)=>a.tf_history[0][2]=time+1,
 (s,a)=>a.tf_history[0][5]=9
]){
 const s=structuredClone(snapshot),a=JSON.parse(gunzipSync(Buffer.from(s.archive,'base64')))
 mutate(s,a)
 s.archive=gzipSync(JSON.stringify(a)).toString('base64')
 assert.throws(()=>inspectSnapshot(s,time))
}
console.log('Five checkpoints, duplicate-slot and missing-slot accounting, eight corruptions checked')
