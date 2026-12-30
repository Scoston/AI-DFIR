import assert from 'node:assert/strict'
import {timing,usable} from './timing.mjs'
const t=Date.UTC(2026,11,29,18),base={first:t-540000,checks:2,maxGapMinutes:9,missedHours:0}
for(const [age,n] of [[60,0],[61,1],[112,1],[240,1]]){
 const m=timing(base,t,t+age*60000)
 assert.equal(m.missedHours,n);assert.equal(m.maxGapMinutes,age)
 assert.deepEqual(timing(m,t,t+age*60000),m)
}
assert.equal(timing(base,t,t+112*60000).expectedSlots,9)
const s={now:t,heartbeat:'current'},f={ok:t,state:'ok',due:t}
assert(usable(s,f))
for(const x of [{now:t+120001},{mirror:'delayed'},{heartbeat:'overdue'}])assert(!usable({...s,...x},f))
console.log('Active gap, clock slots, delayed mirror and freshness passed')

assert(usable({...s,now:t+120000},f))
for(const patch of [{ok:t+1},{due:t-1},{due:'9999999999999'},{ok:null},{state:'stale'}])assert(!usable(s,{...f,...patch}))
