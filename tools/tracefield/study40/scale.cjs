'use strict'
const assert=require('node:assert/strict'),R=require('../dist/reliability40')
for(const n of [500,5000,50000]){
 const rows=Array.from({length:n},(_,i)=>({origin:'s'+i,text:i<2?'same':'message '+i}))
 const t=performance.now()
 for(const set of [rows,rows.slice().reverse()]){
  const {ids}=R.graph(set),out=R.screen(set,ids)
  assert.equal(out.pairs,n*(n-1)/2);assert.equal(out.signals.length,1)
 }
 console.log({n,orders:2,ms:Math.round(performance.now()-t),peakRSSKiB:process.resourceUsage().maxRSS})
}
