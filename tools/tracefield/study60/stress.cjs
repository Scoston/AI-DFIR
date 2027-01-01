// SPDX-License-Identifier: Apache-2.0
const assess=require('../dist/review60.js'),assert=require('node:assert/strict'),fs=require('fs')
const now=Date.UTC(2026,11,29),stamp=n=>new Date(now+n*60000).toISOString()
function evidence(id,quote){return {id,origin:id,source:id,acquired:stamp(-5),observed:stamp(-6),expires:stamp(15),document:quote,quote,language:'en',entity:'Harbor',stance:'supports',method:'direct',custody:'test',rights:'test',reviewer:'review',independent:true,entityVerified:true}}
let n=0
const stats={},times=[]
for(let i=0;i<500;i++){
 const a=evidence('a','Harbor open for vessel '+i+' on next tide')
 const b=evidence('b','Unloading goods from ship '+i)
 for(const [name,patch] of Object.entries({control:{},declared:{origin:'a'},copied:{quote:a.quote,document:a.quote},concealed:{},conflict:{stance:'challenges'},expired:{expires:stamp(-1)}})){
  const data={question:'Open?',entity:'Harbor',owner:'desk',deadline:stamp(20),consequence:'delay',hypothesis:'open',alternative:'closed',dissent:'none',missing:'none',reversal:'closure',reports:[a,{...b,...patch}]}
  const start=performance.now(),result=assess(data,now)
  times.push(performance.now()-start);n++
  stats[name]=(stats[name]||0)+Number(result.status==='Hold')
 }
}
assert.deepEqual(stats,{control:0,declared:500,copied:500,concealed:0,conflict:500,expired:500})
times.sort((a,b)=>a-b)
const report={n,holds:stats,node:process.version,medianMs:times[1500],p95Ms:times[2850],sumMs:times.reduce((a,b)=>a+b,0)}
console.log(report);fs.writeFileSync('study60/stress.json',JSON.stringify(report,null,2)+'\n')
