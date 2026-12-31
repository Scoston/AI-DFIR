// SPDX-License-Identifier: Apache-2.0
import {gunzipSync} from 'node:zlib'
export function inspectSnapshot(snapshot,now){
 const check=b=>{if(!b)throw Error('Inconsistent checkpoint schema or timestamps')}
 const s=snapshot.state,last=s.last,integer=n=>Number.isSafeInteger(n)&&n>=0
 check(integer(last)&&last>0&&last<=now+300000)
 const a=JSON.parse(gunzipSync(Buffer.from(snapshot.archive,'base64'),{maxOutputLength:8000000}))
 for(const [k,n] of [['tf_status',9],['tf_history',6],['tf_pulse',3]]){
  check(Array.isArray(a[k])&&a[k].every(r=>Array.isArray(r)&&r.length===n))
  check(new Set(a[k].map(r=>r[0])).size===a[k].length)
 }
 check(a.tf_pulse.length===1&&a.tf_pulse[0][0]==='main'&&a.tf_pulse[0][2]===last)
 const stamps=[]
 for(const [id,source,t,total,msg,alert] of a.tf_history){
  check(integer(id)&&typeof source==='string'&&integer(t)&&t<=last&&integer(total)&&typeof msg==='string'&&[0,1].includes(alert))
  if(source==='@heartbeat')stamps.push(t)
 }
 stamps.sort((x,y)=>x-y)
 check(stamps.at(-1)===last&&new Set(stamps).size===stamps.length)
 for(const [id,attempt,ok,due,fails,reason,total,sample,signal] of a.tf_status){
  check(typeof id==='string'&&[attempt,ok,due,fails,total].every(integer)&&ok<=attempt&&attempt<=last&&typeof reason==='string'&&typeof signal==='string'&&Array.isArray(JSON.parse(sample)))
 }
 check(Array.isArray(s.feeds)&&s.feeds.length>0&&new Set(s.feeds.map(f=>f.id)).size===s.feeds.length)
 for(const f of s.feeds){
  const r=a.tf_status.find(row=>row[0]===f.id)
  check(r&&r[1]===f.attempt&&r[2]===f.ok&&r[3]===f.due&&r[6]===f.total)
 }
 return stamps
}
