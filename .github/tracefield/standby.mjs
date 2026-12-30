import {inspectSnapshot} from './checkpoint.mjs'
// SPDX-License-Identifier: Apache-2.0
// Unattended independent standby runner. Only the named repository and data branch.
// Deploy on a separately operated scheduler. The GitHub credential is never passed to feeds.
import {createHash} from 'node:crypto'
import {pathToFileURL} from 'node:url'
import {cycle} from './job.mjs'
const endpoint='https://api.github.com/repos/Scoston/AI-DFIR/contents/tracefield-public.json?ref=tracefield-data'
const updateEndpoint=endpoint.split('?')[0]
const minute=60000
export function blobSha(text){return createHash('sha1').update('blob '+Buffer.byteLength(text)+'\0').update(text).digest('hex')}
function validate(raw,now){
 const data=JSON.parse(raw),last=data.state?.last
 if(!Number.isSafeInteger(last)||last<=0||last>now+5*minute||typeof data.archive!=='string')throw Error('Invalid checkpoint')
 return data
}
export async function standby(env,now=Date.now(),github=fetch,collect=cycle){
 if(!env.TRACE_GITHUB_TOKEN||/[\r\n]/.test(env.TRACE_GITHUB_TOKEN))throw Error('GitHub credential not configured')
 const common={Authorization:'Bearer '+env.TRACE_GITHUB_TOKEN,'User-Agent':'TraceField-Standby/1.0','X-GitHub-Api-Version':'2022-11-28'}
 const request=(url,accept,options={})=>github(url,{redirect:'error',signal:AbortSignal.timeout(15000),...options,headers:{...common,Accept:accept,...options.headers}})
 async function checkpoint(){
  const meta=await request(endpoint,'application/vnd.github+json')
  if(!meta.ok)throw Error('Checkpoint metadata unavailable')
  const {sha}=await meta.json()
  if(!/^[0-9a-f]{40}$/.test(sha))throw Error('Invalid checkpoint hash')
  const res=await request(endpoint,'application/vnd.github.raw+json')
  if(!res.ok)throw Error('Checkpoint unavailable')
  const raw=await res.text()
  if(blobSha(raw)!==sha)throw Error('Concurrent checkpoint read; retry next opportunity')
  return {sha,raw,data:validate(raw,now)}
 }
 const base=await checkpoint(),last=base.data.state.last
 if(now-last<=25*minute)return {status:'recent',last}
 // Recheck immediately before calling providers to reduce concurrent/redundant work.
 const confirmed=await checkpoint()
 if(confirmed.sha!==base.sha){
  if(confirmed.data.state.last>last)return {status:'checkpoint-advanced',last:confirmed.data.state.last}
  throw Error('Checkpoint changed without a newer observation')
 }
 const cfg={TRACE_SEC_CONTACT:env.TRACE_SEC_CONTACT,TRACE_ADSB_KEY:env.TRACE_ADSB_KEY,TRACE_YOUTUBE_KEY:env.TRACE_YOUTUBE_KEY}
 if(collect===cycle)inspectSnapshot(base.data,now)
 const next=await collect(base.data,now,cfg)
 if(next.state?.last!==now||next.state.last<=last||typeof next.archive!=='string')throw Error('Collector did not produce a valid newer checkpoint')
 if(collect===cycle)inspectSnapshot(next,now)
 const raw=JSON.stringify(next)
 // Conditional update against the exact input blob. A competing writer wins safely.
 const put=await request(updateEndpoint,'application/vnd.github+json',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({branch:'tracefield-data',message:'TraceField standby checkpoint [skip ci]',sha:base.sha,content:Buffer.from(raw).toString('base64')})})
 if(!put.ok){
  if(![409,422].includes(put.status))throw Error('Conditional checkpoint write failed')
  const newest=await checkpoint()
  if(newest.data.state.last>last)return {status:'checkpoint-advanced',last:newest.data.state.last}
  throw Error('Checkpoint conflict without a verified newer observation')
 }
 const saved=await checkpoint()
 if(saved.raw===raw)return {status:'published',last:saved.data.state.last}
 if(saved.data.state.last>now)return {status:'checkpoint-advanced',last:saved.data.state.last}
 throw Error('Checkpoint readback mismatch')
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
 try{const result=await standby(process.env);console.log(result.status,new Date(result.last).toISOString())}
 catch{console.error('TraceField standby failed; inspect host configuration and checkpoint access (no secret details emitted)');process.exitCode=1}
}
