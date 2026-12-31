// SPDX-License-Identifier: Apache-2.0
import {gzipSync,gunzipSync} from 'node:zlib'
import {database} from './sql.mjs'
import {collect,overview} from './engine.mjs'
import {readFileSync,writeFileSync,existsSync} from 'node:fs'
import {resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
export async function cycle(previous,now,env,fetcher){
 const {DB,sql}=database(),tables=['tf_status','tf_pulse','tf_history']
 if(previous){
  const archive=JSON.parse(gunzipSync(Buffer.from(previous.archive,'base64'),{maxOutputLength:8000000}))
  for(const table of tables){
   const n=sql.prepare('PRAGMA table_info('+table+')').all().length
   const put=sql.prepare('INSERT INTO '+table+' VALUES ('+Array(n).fill('?').join(',')+')')
   for(const row of archive[table])put.run(...row)
  }
 }
 const cfg={DB,TRACE_FDN_KEY:env.TRACE_FDN_KEY,TRACE_FDN_PUBLIC:env.TRACE_FDN_PUBLIC,TRACE_SEC_CONTACT:env.TRACE_SEC_CONTACT,TRACE_ADSB_KEY:env.TRACE_ADSB_KEY,TRACE_YOUTUBE_KEY:env.TRACE_YOUTUBE_KEY}
 const info=await collect(cfg,now,fetcher)
 const state=await overview(cfg,now)
 const archive={}
 for(const t of tables)archive[t]=sql.prepare('SELECT * FROM '+t).all().map(row=>Object.values(row))
 sql.close()
 return {state,archive:gzipSync(JSON.stringify(archive)).toString('base64'),updated:info.updated}
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 if(!process.env.TRACE_SEC_CONTACT)console.log('::warning::TRACE_SEC_CONTACT is unset. Configure a monitored email in Actions secrets for EDGAR identification.')
 const file='previous.json',now=Date.now()
 const out=await cycle(existsSync(file)?JSON.parse(readFileSync(file)):null,now,process.env)
 if(!out.state.last||now-out.state.last>600000)throw Error('Missing collector heartbeat')
 writeFileSync('snapshot.json',JSON.stringify(out))
 for(const f of out.state.feeds){
  console.log(f.id,f.state,f.total,f.reason)
  if(f.state!=='ok')console.log('::warning::'+f.id+' requires review')
 }
}
