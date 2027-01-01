'use strict'
const fs=require('node:fs'),O=require('./dist/observations.js'),{write}=require('./collector.cjs')
const iso=s=>new Date(Number(s)*1000).toISOString()
function parse(type,d,q,now=new Date().toISOString()){
 if(type==='Telegram'){
  if(!d.ok||!Array.isArray(d.result))throw Error('Telegram request rejected.')
  return d.result.flatMap(u=>{
   const m=u.channel_post||u.edited_channel_post
   if(m?.chat?.type!=='channel'||m.chat.username?.toLowerCase()!==q.toLowerCase()||!Number.isSafeInteger(m.message_id))return []
   return [O.clean({type,link:'https://t.me/'+q+'/'+m.message_id,text:m.text||m.caption||'',author:q,time:iso(m.date),collected:now,kind:m.video?'Video':m.photo?'Image':'Post'})]
  })
 }
 if(type==='TikTok'){
  if(!Array.isArray(d.data?.videos))throw Error('No TikTok Research response. Verify eligibility.')
  return d.data.videos.map(p=>O.clean({type,author:p.username,time:iso(p.create_time),text:p.video_description||'',collected:now,kind:'Video',link:'https://www.tiktok.com/@'+encodeURIComponent(p.username)+'/video/'+p.id}))
 }
 if(!Array.isArray(d.data))throw Error('Check the account permission and API version.')
 return d.data.filter(p=>p.permalink||p.permalink_url).map(p=>O.clean({type,author:p.username||q,time:p.created_time||p.timestamp,text:p.message||p.caption||'',collected:now,kind:p.media_type==='VIDEO'?'Video':p.media_type==='IMAGE'?'Image':'Post',link:p.permalink||p.permalink_url}))
}
function config(type,q,offset,env=process.env){
 const key=env['TRACE_'+type.toUpperCase()+'_TOKEN']
 if(!key||!q?.trim())throw Error('Set the provider token in the local environment and supply a query.')
 const args={signal:AbortSignal.timeout(40000),redirect:'error',headers:{Authorization:'Bearer '+key}}
 if(type==='Telegram'){
  if(!/^[a-z][\w]{3,31}$/i.test(q)||!/^\d+:[\w-]+$/.test(key))throw Error('Check the dedicated bot token and public handle without @.')
  return ['https://api.telegram.org/bot'+key+'/getUpdates',{...args,method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({offset,timeout:20,allowed_updates:['channel_post','edited_channel_post']})}]
 }
 if(type==='TikTok'){
  const day=n=>new Date(Date.now()-n*86400000).toISOString().slice(0,10).replaceAll('-','')
  return ['https://open.tiktokapis.com/v2/research/video/query/?fields=id,username,create_time,video_description',{...args,method:'POST',headers:{...args.headers,'Content-Type':'application/json'},body:JSON.stringify({query:{and:[{operation:'EQ',field_name:'keyword',field_values:[q]}]},start_date:day(7),end_date:day(1),max_count:50})}]
 }
 const v=env.TRACE_GRAPH_VERSION
 if(!['Facebook','Instagram'].includes(type)||!/^\d+$/.test(q)||!/^v\d+\.\d+$/.test(v))throw Error('Expected numeric page/account ID and TRACE_GRAPH_VERSION such as v24.0.')
 const path=type==='Facebook'?'posts?fields=message,created_time,permalink_url':'media?fields=caption,timestamp,username,media_type,permalink'
 return ['https://graph.facebook.com/'+v+'/'+q+'/'+path+'&limit=25',args]
}
async function poll(type,q,path){
 const cursor=process.env.TRACE_CURSOR||path+'.cursor'
 const offset=type==='Telegram'&&fs.existsSync(cursor)?Number(fs.readFileSync(cursor,'utf8')):0
 if(!Number.isSafeInteger(offset)||offset<0)throw Error('Invalid bot cursor.')
 const [url,args]=config(type,q,offset)
 const r=await fetch(url,args).catch(()=>{throw Error('Provider connection failed.')})
 if(!r.ok)throw Error('HTTP '+r.status+'. Check credentials, permissions and rate limits.')
 const text=await r.text()
 const data=JSON.parse(type==='TikTok'?text.replace(/("id"\s*:\s*)(\d{16,})/g,'$1"$2"'):text)
 const update=await write(path,parse(type,data,q),process.env.TRACE_TERM||'')
 if(type==='Telegram'&&data.result.length){
  const next=Math.max(...data.result.map(u=>u.update_id))+1
  fs.writeFileSync(cursor+'.tmp',String(next),{mode:0o600,flush:true});fs.renameSync(cursor+'.tmp',cursor)
 }
 return update
}
if(require.main===module)(async()=>{
 const [type,q,file,interval='0']=process.argv.slice(2)
 if(!['Telegram','Facebook','Instagram','TikTok'].includes(type)||!file?.endsWith('.jsonl')||!/^\d+$/.test(interval)||+interval!==0&&(+interval<90||+interval>86400))throw Error('Expected provider, public handle or query, JSONL file and optional 90–86400 seconds.')
 do{
  console.log(JSON.stringify({at:new Date().toISOString(),type,...await poll(type,q,file)}))
  if(+interval)await new Promise(done=>setTimeout(done,+interval*1000))
 }while(+interval)
})().catch(e=>{console.error(e instanceof SyntaxError?'Invalid provider JSON.':e.message);process.exitCode=1})
module.exports={parse,config}
