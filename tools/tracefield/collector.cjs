'use strict'
const fs=require('node:fs'),S=require('./dist/social.js'),O=require('./dist/observations.js')
function xPosts(d,now=new Date().toISOString()){
 if(!Array.isArray(d.data)&&d.meta?.result_count!==0)throw Error('X returned no usable response.')
 return (d.data||[]).map(p=>{
  if(!/^\d+$/.test(p.id))throw Error('Invalid X post ID.')
  const u=d.includes?.users?.find(u=>u.id===p.author_id)
  return O.clean({type:'X',author:u?.username||p.author_id,link:'https://x.com/i/web/status/'+p.id,time:p.created_at,collected:now,text:p.text,language:p.lang,kind:d.includes?.media?.some(m=>m.type==='video'&&p.attachments?.media_keys?.includes(m.media_key))?'Video':'Post'})
 })
}
async function get(type,q){
 const x=type==='X'
 if(x&&!process.env.TRACE_X_TOKEN)throw Error('Set TRACE_X_TOKEN privately to use X.')
 if(!['Bluesky','Mastodon','X'].includes(type)||!q?.trim())throw Error('Expected Bluesky handle, Mastodon hashtag or X query.')
 const url=x?'https://api.x.com/2/tweets/search/recent?'+new URLSearchParams({query:q,max_results:25,'tweet.fields':'created_at,lang,author_id,attachments',expansions:'author_id,attachments.media_keys','media.fields':'type'}):S.request(type,q)
 const result=await fetch(url,{signal:AbortSignal.timeout(25000),redirect:'error',headers:x?{Authorization:'Bearer '+process.env.TRACE_X_TOKEN}:{}})
 if(!result.ok)throw Error('HTTP '+result.status+'. Check provider access and quota.')
 const data=await result.json()
 return x?xPosts(data):S.parse(type,data)
}
async function write(path,posts,term){
 if(fs.existsSync(path)&&fs.statSync(path).size>10000000)throw Error('Oversized collector log. Use a new log.')
 const raw=fs.existsSync(path)?fs.readFileSync(path,'utf8'):''

 if(raw&&!raw.endsWith('\n'))throw Error('Incomplete log. Preserve and inspect before continuing.')
 const log=raw?raw.trim().split('\n').map(s=>JSON.parse(s)):[]
 const prev=log.length?await O.verify(log):{head:'',posts:[]}
 const seen=new Map(prev.posts.map(p=>[p.link,O.version(p)]))
 let head=prev.head,added=0,hits=0,extra=''
 for(const p of posts){
  const v=O.version(p)
  if(seen.get(p.link)===v)continue
  const row=await O.append(head,p)
  extra+=JSON.stringify(row)+'\n';head=row.hash;seen.set(p.link,v);added++;hits+=Number(O.match(p,term))
 }
 if(log.length+added>10000||Buffer.byteLength(raw+extra)>10000000)throw Error('Rotate to a new log. Limit reached.')
 if(extra)fs.appendFileSync(path,extra,{mode:0o600,flush:true})
 return {added,hits,head}
}
async function run(){
 const [type,q,path,seconds='0',term='']=process.argv.slice(2)
 if(!path?.endsWith('.jsonl')||!/^\d+$/.test(seconds)||+seconds!==0&&(+seconds<90||+seconds>86400))throw Error('Usage: node collector.cjs Bluesky bsky.app feed.jsonl [0 or 90–86400 seconds] [keyword]')
 do{
  const update=await write(path,await get(type,q),term)
  console.log(JSON.stringify({at:new Date().toISOString(),type,...update}))
  if(+seconds)await new Promise(done=>setTimeout(done,+seconds*1000))
 }while(+seconds)
}
if(require.main===module)run().catch(e=>{console.error(e.message);process.exitCode=1})
module.exports={xPosts,write}
