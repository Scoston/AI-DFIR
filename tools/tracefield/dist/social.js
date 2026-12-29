'use strict'
const Social9=(()=>{
 const url=v=>{try{const u=new URL(v);if(u.protocol==='https:'&&!u.username&&!u.password)return u.href}catch{}return ''}
 const clean=s=>String(s??'').replace(/<[^>]*>/g,' ').replace(/&amp;/g,'&').replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/\s+/g,' ').trim()
 function request(type,input,key){
  const q=input.trim().replace(/^[@#]/,'')
  if(type==='Bluesky'){
   if(!/^[\w-]+(?:\.[\w-]+)+$/.test(q))throw Error('Enter a Bluesky handle such as bsky.app.')
   return 'https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor='+q+'&limit=25&filter=posts_no_replies'
  }
  if(type==='Mastodon'){
   if(!/^[\p{L}\p{N}_]{1,80}$/u.test(q))throw Error('Enter a single hashtag.')
   return 'https://mastodon.social/api/v1/timelines/tag/'+encodeURIComponent(q)+'?limit=20'
  }
  if(type!=='YouTube'||!key.trim()||!q)throw Error('Enter a query and a restricted YouTube Data API key.')
  return 'https://www.googleapis.com/youtube/v3/search?'+new URLSearchParams({type:'video',eventType:'live',part:'snippet',maxResults:10,q,key:key.trim()})
 }
 function parse(type,data,now=new Date().toISOString()){
  const list=type==='Bluesky'?data.feed:type==='YouTube'?data.items:data
  if(!Array.isArray(list))throw Error('Unexpected response. Check the source.')
  return list.flatMap(item=>{
   let author,time,link,text,language,kind='Post'
   try{
    if(type==='Bluesky'){
     const p=item.post,e=p.embed?.media||p.embed
     author=p.author.handle;time=p.record.createdAt;text=p.record.text;language=p.record.langs?.[0]
     link='https://bsky.app/profile/'+encodeURIComponent(p.author.did)+'/post/'+encodeURIComponent(p.uri.split('/').pop())
     if(e?.playlist||e?.$type?.includes('video'))kind='Video'
     else if(e?.images)kind='Image'
    }else if(type==='Mastodon'){
     const p=item.reblog||item
     author=p.account.acct;time=p.created_at;text=clean([p.spoiler_text,p.content].join(' '));language=p.language;link=p.url
     if(p.media_attachments?.some(m=>['video','gifv'].includes(m.type)))kind='Video'
     else if(p.media_attachments?.some(m=>m.type==='image'))kind='Image'
    }else{
     const p=item.snippet
     if(!/^[\w-]{11}$/.test(item.id.videoId)||p.liveBroadcastContent!=='live')return []
     author=p.channelTitle;time=p.publishedAt;text=clean(p.title+' '+p.description);link='https://www.youtube.com/watch?v='+item.id.videoId;kind='Live listing'
    }
    if(!author||!url(link)||!time||!Number.isFinite(Date.parse(time))||typeof text!=='string')return []
    return [{type,author:String(author),time:new Date(time).toISOString(),link:url(link),text,language:String(language||'und').toLowerCase().split('-')[0],kind,collected:now}]
   }catch{return []}
  })
 }
 function merge(old,batch){
  const O=typeof module!=='undefined'?require('./observations.js'):Observations
  const latest=new Map(old.map(p=>[p.link,p])),changes=new Map()
  for(const p of batch){
   const prior=latest.get(p.link)
   if(prior&&(O.version(prior)===O.version(p)||Date.parse(prior.collected)>Date.parse(p.collected)))continue
   const item=prior?{...p,truncated:!!prior.truncated||(prior.history||[]).length>=19,history:[...(prior.history||[]),{text:prior.text,collected:prior.collected,author:prior.author,time:prior.time}].slice(-19)}:p
   latest.set(p.link,item);changes.set(p.link,item)
  }
  const fresh=[...changes.values()].sort((a,b)=>Date.parse(b.collected)-Date.parse(a.collected))
  return {fresh,items:fresh.concat(old.filter(p=>!changes.has(p.link))).slice(0,200)}
 }
 function event(p,a,b,why){
  if(!String(a).trim()||!String(b).trim()||!Number.isFinite(+a)||!Number.isFinite(+b)||Math.abs(+a)>90||Math.abs(+b)>180||!why.trim())throw Error('Supply valid coordinates and a location rationale, or keep the post in the inbox.')
  return {title:p.type+' · '+p.author+' · '+(p.text||p.kind).slice(0,100),time:p.time,source:p.link,origin:p.type+' · '+p.author,lat:+a,lon:+b,layer:'Social',review:'Unreviewed',note:['Publication time only. Capture time unknown.',p.kind+' collected '+p.collected,'Analyst location rationale · '+why,'Original ('+p.language+') · '+p.text,p.english?'Unverified English ('+p.engine+') · '+p.english:''].filter(Boolean).join('\n')}
 }
 return {request,parse,merge,event,url}
})()
if(typeof module!=='undefined')module.exports=Social9
