'use strict'
const Observations=(()=>{
 const clean=p=>{
  if(!p||!['Telegram','Bluesky','Mastodon','X','Training','YouTube','Facebook','Instagram','TikTok','Other'].includes(p.type)||
   !['Video','Post','Image','Live listing'].includes(p.kind)||!['author','text','link','time','collected'].every(k=>typeof p[k]==='string'&&p[k].length<=20000)||
   !p.author.trim()||![p.time,p.collected].every(s=>/T.*(Z|[+-]\d\d:\d\d)$/.test(s)&&Number.isFinite(Date.parse(s))))throw Error('Invalid post fields or timestamp. See setup guide.')
  const link=new URL(p.link)
  if(link.protocol!=='https:'||link.username||link.password)throw Error('Expected HTTPS source link.')
  const dates={}
  for(const k of ['effective','until','ingested'])if(p[k]){
   if(typeof p[k]!=='string'||!/(Z|[+-]\d\d:\d\d)$/.test(p[k])||!Number.isFinite(Date.parse(p[k])))throw Error('Invalid observation interval')
   dates[k]=new Date(p[k]).toISOString()
  }
  return {...dates,type:p.type,kind:p.kind,link:link.href,author:p.author,time:new Date(p.time).toISOString(),collected:new Date(p.collected).toISOString(),text:p.text,language:/^[a-z]{2,3}$/.test(p.language)?p.language:'und'}
 }
 const version=p=>JSON.stringify([p.type,p.author,p.time,p.kind,p.text,p.language])
 const match=(p,q)=>q.trim().length>0&&p.text.toLowerCase().includes(q.trim().toLowerCase())
 function review(items,term){
  const group=new Map(),accounts=new Set(),urls=new Set()
  let hits=0,edits=0,video=0
  for(const p of items){
   accounts.add(p.type+' · '+p.author);urls.add(p.link)
   hits+=Number(match(p,term));edits+=p.history?.length||0;video+=Number(p.kind==='Video')
   const key=p.text.normalize('NFKC').toLowerCase().replace(/https?:\/\/\S+/g,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
   if(key.length<24)continue
   if(!group.has(key))group.set(key,[])
   group.get(key).push(p)
  }
  const clusters=[...group.values()].filter(g=>g.length>1)
  return {items:items.length,accounts:accounts.size,links:urls.size,hits,edits,video,clusters}
 }
 async function sha(s){
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))),n=>n.toString(16).padStart(2,'0')).join('')
 }
 async function append(previous,post){
  const data=clean(post)
  return {previous,data,hash:await sha(JSON.stringify([previous,data]))}
 }
 async function verify(lines,anchor){
  let head='';const posts=[]
  if(!lines.length||lines.length>10000)throw Error('Use 1–10,000 observations per log.')
  for(const r of lines){
   if(r.previous!==head||await sha(JSON.stringify([head,r.data]))!==r.hash)throw Error('Chain mismatch at row '+(posts.length+1))
   posts.push(clean(r.data));head=r.hash
  }
  if(anchor&&head!==anchor)throw Error('Final digest differs from independent reference.')
  return {posts,head}
 }
 function tile(lat,lon,date,z,viirs=false){
  if(!Number.isFinite(lat)||!Number.isFinite(lon)||Math.abs(lat)>90||Math.abs(lon)>180||![5,6,7,8].includes(z)||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date||date<'2000-02-24'||Date.parse(date)>Date.now())throw Error('Check coordinates, zoom and dates.')
  const span=288/2**z,row=Math.floor(Math.min(179.999999,90-lat)/span),col=Math.floor(Math.min(359.999999,180+lon)/span)
  const w=col*span-180,n=90-row*span
  return {bounds:[w,n-span,w+span,n],url:'https://gibs.earthdata.nasa.gov/wmts/epsg4326/best/'+(viirs?'VIIRS_NOAA20':'MODIS_Terra')+'_CorrectedReflectance_TrueColor/default/'+date+'/250m/'+z+'/'+row+'/'+col+'.jpeg'}
 }
 return {clean,version,review,match,append,verify,tile}
})()
if(typeof module!=='undefined')module.exports=Observations
