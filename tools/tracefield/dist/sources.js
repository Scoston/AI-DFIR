'use strict'
const sourcesEvidence=typeof module!=="undefined"?require("./evidence.js"):Evidence
const Sources11=(()=>{
 const O=typeof module==='undefined'?Observations:require('./observations.js')
 function telegram(data,handle,now=new Date().toISOString()){
  const h=handle.trim().replace(/^@/,'')
  if(!/^[a-zA-Z][a-zA-Z0-9_]{3,31}$/.test(h)||data.type!=='public_channel'||!Array.isArray(data.messages))throw Error('Select a public channel JSON export and enter its public handle.')
  return data.messages.filter(m=>m.type==='message'&&Number.isSafeInteger(m.id)&&m.id>0).map(m=>{
   const text=Array.isArray(m.text)?m.text.map(x=>typeof x==='string'?x:x.text||'').join(''):m.text
   return O.clean({type:'Telegram',kind:m.media_type==='video_file'?'Video':m.photo?'Image':'Post',link:'https://t.me/'+h+'/'+m.id,author:h,time:new Date(Number(m.date_unixtime)*1000).toISOString(),collected:now,text:String(text||''),language:'und'})
  })
 }
 function reports(data){
  const rows=data.type==='bundle'?data.objects?.filter(o=>o.type==='report').map(o=>({id:o.id,provider:o.created_by_ref||'STIX report',published:o.published,title:o.name,summary:o.description||''})):data.reports
  if(!Array.isArray(rows)||!rows.length||rows.length>3000)throw Error('Use a STIX 2 bundle with reports or 1–3,000 provider summaries.')
  return rows.map(({id,provider,published,title,summary})=>{
   if(![id,provider,published,title,summary].every(v=>typeof v==='string'&&v.length<=16000)||!id||!title||!provider||!Number.isFinite(Date.parse(published)))throw Error('Check report fields and publication dates.')
   return {id,provider,published:new Date(published).toISOString(),title,summary}
  })
 }
 function find(rows,q){
  const terms=q.toLowerCase().trim().split(/\s+/).slice(0,12)
  return rows.filter(p=>{const text=Object.values(p).join(' ').toLowerCase();return terms.every(t=>text.includes(t))})
 }
 function review(posts){
  const list=posts
  const groups=new Map(),direct=new Map()
  for(const p of list){
   for(const u of p.text.match(/https?:\/\/[^\s<>"']+/gi)||[]){
    try{
     const url=new URL(u);url.hash=''
     for(const k of [...url.searchParams.keys()])if(/^utm_|^fbclid$|^gclid$/i.test(k))url.searchParams.delete(k)
     const key=url.href
     if(!direct.has(key))direct.set(key,new Set())
     direct.get(key).add(p)
    }catch{}
   }
   const t=(p.english||(!p.language||p.language==='en'?p.text:'')).toLowerCase().replace(/https?:\/\/\S+/g,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
   if(t.length>=24){if(!groups.has(t))groups.set(t,[]);groups.get(t).push(p)}
  }
  const shared=[...direct.values()].filter(v=>v.size>1).map(s=>[...s])
  const parallel=[...groups.values()].filter(g=>new Set(g.map(x=>x.language)).size>1)
  return {shared,parallel,graph:sourcesEvidence.graph(list)}
 }
 function redact(s){
  return s.replace(/https?:\/\/\S+/gi,'[link]').replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/gi,'[email]').replace(/@[\w.]+/g,'[handle]').replace(/\+?\d[\d .()-]{6,}\d/g,'[number]')
 }
 function asOf(items,cutoff){
  return items.flatMap(p=>{
   const v=[...(p.history||[]),p].filter(v=>Date.parse(v.collected)<=cutoff).at(-1)
   if(!v)return []
   return [v===p?p:{...v,link:p.link,type:p.type}]
  }).sort((a,b)=>Date.parse(a.collected)-Date.parse(b.collected))
 }
 return {telegram,reports,find,review,redact,asOf}
})()
if(typeof module!=='undefined')module.exports=Sources11
