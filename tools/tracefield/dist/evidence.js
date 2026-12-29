'use strict'
const Evidence=(()=>{
 const norm=s=>String(s??'').normalize('NFKC').toLowerCase().trim().replace(/\s+/g,' ')
 const words=s=>norm(s).replace(/https?:\/\/\S+/gu,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
 const cmp=(a,b)=>a<b?-1:a>b?1:0
 function canonical(s){
  try{
   const u=new URL(s)
   if(!/^https?:$/.test(u.protocol))return ''
   u.hash=''
   for(const k of [...u.searchParams.keys()])if(/^utm_|^fbclid$|^gclid$/i.test(k))u.searchParams.delete(k)
   return u.href
  }catch{return ''}
 }
 function graph(rows){
  const parent=rows.map((_,i)=>i),index=new Map()
  function root(i){while(parent[i]!==i){parent[i]=parent[parent[i]];i=parent[i]}return i}
  function join(k,i){
   if(!index.has(k))index.set(k,[])
   const v=index.get(k)
   if(v.length){const x=root(i),y=root(v[0]);parent[Math.max(x,y)]=Math.min(x,y)}
   if(v.at(-1)!==i)v.push(i)
  }
  rows.forEach((r,i)=>{
   if(r.originalId?.trim())join('original:'+norm(r.originalId),i)
   if(r.origin?.trim())join('origin:'+norm(r.origin),i)
   if(r.source?.trim())join('source:'+(canonical(r.source)||norm(r.source)),i)
   if(r.link)join('source:'+(canonical(r.link)||r.link),i)
   for(const f of r.media||[])if(/^[a-f0-9]{64}$/i.test(f.sha256))join('hash:'+norm(f.sha256),i)
   const body=[r.text,r.title,r.note].filter(Boolean).join(' ')
   for(const url of body.match(/https?:\/\/[^\s<>"']+/gi)||[]){
    const key=canonical(url)
    if(key)join('source:'+key,i)
   }
   for(const t of [body,r.english]){
    const k=words(t)
    if(k.length>=24)join('wording:'+k,i)
   }
  })
  const ids=parent.map((_,i)=>root(i)),families=new Map()
  ids.forEach((id,i)=>{if(!families.has(id))families.set(id,[]);families.get(id).push(i)})
  return {ids,families,connections:[...index].filter(([,v])=>v.length>1).map(([k,v])=>({basis:k.slice(0,k.indexOf(':')),members:v}))}
 }
 const lexicon=[
  ['closed',/(?<!\p{L})(closed|cerrad[oa]|ferm[ée]e?|geschlossen|chius[oa]|fechad[oa])(?!\p{L})|закрыт[аоы]?|关闭|封闭|مغلق|閉鎖/u],
  ['open',/(?<!\p{L})(open|abiert[oa]|ouvert[e]?|geöffnet|apert[oa]|abert[oa])(?!\p{L})|открыт[аоы]?|开放|開放|مفتوح/u]
 ]
 function meaning(text,entity){
  if(entity){
   const name=words(entity),body=words(text)
   if(!name||!(/[一-鿿]/u.test(name)?body.includes(name):(' '+body+' ').includes(' '+name+' ')))return 'uncertain'
  }
  const t=words(text)
  if(/\b(will|tomorrow|yesterday|previously|might|could|may|scheduled|expected|if|unless|but|except|was|were|future|mañana|demain|morgen|domani|amanhã|not|never|isn t|won t|no longer)\b|并非|不是|不|明天|将|昨天|计划|预计|但|如果|曾经|尚未|завтра|будет|вчера|был|если|однако|сейчас не|откро|закро|غدا|غدًا|سوف|明日|予定|ません|昨日|閉鎖せず|[?？]/iu.test(t+' '+String(text||'')))return 'uncertain'
  if(/\b(and|while|whereas|however)\b|同时|但是|а также| но |[;；]/iu.test(t+' '+String(text||'')))return 'uncertain'
  if(/\b(not|no|non|ne|pas|nicht|não)\b|не |未|没有|ليس|غير|ない/u.test(t))return 'uncertain'
  const states=lexicon.filter(([,re])=>re.test(t))
  return states.length===1?states[0][0]:'uncertain'
 }
 function replay(rows,known=Infinity,valid=Infinity,entered=Infinity){
  const byLink=new Map()
  for(const p of rows){
   const stamp=Date.parse(p.collected)
   if(stamp>known||Date.parse(p.ingested||p.collected)>entered)continue
   if(valid!==Infinity&&(!p.effective&&!p.time||Date.parse(p.effective||p.time)>valid||p.until&&Date.parse(p.until)<=valid))continue
   const prev=byLink.get(p.link)
   if(!prev||stamp>prev.stamp)byLink.set(p.link,{stamp,versions:new Map()})
   const current=byLink.get(p.link)
   if(stamp===current.stamp){
    const key=JSON.stringify([p.text,p.author,p.type,p.kind,p.time,p.language,p.effective,p.until])
    const seen=current.versions.get(key)
    if(!seen||Date.parse(p.ingested)<Date.parse(seen.ingested))current.versions.set(key,p)
   }
  }
  return [...byLink.values()].flatMap(({versions})=>[...versions].sort(([a],[b])=>cmp(a,b)).map(([,r])=>({...r,collision:versions.size>1}))).sort((a,b)=>Date.parse(a.collected)-Date.parse(b.collected)||cmp(a.link,b.link))
 }
 return {graph,meaning,replay,words,canonical}
})()
if(typeof module!=='undefined')module.exports=Evidence
