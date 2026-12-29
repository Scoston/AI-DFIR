'use strict'
const Watch=(()=>{
 const names=/\b(ARTEX|GPTBot|OAI-SearchBot|ChatGPT-User|ClaudeBot|Claude-SearchBot|Claude-User|PerplexityBot|Bytespider|Amazonbot|Googlebot|Shodan|Censys(?:Inspect)?|ZoomEye|Fofa|GreyNoise)\b/i
 const date=s=>/^\d{4}-\d\d-\d\d$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s
 function prices(raw){
  const out=new Map()
  for(const line of raw.trim().split(/\r?\n/)){
   if(/^ticker,date,close$/i.test(line))continue
   const [symbol,d,v,...extra]=line.trim().split(',')
   if(extra.length||!date(d)||!/^\d{1,8}(\.\d{1,6})?$/.test(v)||+v<=0||!/^[A-Z.]{1,10}$/.test(symbol))throw Error('Expected TICKER,YYYY-MM-DD,positive USD close.')
   if(!out.has(symbol))out.set(symbol,new Map())
   if(out.get(symbol).has(d))throw Error('Duplicate ticker and date.')
   out.get(symbol).set(d,+v)
  }
  if(!out.size)throw Error('No prices.')
  return out
 }
 function change(map,anchor){
  if(!date(anchor)||!map)return null
  const days=[...map.keys()].sort().filter(d=>d>=anchor)
  if(days.length<2||Date.parse(days[0])-Date.parse(anchor)>7*86400000)return null
  return [days[0],map.get(days[0]),days.at(-1),map.get(days.at(-1))]
 }
 function prefixCheck(list){
  const ip=s=>{
   const parts=String(s).split('.')
   if(parts.length!==4||parts.some(x=>! /^(0|[1-9]\d{0,2})$/.test(x)||+x>255))return null
   return parts.reduce((n,x)=>n*256+Number(x),0)
  }
  const blocks=new Map()
  if(!Array.isArray(list?.prefixes)||list.prefixes.length>10000)throw Error('Invalid prefix file')
  for(const {ipv4Prefix:v} of list.prefixes){
   if(!v)continue
   const [addr,n,...rest]=v.split('/'),a=ip(addr)
   if(rest.length||a===null||!/^\d{1,2}$/.test(n)||+n<1||+n>32)throw Error('Bad IPv4 prefix')
   const scale=2**(32-n)
   if(!blocks.has(scale))blocks.set(scale,new Set())
   blocks.get(scale).add(Math.floor(a/scale))
  }
  if(!blocks.size)throw Error('No IPv4 ranges')
  return s=>{
   const a=ip(s)
   if(a===null)return 'Unverified'
   for(const [scale,set] of blocks)if(set.has(Math.floor(a/scale)))return 'Range match'
   return 'Outside supplied ranges'
  }
 }
 function review(rows,check,operator){
  if(!Array.isArray(rows)||!rows.length||rows.length>25000)throw Error('Expected 1–25,000 request records.')
  const groups=new Map()
  for(const r of rows){
   if(typeof r.source!=='string'||!r.source.trim()||r.source.length>140||typeof r.time!=='string'||!/(Z|[+-]\d\d:\d\d)$/.test(r.time)||!Number.isFinite(Date.parse(r.time))||!Number.isInteger(r.status)||r.status<100||r.status>599)throw Error('Expected source, timezone-qualified time and numeric HTTP status.')
   const claim=String(r.agent||'').match(names)?.[0]||'Unclassified'
   const key=r.source
   if(!groups.has(key))groups.set(key,{source:r.source,claims:new Set(),checks:new Set(),count:0,denied:0,limited:0,paths:new Set(),times:[],labels:new Set(),alerts:new Set()})
   const g=groups.get(key)
   g.claims.add(claim)
   if(check&&claim.toLowerCase()===operator.toLowerCase())g.checks.add(operator+' · '+check(r.clientIp))
   g.count++;g.denied+=Number([401,403].includes(r.status));g.limited+=Number(r.status===429)
   g.paths.add(String(r.path||'').split(/[?#]/)[0]);g.times.push(Date.parse(r.time))
   if(typeof r.provider==='string'&&r.provider.trim())g.labels.add(r.provider.slice(0,70))
   if(typeof r.alert==='string'&&r.alert.trim())g.alerts.add(r.alert.slice(0,90))
  }
  return [...groups.values()].map(g=>{
   const t=g.times.sort((a,b)=>a-b)
   let peak=0,start=0
   for(let i=0;i<t.length;i++){while(t[i]-t[start]>=60000)start++;peak=Math.max(peak,i-start+1)}
   return {source:g.source,claim:[...g.claims].join(' / '),verification:[...g.checks],labels:[...g.labels],alerts:[...g.alerts],count:g.count,paths:g.paths.size,denied:g.denied,limited:g.limited,peak,first:new Date(t[0]).toISOString(),last:new Date(t.at(-1)).toISOString(),priority:!!(g.alerts.size||g.denied>=5||g.limited>=3||peak>=60)}
  }).sort((a,b)=>Number(b.priority)-Number(a.priority)||b.count-a.count)
 }
 return {review,prices,change,prefixCheck}
})()
if(typeof module!=='undefined')module.exports=Watch
