'use strict'
const Media7=(()=>{
 const check=(ok,msg)=>{if(!ok)throw Error(msg)}
 function gps(m={}){
  function coord(d,h,axis,limit){
   check(Array.isArray(d)&&d.length===3&&d.every(Number.isFinite)&&axis.includes(h)&&d[0]>=0&&d.slice(1).every(v=>v>=0&&v<60),'Missing or invalid GPS fields')
   const v=d[0]+d[1]/60+d[2]/3600
   check(v<=limit,'GPS out of range')
   return axis[0]===h?v:-v
  }
  try{
   const lat=coord(m.GPSLatitude,m.GPSLatitudeRef,['N','S'],90)
   const lon=coord(m.GPSLongitude,m.GPSLongitudeRef,['E','W'],180)
   const error=m.GPSHPositioningError
   return {lat,lon,error:Number.isFinite(error)&&error>=0?error:null,zero:lat===0&&lon===0}
  }catch{return null}
 }
 function clock(m={}){
  const d=m.GPSDateStamp,t=m.GPSTimeStamp
  if(!/^\d{4}:\d\d:\d\d$/.test(d)||!Array.isArray(t)||t.length!==3||!t.every((v,i)=>Number.isFinite(v)&&v>=0&&v<(i?60:24)))return ''
  const day=d.replaceAll(':','-'),ms=Date.parse(day)
  if(!Number.isFinite(ms)||new Date(ms).toISOString().slice(0,10)!==day)return ''
  return new Date(ms+Math.round((3600*t[0]+60*t[1]+t[2])*1000)).toISOString()
 }
 function point(a,b){
  check([a,b].every(v=>typeof v==='string'&&/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(v.trim()))&&Math.abs(+a)<=90&&Math.abs(+b)<=180,'Enter decimal coordinates in range.')
  return {lat:+a,lon:+b}
 }
 function bearing(a,b){
  const rad=Math.PI/180,p=a.lat*rad,q=b.lat*rad,d=(b.lon-a.lon)*rad
  const x=Math.cos(p)*Math.sin(q)-Math.sin(p)*Math.cos(q)*Math.cos(d),y=Math.sin(d)*Math.cos(q)
  return Math.hypot(x,y)<1e-10?null:(Math.atan2(y,x)/rad+360)%360
 }
 function signature(rgb){
  const bits=[],tone=[]
  for(let i=0;i<72;i++)tone.push(.299*rgb[4*i]+.587*rgb[4*i+1]+.114*rgb[4*i+2])
  for(let i=0;i<72;i++)if(i%9!==8)bits.push(tone[i]>tone[i+1])
  return {bits,tone}
 }
 function difference(a,b){
  const count=a.bits.reduce((s,v,i)=>s+Number(v!==b.bits[i]),0)
  const gray=a.tone.reduce((s,v,i)=>s+Math.abs(v-b.tone[i]),0)/72
  return {count,gray,order:count/64+gray/255}
 }
 function time(s){
  const t=s.trim().replace(',','.').split(':').map(Number)
  check(t.length>=2&&t.length<=3&&t.every(Number.isFinite)&&t.at(-1)<60&&t.at(-2)<60,'Invalid cue time')
  return t.reduce((v,n)=>60*v+n,0)
 }
 function parse(s,duration=Infinity,digest){
  check(typeof s==='string'&&s.length<=2e6,'Transcript must be under 2 million characters.')
  s=s.trim()
  let cues=[]
  if(/^[\[{]/.test(s)){
   let data=JSON.parse(s)
   if(data?.mediaSha256!==undefined)check(digest&&data.mediaSha256===digest,'Transcript refers to a different video digest.')
   cues=Array.isArray(data)?data:data.segments
  }else{
   for(const block of s.replace(/\r/g,'').split(/\n[ \t]*\n/)){
    const m=block.match(/^(\d{1,3}:\d{2}(?::\d{2})?[.,]\d{1,3})\s+-->\s+(\d{1,3}:\d{2}(?::\d{2})?[.,]\d{1,3})[^\n]*\n([\s\S]*)/m)
    if(m)cues.push({start:time(m[1]),end:time(m[2]),text:m[3]})
    else check(!block.includes('-->'),'Malformed subtitle timestamp')
   }
  }
  check(Array.isArray(cues)&&cues.length&&cues.length<=3000,'Choose SRT, VTT or Whisper segments JSON with 1–3,000 cues.')
  return cues.map(({start,end,text})=>{
   check(Number.isFinite(start)&&Number.isFinite(end)&&start>=0&&start<end&&start<duration&&end<=duration+.25&&typeof text==='string'&&text.trim()&&text.length<=3000,'Check cue text and times against the video duration.')
   return {start,end,text:text.trim()}
  }).sort((a,b)=>a.start-b.start)
 }
 function flags(quote,event){
  const other=event.title+' '+event.note
  const terms=s=>new Set(s.toLowerCase().match(/[\p{L}\d]+/gu)||[])
  const a=terms(quote),b=terms(other)
  const pairs=[['open','closed'],['open','closure'],['reopened','closed'],['active','inactive'],['arrived','departed'],['suspended','resumed'],['before','after']]
  const hints=pairs.filter(([x,y])=>a.has(x)&&b.has(y)||b.has(x)&&a.has(y)).map(p=>'Compare wording · '+p.join(' / '))
  const nums=s=>[...s].filter(v=>/^\d+$/.test(v))
  if(nums(a).length&&nums(b).length&&nums(a).some(v=>!b.has(v)))hints.push('Different number tokens. Check units, dates and subject.')
  return hints
 }
 function link({digest,start,end,quote,decision,reason,event}){
  check(/^[a-f0-9]{64}$/.test(digest)&&Number.isFinite(start)&&Number.isFinite(end)&&start>=0&&end>start&&quote.trim()&&reason.trim(),'Check clip range, statement and reason.')
  check(['Consistent with','In tension with','Unresolved against'].includes(decision),'Choose a review disposition.')
  const basis=JSON.stringify({statement:quote.trim(),reason:reason.trim()})
  check(basis.length<=500,'Shorten the statement and reason to fit the 500-character case evidence field.')
  return {id:crypto.randomUUID(),from:{type:'Document',id:'vid_'+digest,label:'Video '+digest.slice(0,12),alias:digest},to:{type:'Event',id:event.uid},verb:decision,state:'Proposed',basis,locator:'Video '+start.toFixed(3)+'–'+end.toFixed(3)+' s · SHA-256 '+digest}
 }
 return {gps,clock,point,bearing,signature,difference,parse,flags,link}
})()
if(typeof module!=='undefined')module.exports=Media7
