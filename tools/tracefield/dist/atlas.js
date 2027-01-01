'use strict'
const Atlas=(()=>{
 const check=(ok,msg)=>{if(!ok)throw Error(msg)}
 function zone(events,center,radius,error,distance){
  check([radius,error].every(v=>Number.isFinite(v)&&v>=0&&v<=20100),'Check radius and uncertainty.')
  return events.map(r=>{
   const d=distance(center,r)
   return {r,d,state:d+error<=radius?'inside':d-error<=radius?'boundary':'outside'}
  }).sort((a,b)=>a.d-b.d)
 }
 function grid(d){
  const a=d.heights
  check(Array.isArray(a)&&a.length>=2&&a.length<=160&&a[0]?.length>=2&&a[0].length<=160&&a.every(row=>Array.isArray(row)&&row.length===a[0].length&&row.every(v=>Number.isFinite(v)&&v>=-12000&&v<=12000)),'Expected a rectangular 2–160 row and column height grid, in metres.')
  check(Number.isFinite(d.spacing)&&d.spacing>=1&&d.spacing<=10000,'Use 1–10,000 metres between samples.')
  return d
 }
 function sight(d,start,finish,h1,h2){
  const a=grid(d).heights,[x,y]=start,[u,v]=finish
  check([x,u].every(i=>Number.isInteger(i)&&i>=0&&i<a[0].length)&&[y,v].every(i=>Number.isInteger(i)&&i>=0&&i<a.length)&&[h1,h2].every(n=>Number.isFinite(n)&&n>=0),'Check grid indexes and heights.')
  const length=d.spacing*Math.hypot(x-u,y-v),n=Math.ceil(Math.hypot(x-u,y-v)*3)
  check(length>0&&length<=200000,'Choose two distinct cells within 200 km.')
  const profile=[]
  for(let i=0;i<=n;i++){
   const t=i/n,X=x+t*(u-x),Y=y+t*(v-y),l=Math.floor(X),m=Math.floor(Y),r=Math.min(l+1,a[0].length-1),b=Math.min(m+1,a.length-1)
   const interp=j=>a[j][l]*(1-X+l)+a[j][r]*(X-l)
   const surface=interp(m)*(1-Y+m)+interp(b)*(Y-m)+t*(1-t)*length**2/12742000
   const ray=(a[y][x]+h1)*(1-t)+(a[v][u]+h2)*t
   profile.push({X,Y,surface,ray,clearance:ray-surface})
  }
  return {length,profile,clearance:Math.min(...profile.slice(1,-1).map(p=>p.clearance))}
 }
 function sample(){
  return {spacing:50,heights:Array.from({length:25},(_,y)=>Array.from({length:31},(_,x)=>Math.round(65+160*Math.exp(-((x-14)**2/16+(y-11)**2/180))+30*Math.sin(y*.3+x*.2))))}
 }
 function candidate(list){
  const top=list.filter(h=>!h.g.zero&&Number.isFinite(h.diff.order)).slice().sort((a,b)=>a.diff.order-b.diff.order).slice(0,3)
  if(top.length<3)return null
  const weights=top.map(h=>1/(.01+h.diff.order)),costs=top.map(a=>top.reduce((s,b,i)=>s+weights[i]*Math.hypot(a.g.lat-b.g.lat,Math.min(Math.abs(a.g.lon-b.g.lon),360-Math.abs(a.g.lon-b.g.lon))*Math.cos((a.g.lat+b.g.lat)*Math.PI/360)),0))
  return top[costs.indexOf(Math.min(...costs))]
 }
 function register(a,b){
  const {north:n,south:s,east:e,west:w}=a
  for(const v of [a,b])check([v.north,v.south,v.east,v.west].every(Number.isFinite)&&v.north>v.south&&v.east>v.west&&v.north<=90&&v.south>=-90&&v.west>=-180&&v.east<=180,'Check north, south, west and east. Split antimeridian crossings first.')
  const l=Math.max(w,b.west),r=Math.min(e,b.east),t=Math.min(n,b.north),bottom=Math.max(s,b.south)
  check(l<r&&bottom<t,'No geographic overlap.')
  const crop=v=>[(l-v.west)/(v.east-v.west),(v.north-t)/(v.north-v.south),(r-l)/(v.east-v.west),(t-bottom)/(v.north-v.south)]
  return {first:crop(a),second:crop(b),bounds:[l,bottom,r,t]}
 }
 function audio(data,rate){
  const step=Math.max(1,Math.floor(rate*.05)),bins=[]
  let peak=0,clipped=0,total=0
  for(let i=0;i<data.length;i+=step){
   let sum=0,max=0
   for(let j=i;j<Math.min(data.length,i+step);j++){
    const amp=Math.abs(data[j]);max=Math.max(max,amp);sum+=amp**2
    if(amp>=.999)clipped++
   }
   peak=Math.max(peak,max);total+=sum
   bins.push({t:i/rate,peak:max,rms:Math.sqrt(sum/Math.min(step,data.length-i))})
  }
  return {peak,clipped,rms:Math.sqrt(total/data.length),bins,jumps:bins.filter((b,i)=>i&&Math.abs(b.rms-bins[i-1].rms)>.18).map(b=>b.t)}
 }
 function scene(a,b){
  let sum=0
  for(let i=0;i<a.length;i+=4)sum+=Math.abs(a[i]-b[i])+Math.abs(a[i+1]-b[i+1])+Math.abs(a[i+2]-b[i+2])
  return sum/(a.length*.75)
 }
 const lexicon={open:'abierto abierta ouverts ouvert ouverte aberto aberta',closed:'cerrado cerrada cierre fermeture fermé fermée fechado fechada',suspended:'suspendido suspendida suspendu suspendue suspenso suspensa',resumed:'reanudado reanudada repris reprise retomado retomada',before:'antes avant',after:'después après depois',harbor:'puerto port porto',quay:'muelle quai cais',ferry:'transbordador traversier balsa',not:'no pas não never nunca jamais'}
 function canonical(text){
  let s=text.toLowerCase().match(/[\p{L}\d]+/gu)||[]
  return s.map(t=>Object.keys(lexicon).find(k=>lexicon[k].split(' ').includes(t))||t).join(' ')
 }
 function evidence(text,r){
  const words=canonical(text).split(' '),other=canonical(r.title+' '+r.note).split(' ')
  const hits=[]
  for(const [a,b] of [['open','closed'],['suspended','resumed'],['before','after']])if(words.includes(a)&&other.includes(b)||words.includes(b)&&other.includes(a))hits.push('Check translated terms · '+a+' / '+b)
  if(words.includes('not')!==other.includes('not'))hits.push('Check negation and context in the original language.')
  return hits
 }
 function verify(report,digest){
  check(digest&&report.asset_sha256===digest,'Report and asset hashes differ.')
  return String(report.c2pa||'Unresolved').slice(0,512)
 }
 return {zone,sight,grid,sample,candidate,register,audio,scene,canonical,evidence,verify}
})()
if(typeof module!=='undefined')module.exports=Atlas
