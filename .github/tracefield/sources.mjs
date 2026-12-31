// SPDX-License-Identifier: Apache-2.0
// Fixed destinations only. Public snapshots never include credentials or raw social posts.
const minute=60000, day=86400000
function check(ok){if(!ok)throw Error('schema')}
function list(x){check(Array.isArray(x));return x}
function text(v){check(typeof v==='string'&&v.trim());return v.replace(/[\x00-\x1f]/g,' ').slice(0,120)}
const age=(time,now,max)=>{if(!Number.isFinite(time)||now-time>max||time>now+5*minute)throw Error('outdated')}
const result=(total,sample,signal='')=>({total,sample,signal})
const filings={UNH:731766,T:732717,MSFT:789019,COIN:1679788,EFX:33185,MGM:789570}
function identifier(id){check(typeof id==='string'&&id.trim()&&id.length<=512);return id}
function multi(r,events){
 const unique=new Map()
 for(const e of events){
  const old=unique.get(e.id)
  if(old?.stamp===e.stamp)check(JSON.stringify(old)===JSON.stringify(e))
  if(!old||old.stamp<e.stamp)unique.set(e.id,e)
 }
 return {...result(r.length,r.slice(0,8).map(x=>x.label)),events:[...unique.values()].sort((a,b)=>a.id.localeCompare(b.id))}
}
export function sources(now,env={}){
 const dayUTC=new Date(now-2*day).toISOString().slice(0,10)
 const feeds=[
 ['quake','USGS · M2.5+ past day',15,'https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson',d=>{
  age(d.metadata?.generated,now,2*3600000)
  const r=list(d.features).map(x=>{
   const p=x.properties
   check(Number.isFinite(p.mag)&&Number.isFinite(p.time)&&p.time<=now+5*minute)
   return {id:identifier(x.id),stamp:p.time,label:'M'+p.mag+' · '+text(p.place),mag:p.mag,until:p.time+day}
  }).filter(x=>x.until>now).sort((a,b)=>b.mag-a.mag||a.id.localeCompare(b.id))
  return multi(r,r.filter(x=>x.mag>=6))
 }],
 ['events','NASA EONET · open events',60,'https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=100',d=>result(list(d.events).length,d.events.slice(0,8).map(x=>text(x.title)))],
 ['weather','NWS · Daytona Beach alerts',15,'https://api.weather.gov/alerts/active?point=29.18,-81.06',d=>{
  const replaced=new Set(),rows=[]
  if(d.updated)age(Date.parse(d.updated),now,2*3600000)
  for(const x of list(d.features)){
   const p=x.properties
   if(p.status!=='Actual') {check(['Test','Exercise','System','Draft'].includes(p.status));continue}
   const id=identifier(p.id||x.id),stamp=Date.parse(p.sent)
   check(Number.isFinite(stamp)&&stamp<=now+5*minute)
   if(['Update','Cancel'].includes(p.messageType))
    for(const ref of list(p.references||[])) replaced.add(identifier(ref.identifier||ref.id))
   if(p.messageType==='Cancel'){replaced.add(id);continue}
   const until=Math.min(Date.parse(p.expires),p.ends?Date.parse(p.ends):Infinity)
   const effective=Date.parse(p.effective||p.sent)
   check(Number.isFinite(until)&&Number.isFinite(effective))
   if(until<=now||effective>now)continue
   rows.push({id,stamp,until,severity:p.severity,label:text(p.headline||p.event)})
  }
  const r=rows.filter(x=>!replaced.has(x.id)).sort((a,b)=>a.id.localeCompare(b.id))
  return multi(r,r.filter(x=>['Extreme','Severe'].includes(x.severity)))
 }],
 ['air','adsb.lol · Daytona 25 NM',15,'https://api.adsb.lol/v2/lat/29.18/lon/-81.06/dist/25',d=>{
  age(d.now<1e11?d.now*1000:d.now,now,300000)
  const r=list(d.ac).filter(x=>Number.isFinite(x.lat)&&Math.abs(x.lat)<=90&&Number.isFinite(x.lon)&&Math.abs(x.lon)<=180&&x.seen_pos>=0&&x.seen_pos<=120&&Number.isFinite(x.seen_pos))
  return result(r.length,['Reported aircraft positions · '+new Date(d.now<1e11?d.now*1000:d.now).toISOString(),'© adsb.lol contributors · ODbL 1.0'])
 },env.TRACE_ADSB_KEY?{'x-api-key':env.TRACE_ADSB_KEY}:{}],
 ['orbit','CelesTrak · stations',180,'https://celestrak.org/NORAD/elements/gp.php?GROUP=stations&FORMAT=json',d=>{
  const r=list(d).filter(x=>Number.isFinite(+x.NORAD_CAT_ID)&&x.EPOCH&&+x.MEAN_MOTION>0);check(r.length)
  const epochs=r.map(x=>Date.parse(x.EPOCH.replace(/Z?$/,'Z')));age(Math.max(...epochs),now,14*day)
  return result(r.length,r.slice(0,5).map(x=>text(x.OBJECT_NAME)+' · '+text(x.EPOCH)))
 }],
 ['imagery','NASA GIBS · dated VIIRS tile',360,'https://gibs.earthdata.nasa.gov/wmts/epsg4326/best/VIIRS_NOAA20_CorrectedReflectance_TrueColor/default/'+dayUTC+'/250m/7/27/43.jpeg',async bytes=>{
  check(bytes.length>100&&bytes[0]===255&&bytes[1]===216&&bytes.at(-1)===217)
  const sha=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('')
  return result(1,[dayUTC+' · '+bytes.length+' bytes','SHA-256 '+sha])
 }],
 ['bluesky','Bluesky · bsky.app',30,'https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor=bsky.app&limit=25&filter=posts_no_replies',d=>result(list(d.feed).length,d.feed.slice(0,5).map(x=>'Post · '+text(x.post.indexedAt)))],
 ['mastodon','Mastodon · #weather',30,'https://mastodon.social/api/v1/timelines/tag/weather?limit=20',d=>result(list(d).length,d.slice(0,5).map(x=>'Post · '+text(x.created_at)))],
 ...['gptbot','searchbot'].map(id=>[id,'OpenAI · '+(id==='gptbot'?'GPTBot':'OAI-SearchBot')+' ranges',720,'https://openai.com/'+id+'.json',d=>{
  const r=list(d.prefixes);check(r.length&&r.every(x=>x.ipv4Prefix||x.ipv6Prefix))
  return result(r.length,['Prefix list · '+text(d.creationTime)])
 }]),
 ...Object.entries(filings).map(([ticker,cik])=>['sec'+ticker,'SEC · '+ticker+' filings',180,'https://data.sec.gov/submissions/CIK'+String(cik).padStart(10,'0')+'.json',d=>{
  check(+d.cik===cik)
  const r=d.filings.recent,items=list(r.form).flatMap((f,i)=>/^(8-K|10-K)(\/A)?$/.test(f)?[text(r.filingDate[i])+' · '+f+' · '+text(r.accessionNumber[i])]:[])
  return {...result(items.length,items.slice(0,5)),filings:items}
 },secIdentity(env.TRACE_SEC_CONTACT)])]
 // Optional FinancialData.Net daily closes. Keep authentication out of feed metadata.
 if(env.TRACE_FDN_KEY && env.TRACE_FDN_PUBLIC==='true'){
  for(const ticker of Object.keys(filings)){
   feeds.push(['fdn'+ticker,'FinancialData.Net · '+ticker+' daily close',1440,
    'https://financialdata.net/api/v1/stock-prices?identifier='+ticker,d=>{
     const rows=list(d)
     check(rows.length>=2 && rows.length<=300)
     const dates=new Set()
     for(const row of rows){
      check(row?.trading_symbol===ticker && typeof row.date==='string' && /^\d{4}-\d\d-\d\d$/.test(row.date))
      const stamp=Date.parse(row.date)
      check(Number.isFinite(stamp)&&new Date(stamp).toISOString().slice(0,10)===row.date&&stamp<=now&&!dates.has(row.date))
      check(Number.isFinite(row.close)&&row.close>0)
      dates.add(row.date)
     }
     const [latest,prior]=rows.sort((a,b)=>b.date.localeCompare(a.date))
     age(Date.parse(latest.date),now,7*day)
     const pct=100*(latest.close/prior.close-1)
     check(Number.isFinite(pct))
     return result(rows.length,[ticker+' · '+latest.date+' · USD '+latest.close.toFixed(2),
      pct.toFixed(2)+'% vs '+prior.date+' (unadjusted)'])
    }])
  }
 }
 if(env.TRACE_YOUTUBE_KEY)feeds.push(['youtube','YouTube · NASA live search',360,'https://www.googleapis.com/youtube/v3/search?type=video&eventType=live&part=snippet&maxResults=10&q=NASA',d=>result(list(d.items).length,d.items.map(x=>{check(/^[A-Za-z0-9_-]{11}$/.test(x.id.videoId));return x.id.videoId})),{'X-Goog-Api-Key':env.TRACE_YOUTUBE_KEY}])
 return feeds.map(([id,name,minutes,url,parse,headers={}])=>{
  const feed={id,name,minutes,url,parse,headers}
  if(id.startsWith('fdn'))feed.requestURL=()=>url+'&key='+encodeURIComponent(env.TRACE_FDN_KEY)
  return feed
 })
}
export async function readFeed(feed,fetcher=fetch){
 const r=await fetcher(feed.requestURL?.()??feed.url,{redirect:'error',signal:AbortSignal.timeout(12000),headers:{'User-Agent':'TraceField Research/4.0 (+https://github.com/Scoston/AI-DFIR)','Accept':feed.id==='imagery'?'image/jpeg':'application/json',...feed.headers}})
 if(!r.ok){
  const e=Error('HTTP '+r.status),wait=r.headers.get('retry-after')
  e.retry=wait?Math.max(0,Number.isFinite(+wait)?+wait*1000:Date.parse(wait)-Date.now())||0:0
  await r.body?.cancel();throw e
 }
 const buf=new Uint8Array(await r.arrayBuffer())
 check(buf.length&&buf.length<5e6)
 return await feed.parse(feed.id==='imagery'?buf:JSON.parse(new TextDecoder().decode(buf)))
}

function secIdentity(contact){
 if(!contact)return {}
 if(!/^[a-zA-Z0-9._+-]{1,64}@[a-zA-Z0-9.-]{1,190}\.[a-zA-Z]{2,24}$/.test(contact))throw Error('Invalid SEC contact configuration')
 return {'User-Agent':'TraceField Research/6.0 '+contact}
}
