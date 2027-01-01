'use strict'
const Marine=(()=>{
 function csv(raw){
  let rows=[],row=[],cell='',quoted=false
  for(let i=0;i<raw.length;i++){
   const c=raw[i]
   if(c==='"'){if(quoted&&raw[i+1]==='"'){cell+='"';i++}else quoted=!quoted}
   else if(!quoted&&c===','){row.push(cell);cell=''}
   else if(!quoted&&c==='\n'){row.push(cell.trim());if(row.some(Boolean))rows.push(row);row=[];cell=''}
   else cell+=c
   if(rows.length>50001||row.length>150)throw Error('Use fewer rows or columns.')
  }
  if(quoted)throw Error('Unclosed CSV quote')
  if(row.length||cell)rows.push([...row,cell.trim()])
  const keys=rows.shift()?.map(k=>k.trim())
  return rows.map(r=>Object.fromEntries(keys.map((k,i)=>[k,r[i]])))
 }
 function point(r){
  const m=r.MetaData||{},p=r.Message?.PositionReport||r.Message?.StandardClassBPositionReport||{}
  const id=String(r.MMSI??m.MMSI??p.UserID??'').trim()
  const lat=r.LAT??p.Latitude,lon=r.LON??p.Longitude
  let time=String(r.BaseDateTime??r.time??m.time_utc??'').trim().replace(' ','T').replace(/ \+0000 UTC.*$/,'Z')
  if(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?$/.test(time))time+='Z'
  if(!/^\d{9}$/.test(id)||!String(lat??'').trim()||!String(lon??'').trim()||!(Math.abs(+lat)<=90&&Math.abs(+lon)<=180)||!/(Z|[+-]\d\d:\d\d)$/.test(time)||!Number.isFinite(Date.parse(time)))throw Error('Invalid AIS observation')
  const n=(v,max)=>v!=null&&String(v).trim()!==''&&+v>=0&&+v<max?+v:null
  return {id,name:String(r.VesselName||m.ShipName||id).trim().slice(0,100),lat:+lat,lon:+lon,time:new Date(time).toISOString(),sog:n(r.SOG??p.Sog,102.3),cog:n(r.COG??p.Cog,360)}
 }
 function parse(rows){
  if(Array.isArray(rows)&&rows.length===2&&Array.isArray(rows[1])&&rows[0]?.FORMAT!=null){
   if(![false,0,'0','false'].includes(rows[0].ERROR)||String(rows[0].FORMAT)!=='1')throw Error('Request AISHub JSON with format=1 and check access.')
   if(rows[1].length>50000)throw Error('Maximum 50,000 positions.')
   rows=rows[1].map(r=>({MMSI:r?.MMSI,VesselName:r?.NAME,LAT:r?.LATITUDE,LON:r?.LONGITUDE,BaseDateTime:String(r?.TIME||'').replace(/ GMT$/,'Z'),SOG:r?.SOG,COG:r?.COG}))
  }
  if(!Array.isArray(rows)||rows.length>50000)throw Error('Use an array of up to 50,000 AIS positions.')
  const vessels=new Map(),seen=new Set()
  let skipped=0
  for(const r of rows){
   try{
    const p=point(r),key=[p.id,p.time,p.lat,p.lon].join('/')
    if(seen.has(key)){skipped++;continue}
    seen.add(key)
    if(!vessels.has(p.id))vessels.set(p.id,[])
    vessels.get(p.id).push(p)
   }catch{skipped++}
  }
  if(!vessels.size)throw Error('No usable AIS positions. Check MMSI, time and coordinates.')
  for(const track of vessels.values())track.sort((a,b)=>a.time.localeCompare(b.time))
  return {vessels,skipped}
 }
 const rad=Math.PI/180
 function track(points){
  let nm=0,gaps=0,conflicts=0,x=0
  return points.map((p,i)=>{
   const q=points[i-1]||p,dx=((p.lon-q.lon+540)%360)-180
   x+=dx
   const h=Math.sin((p.lat-q.lat)*rad/2)**2+Math.cos(p.lat*rad)*Math.cos(q.lat*rad)*Math.sin(dx*rad/2)**2
   const step=2*3440.065*Math.asin(Math.min(1,Math.sqrt(h))),dt=(Date.parse(p.time)-Date.parse(q.time))/3600000
   if(dt>1)gaps++
   if(i&&!dt)conflicts++
   nm+=step
   return {...p,x,nm,gaps,conflicts,elapsed:dt,knots:dt>0?step/dt:null}
  })
 }
 return {csv,point,parse,track}
})()
if(typeof module!=='undefined')module.exports=Marine
