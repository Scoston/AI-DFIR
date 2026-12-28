import {twoline2satrec} from '../node_modules/satellite.js/dist/io.js';import {propagate,gstime} from '../node_modules/satellite.js/dist/propagation.js';import {eciToGeodetic,degreesLong,degreesLat} from '../node_modules/satellite.js/dist/transforms.js'
window.orbits=(s,date)=>{
 const lines=s.trim().split(/\r?\n/),events=[]
 for(let i=0;i<lines.length;i++){
 if(!lines[i].startsWith('1 ')||!lines[i+1]?.startsWith('2 '))continue
 let rec=twoline2satrec(lines[i],lines[i+1])
 if(Math.abs(date.getTime()/86400000+2440587.5-rec.jdsatepoch)>14)throw Error('TLE epoch exceeds the 14-day display window. Use a recent file.')
 let v=propagate(rec,date)
 if(!v?.position)throw Error('Cannot propagate orbital elements.')
 let p=eciToGeodetic(v.position,gstime(date))
 events.push({title:'Estimated orbit · '+(lines[i-1]?.startsWith('2 ')?rec.satnum:lines[i-1]||rec.satnum),lat:degreesLat(p.latitude),lon:degreesLong(p.longitude),source:'Imported TLE',time:date.toISOString(),layer:'Satellite',note:'SGP4 estimate, not an observation. Height '+p.height.toFixed(1)+' km.'})
 }
 if(!events.length)throw Error('No TLE pairs found.')
 return events
}
import {json2satrec,alpha5ToNumber} from '../node_modules/satellite.js/dist/io.js'
import {eciToEcf,ecfToLookAngles} from '../node_modules/satellite.js/dist/transforms.js'
const rad=Math.PI/180
function catalogue(text){
 const sats=new Map()
 let rejected=0
 function include(id,name,create){
  try{
   const rec=create()
   if(!Number.isSafeInteger(id)||id<1||![rec.jdsatepoch,rec.no,rec.inclo,rec.ecco,rec.bstar,rec.nodeo,rec.mo,rec.argpo].every(Number.isFinite)||rec.no<=0||rec.ecco<0||rec.ecco>=1||rec.error)throw Error()
   if(!sats.has(id)||sats.get(id).rec.jdsatepoch<rec.jdsatepoch)sats.set(id,{id,name:String(name||id).slice(0,100),rec})
   else rejected++
  }catch{rejected++}
 }
 if(text.trim().startsWith('[')){
  const raw=JSON.parse(text)
  if(raw.length>50000)throw Error('Maximum 50,000 records.')
  for(const x of raw)include(+x?.NORAD_CAT_ID,x?.OBJECT_NAME,()=>json2satrec({...x,MEAN_MOTION_DOT:x.MEAN_MOTION_DOT??0,MEAN_MOTION_DDOT:x.MEAN_MOTION_DDOT??0}))
 }else{
  const a=text.trim().split(/\r?\n/)
  if(a.length>150000)throw Error('Maximum 150,000 lines.')
  for(let i=0;i<a.length;i++)if(a[i].startsWith('1 ')){
   const l=a[i],m=a[i+1]||''
   if(!m.startsWith('2 ')||l.slice(2,7)!==m.slice(2,7)){rejected++;continue}
   include(alpha5ToNumber(l.slice(2,7)),a[i-1]?.startsWith('2 ')?null:a[i-1]?.replace(/^0 /,''),()=>twoline2satrec(l,m))
  }
 }
 if(!sats.size)throw Error('No usable GP JSON or TLE pairs.')
 return {sats:[...sats.values()],rejected}
}
function track(sat,date,observer,g=gstime(date)){
 const age=date.getTime()/86400000+2440587.5-sat.rec.jdsatepoch
 if(Math.abs(age)>14)return null
 try{
  const pos=propagate(sat.rec,date)?.position
  if(!pos)return null
  const p=eciToGeodetic(pos,g),look=ecfToLookAngles({latitude:observer.lat*rad,longitude:observer.lon*rad,height:0},eciToEcf(pos,g))
  const values=[p.latitude,p.longitude,p.height,look.elevation,look.azimuth,look.rangeSat]
  if(!values.every(Number.isFinite)||p.height<0)return null
  return {id:sat.id,name:sat.name,lat:p.latitude/rad,lon:p.longitude/rad,alt:p.height,el:look.elevation/rad,az:look.azimuth/rad,range:look.rangeSat,age}
 }catch{return null}
}
function snapshot(sats,date,obs){
 const g=gstime(date),out=[]
 for(const sat of sats){const p=track(sat,date,obs,g);if(p)out.push(p)}
 return out.sort((a,b)=>b.el-a.el)
}
function training(date){
 return catalogue(JSON.stringify(Array.from({length:384},(_,i)=>({OBJECT_NAME:'Demo '+(i+1),NORAD_CAT_ID:900000+i,EPOCH:date.toISOString(),MEAN_MOTION:14.6-i%5*.25,ECCENTRICITY:.001,INCLINATION:52+i%4*10,RA_OF_ASC_NODE:((i/16|0)*15),ARG_OF_PERICENTER:0,MEAN_ANOMALY:(i%16)*22.5+i*.34%20,BSTAR:0}))))
}
window.Orbit8={catalogue,track,snapshot,training}
