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
