'use strict';
// Independent importers: never contact a URL from an imported record.
function convert(d){
 const date=v=>Number.isFinite(v)&&v<1e11?v*1000:v
 if(Array.isArray(d.states))return d.states.filter(s=>s[5]!=null&&s[6]!=null).map(s=>({title:'Flight '+String(s[1]||s[0]).trim(),lon:s[5],lat:s[6],time:date(s[3]??s[4]),source:'OpenSky',layer:'Aviation',note:'Position snapshot · '+(s[2]||'Unknown')}))
 if(Array.isArray(d)&&d[0]?.Message)return d.map(r=>({title:'Vessel '+(r.MetaData?.ShipName?.trim()||r.Message.PositionReport.UserID),source:'AISStream',layer:'Maritime',lat:r.Message.PositionReport.Latitude,lon:r.Message.PositionReport.Longitude,time:r.time||r.MetaData?.time_utc?.replace(/ \+0000 UTC$/,'Z').replace(' ','T')}))
 if(Array.isArray(d))return d.map(r=>({title:'Vessel '+(r.VesselName||r.MMSI),layer:'Maritime',source:r.source||'AIS',lat:Number.parseFloat(r.LAT),lon:Number.parseFloat(r.LON),time:r.BaseDateTime?.length===19?r.BaseDateTime+'Z':r.BaseDateTime}))
 if(Array.isArray(d.events)&&d.events[0]?.geometry instanceof Array)return d.events.flatMap(e=>{let g=e.geometry.filter(g=>g.type==='Point').at(-1);return g?[{title:e.title,source:e.sources?.[0]?.url||'NASA EONET',layer:e.categories?.[0]?.title||'EONET',time:g.date,lat:g.coordinates[1],lon:g.coordinates[0],origin:'NASA EONET / '+(e.sources?.[0]?.id||'unknown')}]:[]})
 if(d.type==='bundle'){
 const locations=new Map(d.objects.filter(x=>x.type==='location').map(l=>[l.id,l]))
 const records=d.objects.filter(o=>o.type==='note').flatMap(n=>n.object_refs.filter(id=>locations.has(id)).map(id=>{
 let l=locations.get(id),info={};try{if(l.description?.startsWith('TraceField '))info=JSON.parse(l.description.slice(11))}catch{}return {title:n.abstract||l.name||'Note',note:n.content,lat:l.latitude,lon:l.longitude,time:info.time||n.created,origin:info.origin,source:n.external_references?.[0]?.source_name||'STIX',layer:n.labels?.[0]||'STIX'}
 }))
 if(!records.length)throw Error('No STIX Notes linked to Locations.')
 return records
 }
 return null
}
function bundle(records){
 const uid=t=>t+'--'+crypto.randomUUID()
 return {type:'bundle',id:uid('bundle'),objects:records.flatMap(r=>{
 let now=new Date().toISOString(),common={spec_version:'2.1',created:now,modified:now}
 let l={...common,type:'location',id:uid('location'),name:r.title,description:'TraceField '+JSON.stringify({time:r.time,origin:r.origin}),latitude:r.lat,longitude:r.lon}
 return [l,{...common,type:'note',id:uid('note'),abstract:r.title,content:[r.review,'Origin: '+r.origin,r.note,...r.media.map(m=>'SHA-256 '+m.sha256)].join('\n'),labels:[r.layer],external_references:[{source_name:r.source,description:'Reported source'}],object_refs:[l.id]}]
 })}
}
function groups(events){
 const g=new Map()
 for(const e of events){
 let k=e.origin.toLowerCase().trim()
 if(!g.has(k))g.set(k,[])
 g.get(k).push(e)
 }
 return [...g.values()].sort((a,b)=>b.length-a.length)
}
function impulses(samples,rate){
 // Short-window RMS, local contrast and a refractory interval. No sound classification.
 let n=Math.max(1,Math.round(rate*.01)),peaks=[],avg=0
 for(let i=0;i<samples.length;i+=n){
 let sum=0;for(let j=i;j<Math.min(i+n,samples.length);j++)sum+=samples[j]**2
 let rms=Math.sqrt(sum/n)
 if(i>rate*.1&&rms>Math.max(.05,avg*5)&&(!peaks.length||i/rate-peaks.at(-1)>.15))peaks.push(i/rate)
 avg=avg*.9+rms*.1
 }
 return peaks
}
if(typeof module!=='undefined')module.exports={convert,bundle,groups,impulses}
