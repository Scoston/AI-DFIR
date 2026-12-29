// SPDX-License-Identifier: Apache-2.0
'use strict'
const Air40=(()=>{
 function url(lat,lon,radius){
  if(![lat,lon,radius].every(Number.isFinite)||Math.abs(lat)>90||Math.abs(lon)>180||![10,25,50].includes(radius))throw Error('Choose a center and a supported radius.')
  return 'https://api.adsb.lol/v2/lat/'+(+lat.toFixed(2))+'/lon/'+(+lon.toFixed(2))+'/dist/'+radius
 }
 function unpack(d){
  if(!d||!Array.isArray(d.ac)||d.ac.length>10000||!Number.isFinite(d.now))throw Error('Expected adsb.lol JSON with ac and now fields.')
  const at=d.now<1e11?d.now*1000:d.now
  if(at<946684800000||at>Date.now()+60000)throw Error('Check provider or device time.')
  const events=[]
  for(const r of d.ac){
   if(!r||![r.lat,r.lon,r.seen_pos].every(Number.isFinite)||Math.abs(r.lat)>90||Math.abs(r.lon)>180||r.seen_pos<0||r.seen_pos>120)continue
   const label=String(r.flight||'').trim().slice(0,12)||'Unidentified'
   events.push({title:'Flight '+label,source:'adsb.lol · ODbL 1.0',layer:'Aviation',lat:r.lat,lon:r.lon,time:new Date(at-r.seen_pos*1000).toISOString(),note:'Reported position · '+(Number.isFinite(r.alt_baro)?r.alt_baro+' ft':r.alt_baro==='ground'?'Ground':'Altitude unknown')+' · '+(Number.isFinite(r.gs)?r.gs+' kt':'Speed unknown')+' · https://www.adsb.lol/docs/privacy-license'})
  }
  return {at,events,skipped:d.ac.length-events.length}
 }
 return {url,unpack}
})()
if(typeof module!=='undefined')module.exports=Air40
if(typeof document!=='undefined')(()=>{
 $('air40').innerHTML=`<div class=row><h2>Regional air traffic</h2><small id=airState class="mint push">OFF</small></div>
 <p>Fetch a public position snapshot or watch this area every three minutes while this tab stays visible. TraceField sends your rounded center and radius to adsb.lol and may reuse a result for 45 seconds. No location permission or key needed. Coverage varies. Never use for navigation.</p>
 <div class=row><label>Latitude <input type=number step=.01 id=airLat min=-90 max=90 value=29.18 style="width:105px"></label><label>Longitude <input type=number step=.01 id=airLon min=-180 max=180 value=-81.06 style="width:110px"></label>
 <label>Radius <select id=airRadius><option>10</option><option selected>25</option><option>50</option></select> NM</label><button class=primary id=airGet>Fetch flights</button><button id=airWatch>Start watch</button><button id=airClear>Clear</button></div>
 <p role=status id=airMsg>Default area near Daytona Beach, Florida. No requests yet.</p>
 <div class=row><a target=_blank rel=noreferrer id=airLink>Open current JSON ↗</a><label class=upload>Load saved snapshot <input type=file accept=".json" id=airFile></label><button disabled id=airAdd>Add snapshot to Explorer</button></div>
 <details><summary>How to use a flight file</summary><p>For a permitted adsb.lol snapshot, use Open current JSON and save the response as a .json file. Choose Load saved snapshot, verify the UTC time, then Add snapshot to Explorer. Files are static. A watch requests the area in the form. <a href="feeds.html#air" target=_blank rel=noreferrer>Flight data and provider terms ↗</a></p></details><p id=airSummary></p><div id=airRows style="overflow:auto;max-height:390px"></div>
 <p>Data © <a target=_blank rel=noreferrer href="https://www.adsb.lol/docs/privacy-license">adsb.lol contributors · ODbL 1.0</a>. Times are UTC. Reports older than 120 seconds at capture or missing a position are omitted. Watch replaces the display and stops on exit or error. No background history. For OpenSky states use Data sources → Add file.</p>`
 const controls=['airLat','airLon','airRadius'].map($)
 let latest=null,job=null,timer=null,generation=0,clock=null
 const msg=s=>$('airMsg').textContent=s
 function stop(){
  generation++;job?.abort();job=null;clearInterval(timer);timer=null
  $('airWatch').textContent='Start watch';$('airState').textContent='OFF';$('airGet').disabled=false
 }
 function reset(){
  stop();clearInterval(clock);latest=null;$('airAdd').disabled=true;$('airSummary').textContent='';$('airRows').replaceChildren();msg('No snapshot loaded.')
  try{$('airLink').href=Air40.url(...controls.map(x=>x.valueAsNumber??Number(x.value)))}catch{$('airLink').removeAttribute('href')}
 }
 function summary(){
  if(!latest)return
  const age=Math.max(0,Math.round((Date.now()-latest.at)/1000))
  $('airSummary').textContent=(age>300?'STALE · ':'')+latest.events.length+' positions · '+latest.skipped+' omitted · '+new Date(latest.at).toISOString()+' · '+age+' s ago'
 }
 function show(d){
  latest=Air40.unpack(d);clearInterval(clock);summary();clock=setInterval(summary,10000)
  $('airAdd').disabled=!latest.events.length||latest.events.length>2000
  const table=document.createElement('table');table.style.width='100%';table.style.textAlign='left'
  for(const fields of [['Flight','UTC','Latitude','Longitude','Reported'],...latest.events.map(x=>[x.title.slice(7),x.time.slice(11,19),x.lat.toFixed(4),x.lon.toFixed(4),x.note.split(' · ').slice(1,3).join(' · ')])]){
   const tr=table.insertRow()
   for(const field of fields)tr.insertCell().textContent=field
  }
  $('airRows').replaceChildren(table)
 }
 async function fetchNow(){
  if(job||document.hidden||$('air40').hidden)return
  const id=generation
  try{
   const target=Air40.url(...controls.map(x=>x.valueAsNumber??Number(x.value)))
   job=new AbortController();$('airGet').disabled=true;msg('Requesting public positions…')
   const parts=target.split('/')
   const local='/api/flights?'+new URLSearchParams({lat:parts[5],lon:parts[7],radius:parts[9]})
   const res=await fetch(local,{credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',signal:AbortSignal.any([job.signal,AbortSignal.timeout(18000)])})
   if(!res.ok)throw Error('Provider HTTP '+res.status)
   const data=await res.json()
   if(id!==generation)return
   show(data);msg('Snapshot received. Check the timestamp before use.')
  }catch(e){if(id===generation){stop();msg((e.message.includes('429')?'Shared quota reached. Wait before retrying. To review a file you already have, choose Load saved snapshot.':'No new data. Check the area, or use Open current JSON and save the file, then Load saved snapshot.')+(latest?' Previous snapshot retained.':''))}}
  finally{if(id===generation){job=null;$('airGet').disabled=false}}
 }
 controls.forEach(el=>el.oninput=reset)
 $('airGet').onclick=fetchNow;$('airClear').onclick=reset
 $('airWatch').onclick=()=>{if(timer){stop();msg('Watch stopped.');return}
  $('airWatch').textContent='Stop watch';$('airState').textContent='WATCH · 180 s';timer=setInterval(fetchNow,180000);fetchNow()}
 $('airFile').onchange=async e=>{
  const f=e.target.files[0];e.target.value='';if(!f)return
  reset();const id=generation
  try{if(f.size>25000000)throw Error('Maximum 25 MB.')
   const d=JSON.parse(await f.text());if(id===generation){show(d);msg('Saved file · area determined by file.')}}catch(e){if(id===generation)msg(e.message)}
 }
 $('airAdd').onclick=()=>{try{if(latest)addRows(latest.events.map(normalize),'adsb.lol')}catch(e){msg(e.message)}}
 window.stopAir40=()=>{stop();clearInterval(clock);if(latest){summary();msg('Watch off. Last snapshot retained.')}}
 window.openAir40=()=>{clearInterval(clock);if(latest){summary();clock=setInterval(summary,10000)}}
 window.resetAir40=reset;document.addEventListener('visibilitychange',()=>{if(document.hidden)window.stopAir40();else if(!$('air40').hidden)window.openAir40()})
 reset();msg('Default area near Daytona Beach, Florida. No requests yet.')
})()
if(typeof window!=='undefined'&&location.hash==='#flights')window.switchPanel?.('air40')
