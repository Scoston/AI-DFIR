'use strict'
;(()=>{
const O=window.Orbit8,R=Math.PI/180,source='https://celestrak.org/NORAD/elements/gp.php?GROUP=active&FORMAT=json'
$('sky8').innerHTML=`<div class=row><h2>Satellite globe</h2><small id=feed8 class="mint push"></small></div>
<p>Drag to rotate. Dots mark ground positions on the facing hemisphere. Gold indicates satellites above the observer’s elevation threshold. Estimates do not establish visibility, camera coverage or collection.</p>
<div class=row><button id=active8 class=primary>Load active satellites</button><button id=demo8>Training orbits</button><label>Import GP JSON or TLE <input type=file id=elements8 accept=".json,.txt,.tle"></label></div>
<p id=skyMsg8 role=status></p>
<div class=skygrid><article><canvas width=560 height=560 id=earth8 aria-label="Rotatable satellite globe" tabindex=0></canvas>
<div class=row><button id=west8>Rotate west</button><button id=east8>Rotate east</button><button id=center8>Center observer</button><small id=clock8></small></div></article>
<article><h2>Observer at sea level</h2><div class=row><label>Latitude<input id=olat8 type=number step=any min=-90 max=90></label><label>Longitude<input id=olon8 type=number step=any min=-180 max=180></label></div>
<div class=row><button id=fromEvent8>Use selected event</button><button id=myLoc8>Use my location</button><button id=apply8>Apply point</button></div>
<div class=row><label>At UTC · blank for now<input type=datetime-local id=at8 step=1></label><label>Elevation ≥ °<input type=number value=0 min=0 max=90 id=min8></label></div>
<div class=row><button id=now8>Return to now</button><input id=find8 placeholder="Name or catalog ID" aria-label="Find satellite"><label><input type=checkbox id=only8 checked> Over horizon only</label></div>
<p id=total8 class=mint></p><div id=details8></div><div class=scrollBox id=list8></div><button id=more8>Show more</button><button id=export8>Export filtered positions</button></article></div>
<p><a href="feeds.html#space" target=_blank rel=noreferrer>Download orbit files and imagery ↗</a> · Uses SGP4 estimates within 14 days of each epoch. The live clock recalculates locally every 15 seconds. CelesTrak access sends no observer coordinates. If access fails, import a recent <a target=_blank rel=noreferrer href="https://celestrak.org/NORAD/elements/gp.php?GROUP=active&amp;FORMAT=json">active GP JSON catalog</a>. TLE cannot represent all modern catalog IDs. Training positions are fictional.</p>`
const canvas=$('earth8'),ctx=canvas.getContext('2d'),buf=document.createElement('canvas'),bc=buf.getContext('2d')
buf.width=buf.height=560
let mask,observer,lat=0,lon=0,catalog,label,positions=[],filtered=[],epoch,chosen,limit=60,marks=[],drag=null,threshold=0,busy=false
function project(a,b){
 const t=(b-lon)*R,f=a*R,p=lat*R
 return [280+244*Math.cos(f)*Math.sin(t),280-244*(Math.cos(p)*Math.sin(f)-Math.sin(p)*Math.cos(f)*Math.cos(t)),Math.sin(p)*Math.sin(f)+Math.cos(p)*Math.cos(f)*Math.cos(t)]
}
function base(){
 if(!mask){
  const c=document.createElement('canvas');c.width=1080;c.height=540
  const g=c.getContext('2d');g.fill(new Path2D($('world').querySelector(':scope > path').getAttribute('d')))
  mask=g.getImageData(0,0,1080,540).data
 }
 const im=bc.createImageData(560,560),s=Math.sin(lat*R),c=Math.cos(lat*R)
 for(let j=36;j<525;j++)for(let i=36;i<525;i++){
  const x=(i-280)/244,y=(280-j)/244,z2=1-x*x-y*y
  if(z2<0)continue
  const z=Math.sqrt(z2),a=Math.asin(Math.min(1,Math.max(-1,y*c+z*s)))/R,b=(lon+Math.atan2(x,z*c-y*s)/R+540)%360-180
  const land=mask[(Math.floor((90-a)*3)*1080+Math.floor((180+b)*3))*4+3]>90
  const light=.55+.47*z+.14*y-.14*x,grid=Math.abs(a%15)<.17||Math.abs(b%15)<.17?13:0,k=(j*560+i)*4
  im.data[k]=(land?43:10)*light+grid;im.data[k+1]=(land?113:48)*light+grid;im.data[k+2]=(land?120:79)*light+grid;im.data[k+3]=255
 }
 bc.putImageData(im,0,0);bc.strokeStyle='#6ebfcc';bc.lineWidth=2;bc.beginPath();bc.arc(280,280,244,0,Math.PI*2);bc.stroke();paint()
}
function paint(){
 ctx.clearRect(0,0,560,560);ctx.drawImage(buf,0,0);marks=[]
 const dot=(a,b,color,r,p)=>{
  let [x,y,z]=project(a,b);if(z<0)return
  ctx.fillStyle=color;ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.fill()
  if(p)marks.push({x,y,p})
 }
 const q=$('find8').value.toLowerCase().trim()
 for(let i=positions.length-1;i>=0;i--){
  const p=positions[i];if(q&&!match(p,q))continue
  dot(p.lat,p.lon,p.el>=threshold?'#ffcb68':'#bde3fa99',p.el>=threshold?3:positions.length>2000?1:2,p)
 }
 if(chosen){
  const sat=catalog.sats.find(v=>v.id===chosen)
  for(let m=-30;m<=30;m+=1){
   const p=O.track(sat,new Date(+epoch+m*60000),observer)
   if(p)dot(p.lat,p.lon,'#f9a6da',1.7)
  }
  const p=positions.find(v=>v.id===chosen)
  if(p)dot(p.lat,p.lon,'#ff86c7',6,p)
 }
 dot(observer.lat,observer.lon,'#06151f',9);dot(observer.lat,observer.lon,'#5fffe0',6)
}
const match=(p,q)=>p.name.toLowerCase().includes(q)||String(p.id).includes(q)
function drawList(){
 const q=$('find8').value.trim().toLowerCase()
 filtered=positions.filter(p=>(!$('only8').checked||p.el>=threshold)&&match(p,q))
 $('total8').textContent=positions.filter(p=>p.el>=threshold).length+' above threshold · '+positions.length+' propagated · '+(catalog.sats.length-positions.length+catalog.rejected)+' skipped · '+filtered.length+' listed matches'
 $('list8').innerHTML=filtered.slice(0,limit).map((v,i)=>'<button data-sat="'+i+'">'+esc(v.name)+' · '+v.id+'<br><small>Elevation '+v.el.toFixed(1)+'° · azimuth '+v.az.toFixed(1)+'° · altitude '+v.alt.toFixed(0)+' km</small></button>').join('')||'No matches. Check time, epoch age or filters.'
 $('more8').hidden=limit>=filtered.length
 const p=positions.find(v=>v.id===chosen)
 $('details8').textContent=p?p.name+' · '+p.lat.toFixed(3)+', '+p.lon.toFixed(3)+' · range '+p.range.toFixed(0)+' km · epoch offset '+p.age.toFixed(2)+' days · pink track ±30 min':'Select a dot or list entry for its track.'
 paint()
}
function refresh(){
 epoch=$('at8').value?new Date($('at8').value+'Z'):new Date()
 if(!Number.isFinite(+epoch))return
 threshold=Math.min(90,Math.max(0,+$('min8').value||0));$('min8').value=threshold
 positions=O.snapshot(catalog.sats,epoch,observer)
 $('clock8').textContent=epoch.toISOString().slice(0,19)+' UTC'
 $('feed8').textContent=label+' · '+catalog.sats.length+' objects'
 drawList()
}
function center(p){lat=p.lat;lon=p.lon;base()}
function set(p){
 observer={lat:p.lat,lon:p.lon};$('olat8').value=p.lat;$('olon8').value=p.lon
 center(p);refresh()
}
function install(data,name){
 catalog=data;label=name;chosen=null;limit=60;$('find8').value='';$('skyMsg8').textContent=name.startsWith('Synthetic')?'Training data only. Load a catalog to see real satellite estimates.':'Loaded orbital elements. Check the source and epoch before interpretation.'
 refresh()
}
function pick(p){if(!p)return;chosen=p.id;center(p);drawList()}
$('list8').onclick=e=>pick(filtered[e.target.closest('button')?.dataset.sat])
$('more8').onclick=()=>{limit+=100;drawList()}
$('west8').onclick=()=>{lon=(lon+525)%360-180;base()}
$('east8').onclick=()=>{lon=(lon+555)%360-180;base()}
$('center8').onclick=()=>center(observer)
canvas.onpointerdown=e=>{drag=[e.clientX,e.clientY,lat,lon];canvas.setPointerCapture(e.pointerId)}
canvas.onpointermove=e=>{if(!drag)return;lon=((drag[3]+(drag[0]-e.clientX)*.38)%360+540)%360-180;lat=Math.max(-90,Math.min(90,drag[2]+(e.clientY-drag[1])*.38));base()}
canvas.onpointerup=e=>{
 if(drag&&Math.hypot(e.clientX-drag[0],e.clientY-drag[1])<4){
  const box=canvas.getBoundingClientRect(),x=(e.clientX-box.left)*560/box.width,y=(e.clientY-box.top)*560/box.height
  let d=13,best;for(const a of marks){const dist=Math.hypot(a.x-x,a.y-y);if(dist<d){best=a.p;d=dist}}
  pick(best)
 }
 drag=null
}
canvas.onlostpointercapture=()=>drag=null
$('only8').onchange=$('find8').oninput=()=>{limit=60;drawList()}
$('min8').onchange=$('at8').onchange=refresh
$('now8').onclick=()=>{$('at8').value='';refresh()}
$('apply8').onclick=guarded(()=>set(Media7.point($('olat8').value,$('olon8').value)))
$('fromEvent8').onclick=()=>selected?set(selected):$('skyMsg8').textContent='Select a case event first.'
$('myLoc8').onclick=()=>navigator.geolocation?navigator.geolocation.getCurrentPosition(p=>{if(panel==='sky8')set({lat:p.coords.latitude,lon:p.coords.longitude})},()=>$('skyMsg8').textContent='Location unavailable. Enter coordinates manually.',{timeout:12000}):$('skyMsg8').textContent='Enter coordinates manually.'
$('demo8').onclick=()=>{if(!busy){$('at8').value='';install(O.training(new Date()),'Synthetic training')}}
$('elements8').onchange=async e=>{
 const f=e.target.files[0];e.target.value=''
 if(!f||busy)return
 try{if(f.size>40000000)throw Error('Maximum 40 MB.');install(O.catalogue(await f.text()),'Imported · '+f.name)}catch(err){$('skyMsg8').textContent=err.message}
}
$('active8').onclick=async()=>{
 if(busy)return
 busy=true;$('active8').disabled=true;$('skyMsg8').textContent='Checking public active catalog…'
 try{
  let cache;try{cache=await window.caches?.open('tf-gp-v1')}catch{}
  const saved=await cache?.match(source)
  let data
  if(saved&&Date.now()-Number(saved.headers.get('x-loaded'))<7200000)data=await saved.text()
  else{
   const response=await fetch(source,{credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(45000)})
   if(!response.ok)throw Error('HTTP '+response.status)
   data=await response.text()
   if(data.length>40000000||!data.trim().startsWith('['))throw Error('Unexpected catalog')
   await cache?.put(source,new Response(data,{headers:{'x-loaded':String(Date.now())}})).catch(()=>{})
  }
  install(O.catalogue(data),'CelesTrak · active')
 }catch(e){$('skyMsg8').textContent='Catalog unavailable ('+e.message+'). Still showing '+label+'. Download the active JSON from the link below and import it.'}
 finally{busy=false;$('active8').disabled=false}
}
$('export8').onclick=()=>saveJSON('sky.json',{source:label,observer,threshold,utc:epoch.toISOString(),positions:filtered})
window.openSky8=()=>{
 if(!catalog){observer={lat:selected?.lat??0,lon:selected?.lon??0};install(O.training(new Date()),'Synthetic training');set(observer)}
 else refresh()
}
window.resetSky8=()=>{if(catalog){$('at8').value=$('elements8').value=$('find8').value='';chosen=null;set({lat:0,lon:0})}}
setInterval(()=>{if(panel==='sky8'&&!document.hidden&&!$('at8').value)refresh()},15000)
})()
