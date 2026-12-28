'use strict'
;(()=>{
const A=Atlas
let dem=A.sample(),watch=null,results=[],rotation=.5
const num=id=>$(id).value===''?NaN:Number($(id).value)
$('geo8').innerHTML=`<h2>Spatial analysis</h2><p>Use the selected Explorer record or set a center below. All coordinates and views stay in this session.</p>
<div class=cards><article><h2>Area watch</h2><p>Evaluate Explorer results against a circular boundary. The uncertainty buffer applies to the center. Boundary hits need review.</p>
<div class=row><label>Latitude <input id=ga8 type=number step=any></label><label>Longitude <input id=go8 type=number step=any></label><button id=use8>From Explorer</button></div>
<div class=row><label>Radius km <input id=gr8 type=number value=75></label><label>Uncertainty km <input id=gu8 type=number value=10></label></div>
<button class=primary id=runZone8>Run area check</button> <button id=watch8>Watch new records</button>
<canvas id=radial8 width=440 height=220 aria-label="Local distance and bearing plot"></canvas><small>North up · green inside, amber uncertain, pale blue outside. Only points within the chart extent are shown.</small><output id=zoneCount8></output><div id=zoneList8 class=scrollBox></div><button id=zoneExport8>Export area review</button></article>
<article><h2>Evidence lineage</h2><p>Trace each origin through the reporting source to an event and its claims. Repeated labels do not guarantee independence.</p><input id=origin8 placeholder="Filter source, event or file" aria-label="Filter lineage"><output id=treeCount8></output><div id=tree8 class=scrollBox></div><button id=treeExport8>Export lineage</button></article></div>
<article style="margin-top:14px"><h2>Terrain and line of sight</h2><div class=skygrid><div><canvas id=dem8 width=660 height=400></canvas><label>Rotate terrain <input id=rotate8 type=range min=-180 max=180 value=29></label></div>
<div><p id=demName8>Synthetic ridge · 31 × 25</p><label>Elevation grid JSON <input id=gridFile8 type=file accept=".json"></label>
<p>Use {"spacing":50,"heights":[[1,2],[3,4]]} with equally spaced samples in metres, rows north to south. Use zero-based cell coordinates.</p>
<div class=row><label>Start x <input id=ax8 type=number value=1></label><label>Start y <input id=ay8 type=number value=12></label><label>Height m <input id=ah8 type=number value=2></label></div>
<div class=row><label>End x <input id=bx8 type=number value=29></label><label>End y <input id=by8 type=number value=12></label><label>Height m <input id=bh8 type=number value=6></label></div>
<button id=trace8>Check line of sight</button><output id=sight8></output><p>Interpolated terrain with Earth curvature. Buildings, vegetation and refraction are excluded unless represented in the input. Vertical scale is exaggerated.</p></div></div></article>`
const scope=()=>({center:Media7.point($('ga8').value,$('go8').value),radius:num('gr8'),error:num('gu8')})
function stopChangedWatch(){if(watch){watch=null;$('watch8').textContent='Watch new records';$('zoneCount8').textContent='Area changed. Run the check or start a new watch.';$('areaStatus8').textContent=''}}
for(const id of ['ga8','go8','gr8','gu8'])$(id).oninput=stopChangedWatch
function from(){if(selected){$('ga8').value=selected.lat;$('go8').value=selected.lon}}
function run(){
 const {center,radius,error}=scope()
 results=A.zone(shown,center,radius,error,distance)
 const canvas=$('radial8'),c=canvas.getContext('2d'),scale=91/Math.max(.01,radius+error)
 c.fillStyle='#081521';c.fillRect(0,0,440,220)
 function circle(x,y,r,color){c.beginPath();c.arc(x,y,r,0,Math.PI*2);c.fillStyle=color;c.fill()}
 circle(220,110,(radius+error)*scale,'#5a442a')
 circle(220,110,Math.max(0,radius-error)*scale,'#154140')
 c.fillStyle='#bbcadc';c.fillText('N',217,13);c.fillText('Radius '+radius+' km',10,22);c.fillText('± '+error+' km',10,38)
 for(const item of results){
  const t=Media7.bearing(center,item.r)*Math.PI/180
  circle(220+Math.sin(t)*item.d*scale,110-Math.cos(t)*item.d*scale,4,{inside:'#58e6ca',boundary:'#ffca78',outside:'#94b8dc'}[item.state])
 }
 const inside=results.filter(x=>x.state==='inside').length,boundary=results.filter(x=>x.state==='boundary').length
 $('zoneCount8').textContent=inside+' inside · '+boundary+' boundary · '+(results.length-inside-boundary)+' outside'
 $('zoneList8').innerHTML=results.slice(0,100).map(({d,r,state},i)=>'<button data-zone="'+i+'">'+esc(r.title)+' · '+d.toFixed(2)+' km · '+state+'</button>').join('')
}
$('zoneList8').onclick=e=>{const item=results[e.target.closest('button')?.dataset.zone];if(item){switchPanel('map');choose(item.r)}}
$('runZone8').onclick=guarded(run)
$('use8').onclick=guarded(()=>{stopChangedWatch();from();run()})
$('zoneExport8').onclick=guarded(()=>{run();saveJSON('area-review.json',{...scope(),hits:results.map(({d,state,r})=>({uid:r.uid,title:r.title,km:d,state}))})})
$('watch8').onclick=guarded(()=>{
 if(watch){watch=null;$('watch8').textContent='Watch new records';$('zoneCount8').textContent='Watch stopped.';return}
 run();watch={...scope(),seen:new Set(rows.map(r=>r.uid))};$('watch8').textContent='Stop watch';$('zoneCount8').textContent+=' · Watching new case records at these settings.'
})
window.watchArea8=()=>{
 if(!watch)return
 const fresh=rows.filter(r=>!watch.seen.has(r.uid))
 for(const r of fresh)watch.seen.add(r.uid)
 const hits=A.zone(fresh,watch.center,watch.radius,watch.error,distance).filter(v=>v.state!=='outside')
 if(hits.length){$('areaStatus8').textContent='Area watch · '+hits.length+' new matches including boundary · '+hits.slice(0,3).map(v=>v.r.title).join(', ');record($('areaStatus8').textContent)}
}
function tree(){
 const q=$('origin8').value.toLowerCase()
 const items=shown.filter(r=>[r.title,r.source,r.origin,...r.media.map(m=>m.name+' '+m.sha256)].join(' ').toLowerCase().includes(q))
 $('treeCount8').textContent=items.length+' records · '+new Set(items.map(r=>Net.norm(r.origin))).size+' origin labels · first 100 displayed'
 $('tree8').innerHTML=items.slice(0,100).map(r=>'<details><summary>'+esc(r.origin+' → '+r.source+' → '+r.title)+'</summary><p>'+esc(stamp(r)+' UTC · '+r.uid)+'</p>'+r.media.map(m=>'<p>'+esc(m.name+' · '+m.sha256)+'</p>').join('')+r.links.map(x=>'<p>'+esc(x.state+' · '+x.verb+' · '+x.locator+' · '+x.id)+'</p>').join('')+'</details>').join('')
 return items.map(({uid,title,time,origin,source,links,media})=>({uid,title,time,origin,source,links,media}))
}
$('origin8').oninput=tree
$('treeExport8').onclick=()=>saveJSON('lineage.json',tree())
function draw(){
 const a=dem.heights,n=a.length,w=a[0].length,c=$('dem8').getContext('2d'),low=Math.min(...a.flat()),high=Math.max(...a.flat()),sc=415/Math.hypot(n,w),sn=Math.sin(rotation),cs=Math.cos(rotation)
 const p=(x,y,z)=>{x-=(w-1)/2;y-=(n-1)/2;return [330+sc*(x*cs-y*sn),264+.43*sc*(x*sn+y*cs)-130*(z-low)/Math.max(1,high-low)]}
 c.fillStyle='#081521';c.fillRect(0,0,660,400)
 let cells=[]
 for(let y=0;y<n-1;y++)for(let x=0;x<w-1;x++)cells.push([x,y,x*sn+y*cs])
 for(const [x,y] of cells.sort((a,b)=>a[2]-b[2])){
  const t=(a[y][x]-low)/Math.max(1,high-low)
  c.beginPath();for(const [i,j] of [[x,y],[x+1,y],[x+1,y+1],[x,y+1]])c.lineTo(...p(i,j,a[j][i]))
  c.closePath();c.fillStyle='hsl('+(194-42*t)+' 50% '+(22+33*t)+'%)';c.fill();c.strokeStyle='#0a263955';c.stroke()
 }
 try{
  const s=A.sight(dem,[num('ax8'),num('ay8')],[num('bx8'),num('by8')],num('ah8'),num('bh8'))
  c.lineWidth=3
  for(let i=1;i<s.profile.length;i++){
   c.beginPath();for(const v of s.profile.slice(i-1,i+1))c.lineTo(...p(v.X,v.Y,v.ray))
   c.strokeStyle=s.profile[i].clearance<=0?'#ff706b':'#ffdc7a';c.stroke()
  }
  c.lineWidth=1
  $('sight8').textContent=(s.clearance<=0?'Terrain obstructs path':'Clear of sampled terrain')+' · '+s.length.toFixed(1)+' m · minimum interior clearance '+s.clearance.toFixed(1)+' m'
 }catch(e){$('sight8').textContent=e.message}
}
$('trace8').onclick=draw
$('rotate8').oninput=()=>{rotation=num('rotate8')*Math.PI/180;draw()}
$('gridFile8').onchange=guarded(async e=>{
 const f=e.target.files[0];if(!f||f.size>2000000)throw Error('Select a grid up to 2 MB.')
 dem=A.grid(JSON.parse(await f.text()));const h=dem.heights.length,w=dem.heights[0].length
 $('demName8').textContent=f.name+' · '+w+' × '+h
 $('ax8').value=0;$('bx8').value=w-1;$('ay8').value=$('by8').value=h>>1;draw()
})
window.viewGeo8=()=>{if(!$('ga8').value)from();if($('ga8').value)guarded(run)();tree();draw()}
window.clearGeo8=()=>{watch=null;results=[];dem=A.sample();$('watch8').textContent='Watch new records';$('areaStatus8').textContent='';$('ga8').value=$('go8').value=$('origin8').value=$('gridFile8').value='';$('demName8').textContent='Synthetic ridge · 31 × 25';$('tree8').replaceChildren();$('zoneList8').replaceChildren()}
})()
