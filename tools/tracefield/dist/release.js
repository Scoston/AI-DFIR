'use strict'
;(()=>{
const report='https://doi.org/10.5281/zenodo.25734549'
$('ships1').innerHTML=`<div class=row><h2>Ship tracking</h2><a href="https://doi.org/10.5281/zenodo.25734549" target=_blank rel=noreferrer>Study DOI</a><small class="mint push" id=origin1></small></div>
<p>Replay reported AIS positions. Select a NOAA CSV, AISHub format=1 JSON, an AIS JSON array, or a snapshot from the <a href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/V1.md" target=_blank rel=noreferrer>legacy AISStream collector</a>. AISStream closes December 31, 2026. <a target=_blank rel=noreferrer href="feeds.html#sea">Vessel data options</a>. Positions are historical. Vessel identifiers and location reports can be incorrect.</p>
<div class=row><input type=file id=ais1 aria-label="Import AIS positions" accept=".json,.jsonl,.csv"><button id=example1>Training voyage</button><button id=clearShip1>Clear tracks</button></div><p role=status id=msg1></p>
<div class=skygrid id=deck1 hidden><article><canvas aria-label="Vessel track in nautical miles" width=740 height=400 id=sea1 style="width:100%;height:auto;max-height:none"></canvas>
<input style="width:100%" aria-label="Position in voyage" type=range id=when1 min=0 value=0>
<div class=row><button id=play1>Replay</button><button id=last1>Latest report</button><small id=at1></small></div></article>
<article><label>Vessel and MMSI <select style="max-width:100%" id=ship1></select></label><h2 id=status1></h2><p id=state1></p><p id=route1></p>
<div class=row><button id=send1>Add point to Explorer</button><button id=save1>Export track</button></div>
<p>Dashed segments indicate gaps over one hour. Distance sums geodesic steps across reports. No route or activity is inferred between them.</p></article></div>`
let dataset,points=[],timer,synthetic=false,generation=0,source=''
function stop(){clearInterval(timer);timer=null;$('play1').textContent='Replay'}
window.stopShip=stop
function draw(){
 const i=+$('when1').value,p=points[i],c=$('sea1'),g=c.getContext('2d')
 if(!p)return
 g.fillStyle='#071b2b';g.fillRect(0,0,740,400)
 const lats=points.map(v=>v.lat),xs=points.map(v=>v.x)
 const y0=Math.min(...lats),x0=Math.min(...xs),dy=Math.max(...lats)-y0,dx=Math.max(...xs)-x0
 const k=Math.max(.001,Math.cos((y0+dy/2)*Math.PI/180)),scale=Math.min(650/Math.max(.001,dx*k),305/Math.max(.001,dy))
 const pos=v=>[370+(v.x-x0-dx/2)*scale*k,200-(v.lat-y0-dy/2)*scale]
 g.strokeStyle='#15374b';g.lineWidth=1
 for(let x=0;x<740;x+=40){g.beginPath();g.moveTo(x,0);g.lineTo(x,400);g.stroke()}
 for(let y=0;y<400;y+=40){g.beginPath();g.moveTo(0,y);g.lineTo(740,y);g.stroke()}
 g.font='16px sans-serif';g.fillStyle='#b7d7df';g.fillText('N ↑    Local track · 1 grid square ≈ '+(2400/scale).toPrecision(3)+' NM',15,25)
 g.lineWidth=3
 for(let j=1;j<=i;j++){
  const gap=points[j].elapsed>1
  g.strokeStyle=gap?'#f3b64a':'#55e2ca';g.setLineDash(gap?[6,8]:[])
  g.beginPath();g.moveTo(...pos(points[j-1]));g.lineTo(...pos(points[j]));g.stroke()
 }
 g.setLineDash([]);g.beginPath();g.arc(...pos(p),8,0,Math.PI*2);g.fillStyle='#fff';g.fill()
 $('status1').textContent=p.lat.toFixed(5)+'°, '+p.lon.toFixed(5)+'°'
 $('state1').textContent='Speed '+(p.sog??'unknown')+' kn · course '+(p.cog??'unknown')+'° · calculated leg speed '+(p.knots?.toFixed(1)??'unknown')+' kn'
 $('at1').textContent=p.time+' · '+(i+1)+' / '+points.length
 $('route1').textContent=p.nm.toFixed(2)+' NM · '+p.gaps+' gaps · '+p.conflicts+' same-time conflicts'
}
function select(){
 stop();points=Marine.track(dataset.vessels.get($('ship1').value))
 $('when1').max=points.length-1;$('when1').value=points.length-1;draw()
}
function load(rows,training,name){
 const d=Marine.parse(rows);dataset=d;synthetic=training;source=name
 $('origin1').textContent=training?'Fictional training data':'Imported file · '+name
 $('msg1').textContent=d.vessels.size+' vessels · '+(rows.length-d.skipped)+' positions · '+d.skipped+' invalid or duplicate rows'
 const s=$('ship1');s.replaceChildren()
 for(const [id,v] of d.vessels)s.add(new Option(v.at(-1).name+' · '+id,id))
 $('deck1').hidden=false;select()
}
function clearShip(){
 stop();generation++;dataset=null;points=[];$('ais1').value='';$('origin1').textContent=$('msg1').textContent='';$('deck1').hidden=true;$('ship1').replaceChildren()
 $('sea1').getContext('2d').clearRect(0,0,740,400)
 for(const id of ['at1','status1','state1','route1'])$(id).textContent=''
}
$('clearShip1').onclick=clearShip
$('ais1').onchange=async e=>{
 const f=e.target.files[0];clearShip();const id=generation
 try{
  if(!f||f.size>10000000)throw Error('Choose an AIS file up to 10 MB.')
  const raw=(await f.text()).trim()
  if(id!==generation)return
  load(/\.csv$/i.test(f.name)?Marine.csv(raw):/\.jsonl$/i.test(f.name)?raw.split('\n').map(l=>JSON.parse(l)):JSON.parse(raw),false,f.name)
 }catch(e){if(id===generation)$('msg1').textContent=e instanceof SyntaxError?'Invalid file format.':e.message}
}
$('example1').onclick=()=>{
 clearShip()
 load(['Meridian','Solstice'].flatMap((name,n)=>Array.from({length:18},(_,j)=>({VesselName:name,MMSI:'00000000'+(n+1),LAT:28+j*.009+n*.02,LON:-80.6+.01*j*(n?1:-1)+.03*Math.sin(j/3),BaseDateTime:new Date(Date.UTC(2026,5,14,12,j*5+(j>8?70:0))).toISOString()}))),true,'Training')
}
$('ship1').onchange=select;$('when1').oninput=()=>{stop();draw()}
$('last1').onclick=()=>{stop();$('when1').value=points.length-1;draw()}
$('play1').onclick=()=>{
 if(timer)return stop()
 const s=$('when1');if(s.value===s.max)s.value=0;draw();$('play1').textContent='Pause'
 timer=setInterval(()=>{s.value=+s.value+1;draw();if(s.value===s.max)stop()},400)
}
$('save1').onclick=()=>saveJSON('track.json',{source,synthetic,positions:points})
$('send1').onclick=guarded(()=>{
 const p=points[+$('when1').value]
 addRows([normalize({title:p.name+' · '+p.id,source,origin:'MMSI '+p.id,lat:p.lat,lon:p.lon,time:p.time,layer:'Maritime',note:'Reported AIS position. '+(synthetic?'Synthetic training.':'Unverified.')})],synthetic?'Synthetic AIS':'AIS')
})
$('faces1').innerHTML=`<h2>Face comparison</h2>
<p>Compare one face in each of two authorized still images. Select clear, front-facing photos. This tool measures visual similarity and cannot establish a person’s identity.</p>
<div class=cards>${['Reference','Comparison'].map((label,i)=>'<article><label>'+label+' photo<input id=face'+i+' type=file accept="image/png,image/jpeg,image/webp"></label><canvas id=portrait'+i+' aria-label="'+label+' preview" hidden></canvas></article>').join('')}</div>
<label><input type=checkbox id=permission1> I have permission to compare these images.</label>
<div class=row><button id=analyze1 class=primary>Compare faces</button><button id=erase1>Clear photos</button><button id=check1>Check model availability</button></div>
<p id=faceStatus1 role=status></p><p>Local computation · no photo upload, persistent gallery or saved face template. Same-site model files download on demand. Lower Euclidean distance indicates more similar descriptors. Lighting, pose, age, image quality and model bias can affect results. No match threshold has been validated for this tool.</p>
<p><a target=_blank rel=noreferrer href="${report}">Published validation study · DOI 10.5281/zenodo.25734549</a></p>`
let engine,epoch=0
async function init(){
 if(!engine)engine=(async()=>{
  if(!window.faceapi)await new Promise((ok,fail)=>{const s=document.createElement('script');s.src='face/face-api.js';s.onload=ok;s.onerror=fail;document.head.append(s)})
  const f=window.faceapi
  await f.tf.setBackend('cpu');await f.tf.ready()
  await Promise.all([f.nets.tinyFaceDetector,f.nets.faceLandmark68Net,f.nets.faceRecognitionNet].map(n=>n.loadFromUri('face')))
  return f
 })().catch(()=>{engine=null;throw Error('Models unavailable. For a local build run npm run models.')})
 return engine
}
function wipe(all){
 epoch++;$('faceStatus1').textContent='';$('permission1').checked=false
 for(let i=0;i<2;i++){const c=$('portrait'+i);c.hidden=true;c.width=c.height=1;if(all)$('face'+i).value=''}
}
for(const i of [0,1])$('face'+i).onchange=()=>wipe(false)
$('erase1').onclick=()=>wipe(true)
async function analyze(test){
 const rev=++epoch,status=$('faceStatus1')
 try{
  const files=[$('face0').files[0],$('face1').files[0]]
  if(!test&&(!$('permission1').checked||files.some(f=>!f||f.size>12000000||!['image/png','image/jpeg','image/webp'].includes(f.type))))throw Error('Choose two supported photos up to 12 MB each and confirm permission.')
  status.textContent='Loading local models…'
  const f=await init()
  if(rev!==epoch)return
  if(test){status.textContent='Detector, landmark and face descriptor models ready on this device.';return}
  const vectors=[]
  for(const [i,file] of files.entries()){
   const bmp=await createImageBitmap(file)
   if(rev!==epoch){bmp.close();return}
   const c=$('portrait'+i),s=Math.min(1,800/Math.max(bmp.width,bmp.height))
   c.width=Math.round(bmp.width*s);c.height=Math.round(bmp.height*s);c.hidden=false
   const g=c.getContext('2d');g.drawImage(bmp,0,0,c.width,c.height);bmp.close()
   status.textContent='Reviewing photo '+(i+1)+'…'
   const faces=await f.detectAllFaces(c,new f.TinyFaceDetectorOptions({inputSize:416,scoreThreshold:.45})).withFaceLandmarks().withFaceDescriptors()
   if(rev!==epoch)return
   if(faces.length!==1)throw Error('Photo '+(i+1)+' · detected '+faces.length+' faces. Choose an image showing one clear face.')
   const {x,y,width,height}=faces[0].detection.box
   g.strokeStyle='#56ffce';g.lineWidth=3;g.strokeRect(x,y,width,height)
   vectors.push(faces[0].descriptor)
  }
  status.textContent='Descriptor distance · '+f.euclideanDistance(...vectors).toFixed(4)+' · review manually. No identity decision.'
 }catch(e){if(rev===epoch)status.textContent=e.message}
}
$('analyze1').onclick=()=>analyze(false);$('check1').onclick=()=>analyze(true)
window.clearV1=()=>{clearShip();wipe(true)}
window.leaveFace1=()=>wipe(true)
})()
