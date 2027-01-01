'use strict'
;(()=>{
const M=Media7,player=$('player7'),val=id=>$(id+'7').value.trim()
const put=(id,t)=>$(id+'7').textContent=t
const listen=(id,fn,status='picMessage',ev='onclick')=>$(id+'7')[ev]=async e=>{
 put(status,'')
 try{await fn(e)}catch(err){put(status,err.message)}
}
const need=(ok,msg)=>{if(!ok)throw Error(msg)}
const sample=(type,name,mime)=>new File([Uint8Array.from(atob(training7[type]),c=>c.charCodeAt(0))],name,{type:mime})
const hashInfo=(f,digest)=>({name:f.name,bytes:f.size,sha256:digest,at:new Date().toISOString()})
let photo=null,video=null,pid=0,vid=0,refId=0,cueId=0,end=null
function clearPhoto(){
 pid++;refId++
 if(photo?.url)URL.revokeObjectURL(photo.url)
 photo=null;$('image7').hidden=true;$('image7').removeAttribute('src')
 for(const id of ['lat','lon','observed','why','refs'])$(id+'7').value=''
 for(const id of ['refResult','picStatus','picMessage','offset','place','previewMap','neighbors'])put(id,'')
 put('fix','Location pending')
}
function clearVideo(){
 vid++;cueId++;end=null;player.pause();player.removeAttribute('src');player.load()
 if(video?.url)URL.revokeObjectURL(video.url)
 video=null
 for(const id of ['quote','in','out','reason','transcript'])$(id+'7').value=''
 for(const id of ['match','cues','cueStatus','explain','vidMessage','vidStatus','event'])put(id,'')
 $('decision7').selectedIndex=0
}
window.resetMedia7=()=>{clearPhoto();clearVideo();$('pic7').value=$('movie7').value=''}
async function tags(buf){
 try{return await exifr.parse(buf,{translateValues:false,reviveValues:false,xmp:false,iptc:false,icc:false,thumbnail:false})||{}}
 catch{return {}}
}
function showMap(p){
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg')
 svg.setAttribute('viewBox','0 0 1080 540');svg.setAttribute('aria-label','World map of candidate location')
 svg.innerHTML='<rect width="1080" height="540" fill="url(#grid)"/>'
 svg.append($('world').querySelector(':scope > path').cloneNode(true))
 const x=540+3*p.lon,y=270-3*p.lat
 svg.insertAdjacentHTML('beforeend','<circle cx="'+x+'" cy="'+y+'" r="29" fill="#58e6ca44" stroke="#58e6ca" stroke-width="3"/><circle cx="'+x+'" cy="'+y+'" r="10" fill="#58e6ca" stroke="#fff" stroke-width="3"/>')
 $('previewMap7').replaceChildren(svg)
}
const coords=p=>p.lat.toFixed(6)+', '+p.lon.toFixed(6)
const candidate=()=>{need(photo,'Choose a photo first.');return M.point(val('lat'),val('lon'))}
const same=(p,q)=>q&&Math.abs(p.lat-q.lat)<1e-8&&Math.abs(p.lon-q.lon)<1e-8
function showCandidate(){
 const p=candidate(),g=photo.gps
 showMap(p);put('fix',coords(p))
 put('place',same(p,g)?'Embedded GPS · unverified':'Analyst candidate · unverified')
 put('offset',g?'Distance from embedded GPS · '+distance(g,p).toFixed(3)+' km':'No embedded fix for comparison.')
 put('neighbors','')
}
function setPoint(p){
 $('lat7').value=String(p.lat);$('lon7').value=String(p.lon);showCandidate()
}
function neighbors(){
 showCandidate()
 const p=candidate(),km=+val('radius'),h=val('hours'),t=Date.parse(val('observed')+'Z')
 need(val('radius')&&km>=0&&km<=20100&&(!h||(+h>=0&&+h<=876000&&Number.isFinite(t))),'Check radius and hours. A time window requires an observation time.')
 const hits=shown.map(r=>({r,km:distance(p,r),dir:M.bearing(p,r),dt:(Date.parse(r.time)-t)/36e5})).filter(v=>v.km<=km&&(!h||Math.abs(v.dt)<=+h)).sort((a,b)=>a.km-b.km)
 $('neighbors7').innerHTML='<p>'+hits.length+' reports in Explorer scope · nearest 20 shown</p>'+hits.slice(0,20).map(({r,km,dir,dt})=>'<div class=msg7>'+esc(r.title)+' · '+km.toFixed(3)+' km'+(dir==null?'':' · '+(Math.round(dir)%360)+'° true')+'<br><small>'+esc(stamp(r))+' UTC'+(Number.isFinite(dt)?' · '+dt.toFixed(2)+' h':'')+'</small></div>').join('')
}
async function loadPhoto(f,synthetic=false){
 clearPhoto();const n=pid
 need(f&&f.size>0&&f.size<=40000000&&/\.(jpg|jpeg|png|webp|tiff?|heic|heif)$/i.test(f.name),'Choose a supported photo up to 40 MB.')
 put('picStatus','Reading local metadata…')
 const buf=await f.arrayBuffer(),[m,digest]=await Promise.all([tags(buf),TF.sha(buf)])
 if(n!==pid)return
 const gps=M.gps(m),utc=M.clock(m),url=URL.createObjectURL(f)
 photo={f,url,gps,utc,synthetic,asset:hashInfo(f,digest)}
 const img=$('image7')
 img.onload=()=>{if(pid===n)img.hidden=false}
 img.onerror=()=>{if(pid===n)put('picMessage','Preview unavailable. Check the file format before relying on its metadata.')}
 img.src=url
 const camera=String(m.DateTimeOriginal||'Unknown').slice(0,50)
 $('picStatus7').innerHTML=(synthetic?'Synthetic training file · ':'')+(gps?'GPS tags found'+(gps.zero?' · 0,0 may be a placeholder':''):'No usable EXIF GPS. Try reference images or enter a candidate manually.')+
 '<br>Camera clock · '+esc(camera)+'<br>GPS time · '+esc(utc||'Unknown')+'<br>Reported horizontal error · '+(gps?.error!=null?gps.error+' m':'Unknown')+'<br>SHA-256<br><code>'+digest+'</code>'
 if(utc)$('observed7').value=utc.slice(0,19)
 if(gps){setPoint(gps);neighbors()}
}
listen('pic',e=>loadPhoto(e.target.files[0]),'picMessage','onchange')
listen('picDemo',()=>{$('pic7').value='';return loadPhoto(sample('jpg','training.jpg','image/jpeg'),true)})
listen('locate',showCandidate)
listen('restore',()=>{need(photo?.gps,'No usable embedded fix.');setPoint(photo.gps)})
listen('near',neighbors)
listen('detailMap',()=>{
 const {lat,lon}=candidate()
 if(confirm('Share '+lat+', '+lon+' with OpenStreetMap to open a detailed map?'))window.open('https://www.openstreetmap.org/?mlat='+lat+'&mlon='+lon+'#map=16/'+lat+'/'+lon,'_blank','noopener,noreferrer')
})
for(const id of ['lat','lon','radius','hours','observed'])$(id+'7').oninput=()=>{
 put('neighbors','')
 if(id==='lat'||id==='lon'){put('previewMap','');put('fix','Check candidate to update');put('offset','');put('place','')}
}
async function thumbnail(f){
 const b=await createImageBitmap(f,{resizeWidth:9,resizeHeight:8,resizeQuality:'high'})
 const c=document.createElement('canvas');c.width=9;c.height=8
 const ctx=c.getContext('2d');ctx.drawImage(b,0,0,9,8);b.close()
 return M.signature(ctx.getImageData(0,0,9,8).data)
}
listen('refs',async e=>{
 const files=[...e.target.files],n=++refId
 put('refResult','')
 need(photo&&files.length&&files.length<=20,'Select the main photo first, then 1–20 reference files.')
 const a=await thumbnail(photo.f),hits=[]
 for(const f of files){
  if(n!==refId)return
  if(f.size>40000000)continue
  try{
   const buf=await f.arrayBuffer(),g=M.gps(await tags(buf))
   if(!g||g.zero)continue
   const diff=M.difference(a,await thumbnail(f))
   hits.push({f,g,diff,sha:await TF.sha(buf)})
  }catch{continue}
 }
 if(n!==refId)return
 put('refResult',hits.length+' usable references of '+files.length+'. Check the scene manually before selecting.')
 const estimate=Atlas.candidate(hits)
 if(estimate){
  const info=document.createElement('p')
  info.textContent='Three-neighbor candidate · '+coords(estimate.g)+' · '+estimate.f.name+'. Verify independently. No GPS inferred beyond the reference set.'
  $('refResult7').append(info)
 }
 for(const h of hits.sort((a,b)=>a.diff.order-b.diff.order).slice(0,5)){
  const button=document.createElement('button')
  button.textContent=h.f.name+' · '+coords(h.g)+' · '+(h.sha===photo.asset.sha256?'identical file':h.diff.count+'/64 bits differ · brightness gap '+h.diff.gray.toFixed(1)+'/255')+' · Use candidate'
  button.onclick=()=>{setPoint(h.g);$('why7').value='Reference '+h.sha+' · candidate only. Verify scene.'}
  $('refResult7').append(button)
 }
},'picMessage','onchange')
function finding(){
 const p=candidate(),t=val('observed'),why=val('why'),fix=same(p,photo.gps)
 need(t&&Number.isFinite(Date.parse(t+'Z')),'Enter the observation time in UTC.')
 const time=new Date(t+'Z').toISOString()
 need(why||fix&&!photo.gps.zero&&photo.utc&&photo.utc.slice(0,19)===time.slice(0,19),'Describe the evidence for the reviewed time or location.')
 return normalize({...p,time,layer:'Photo location',title:(photo.synthetic?'Synthetic ':'')+'Photo · '+(fix?'GPS observation':'Location candidate'),origin:'Photo '+photo.asset.sha256,source:photo.asset.name,media:[photo.asset],note:(fix?'Embedded coordinates':'Analyst candidate')+' · unverified. '+(photo.gps?.error!=null?'Original reported error '+photo.gps.error+' m. ':'')+why})
}
listen('toMap',()=>{
 const r=finding()
 need(!rows.some(e=>e.media.some(m=>m.sha256===photo.asset.sha256)&&same(e,r)&&e.time===r.time),'This file, point and time already exist.')
 addRows([r],photo.synthetic?'Synthetic photo':'Photo');zoom(4)
})
listen('download',()=>{
 const {lat,lon,...properties}=finding()
 saveJSON('TraceField-location.geojson',{type:'FeatureCollection',features:[{type:'Feature',geometry:{type:'Point',coordinates:[lon,lat]},properties}]})
})
function events(){
 const menu=$('event7'),old=menu.value
 menu.replaceChildren(new Option('Choose a comparison record',''))
 for(const r of shown)menu.append(new Option(r.title+' · '+stamp(r),r.uid))
 if(shown.some(r=>r.uid===old))menu.value=old
 put('match','');explain()
}
function comparison(){return shown.find(r=>r.uid===val('event'))}
function explain(){
 const r=comparison()
 if(!r){put('explain','');return}
 const hints=[...new Set([...M.flags(val('quote'),r),...Atlas.evidence(val('quote'),r)])]
 if(video&&r.media.some(m=>m.sha256===video.asset.sha256))hints.unshift('Same video digest in this record. Check source independence.')
 $('explain7').innerHTML='<div class=msg7>'+esc(r.origin)+' · '+esc(stamp(r))+' UTC<br>'+esc(r.note.slice(0,800))+'</div><p>'+esc(hints.join(' · ')||'No simple wording flags. Check context manually.')+'</p>'
}
function rank(){
 need(val('quote'),'Enter or select a statement first.')
 const base={title:Atlas.canonical(val('quote')),note:''}
 const matches=Studio.suggest([base,...shown.map(r=>({original:r,title:Atlas.canonical(r.title),note:Atlas.canonical(r.note.slice(0,4000))}))],base).map(v=>({...v,q:v.q.original}))
 put('match',matches.length?'TF-IDF with limited English, Spanish, French and Portuguese term matching · select a report. Scores describe word overlap only.':'No shared terms. Choose a report manually or adjust Explorer filters.')
 for(const {q,score,shared} of matches){
  const btn=document.createElement('button')
  btn.textContent=q.title+' · '+score.toFixed(3)+' · '+shared.slice(0,6).join(', ')
  btn.onclick=()=>{clearDecision();$('event7').value=q.uid;explain()}
  $('match7').append(btn)
 }
}
function clearDecision(){
 $('decision7').selectedIndex=0;$('reason7').value='';put('vidMessage','')
}
function showCues(cues){
 put('cues','');put('cueStatus',cues.length+' draft cues. Verify each statement.')
 for(const cue of cues){
  const button=document.createElement('button')
  button.textContent=cue.start.toFixed(2)+'–'+cue.end.toFixed(2)+' s · '+cue.text
  button.onclick=()=>{
   player.pause();end=null;player.currentTime=cue.start
   $('in7').value=cue.start;$('out7').value=Math.min(cue.end,player.duration)
   $('quote7').value=cue.text;$('event7').value='';clearDecision();explain();rank()
  }
  $('cues7').append(button)
 }
}
async function loadVideo(f,synthetic=false){
 clearVideo();events();const n=vid
 need(f&&f.size>0&&f.size<=1e8&&f.type.startsWith('video/'),'Select a video up to 100 MB.')
 put('vidStatus','Reading video and SHA-256…')
 const digest=await TF.sha(await f.arrayBuffer())
 if(n!==vid)return
 const url=URL.createObjectURL(f)
 video={asset:hashInfo(f,digest),url,synthetic}
 player.onerror=()=>{if(n===vid)put('vidStatus','Video unavailable. Try a supported MP4 or WebM file.')}
 player.onloadedmetadata=()=>{
  if(n!==vid)return
  if(!Number.isFinite(player.duration)||player.duration<=0||!player.videoWidth){put('vidStatus','Cannot verify this video duration or dimensions.');return}
  video.duration=player.duration
  put('vidStatus',(synthetic?'Synthetic title cards · ':'')+player.videoWidth+' × '+player.videoHeight+' · '+player.duration.toFixed(2)+' seconds · SHA-256 '+digest)
  if(synthetic)showCues([{start:0,end:4,text:'Quay 7 was open.'},{start:4,end:8,text:'Ferry 12 was suspended.'}])
 }
 player.src=url
}
const movie=(id,fn,ev)=>listen(id,fn,'vidMessage',ev)
movie('movie',e=>loadVideo(e.target.files[0]),'onchange')
movie('vidDemo',()=>{$('movie7').value='';return loadVideo(sample('video','training.webm','video/webm'),true)})
movie('transcript',async e=>{
 const f=e.target.files[0],n=++cueId
 need(video?.duration&&f&&f.size<=2000000,'Choose a playable video and a transcript under 2 MB.')
 put('cues','');put('cueStatus','');clearDecision();put('match','')
 for(const id of ['in','out','quote'])$(id+'7').value=''
 video.transcript=null
 const [s,sha]=await Promise.all([f.text(),f.arrayBuffer().then(TF.sha)])
 if(n!==cueId)return
 const cues=M.parse(s,video.duration,video.asset.sha256)
 const bound=s.trim().startsWith('{')&&!!JSON.parse(s).mediaSha256
 video.transcript=sha
 showCues(cues)
 put('cueStatus',cues.length+' cues · '+(bound?'video hash matches':'no embedded video hash')+' · verify text against the recording.')
},'onchange')
movie('rank',rank)
$('quote7').oninput=()=>{put('match','');explain()}
$('event7').onchange=()=>{clearDecision();explain()}
function range(){
 const start=+val('in'),stop=+val('out')
 need(video?.duration&&val('in')&&val('out')&&start>=0&&start<stop&&stop<=video.duration+.001,'Choose a valid segment within the loaded video.')
 return {start,end:stop}
}
for(const k of ['In','Out'])movie('mark'+k,()=>{need(video?.duration,'Choose a video first.');$(k.toLowerCase()+'7').value=player.currentTime.toFixed(3)})
movie('replay',async()=>{const r=range();player.currentTime=r.start;end=r.end;await player.play()})
player.ontimeupdate=()=>{if(end!==null&&player.currentTime>=end){player.pause();player.currentTime=end;end=null}}
function assessment(){
 const r=comparison()
 need(r,'Select a comparison report from the case.')
 const link=Net.claim(M.link({...range(),digest:video.asset.sha256,quote:val('quote'),reason:val('reason'),decision:val('decision'),event:r}))
 if(video.transcript)link.locator+=' · Loaded transcript SHA-256 '+video.transcript
 if(video.synthetic)link.locator='Synthetic · '+link.locator
 return {r,link}
}
movie('save',()=>{
 const {r,link}=assessment()
 saveJSON('TraceField-video-review.json',{video:video.asset,segment:range(),link,comparedWith:{uid:r.uid,title:r.title,origin:r.origin,time:r.time},status:'Analyst hypothesis. No determination of intent.'})
})
movie('link',()=>{
 const {r,link}=assessment()
 need(r.links.length<100&&!r.links.some(x=>x.locator===link.locator&&x.basis===link.basis&&x.verb===link.verb),'Duplicate assessment or event at capacity.')
 Net.validate(rows.map(q=>r===q?{...q,links:[...q.links,link]}:q))
 r.links.push(link)
 if(video.synthetic&&!mode.includes('ynthetic'))mode='Mixed · includes synthetic data'
 change('Video review · '+r.uid+' · '+link.id)
 put('vidMessage','Saved as a proposed link. Find it in Link analysis → Review relationships.')
})
window.refreshMedia7=name=>{if(name==='video7')events();else put('neighbors','')}
})()
