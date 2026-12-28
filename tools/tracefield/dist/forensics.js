'use strict'
;(()=>{
const A=Atlas
$('forensic8').innerHTML=`<p>Inspect original media locally. Audio covers the first 120 seconds of channel one, files up to 25 MB. A change in signal or a cut is a lead for manual review. These measurements cannot identify a fabrication or a person.</p>
<div class=cards><article><h2>Audio · waveform and spectrum</h2><label>Audio or video with sound <input id=sound8 type=file accept="audio/*,video/*"></label><button id=tone8>Try generated test signal</button>
<audio id=listen8 controls style="width:100%"></audio><canvas id=wave8 width=600 height=110></canvas><canvas id=spectrum8 width=600 height=170></canvas>
<small>Click a chart to seek. Spectrum runs from 0 Hz at the bottom to 8 kHz at the top.</small><output id=soundText8></output><button id=audioSave8>Export audio measurements</button></article>
<article><h2>Video · scene and frame review</h2><label>Video up to 100 MB <input type=file id=film8 accept="video/*"></label><button id=filmDemo8>Try scene example</button><video id=screen8 playsinline controls muted></video>
<div class=row><label>Step in seconds <input id=step8 type=number value=1 min=.2 max=30 step=.2 style="width:80px"></label><label>Difference threshold <input id=cut8 type=number value=12 min=1 max=255 style="width:75px"></label></div>
<button id=scan8>Scan scenes</button> <button id=frame8>Save current frame</button><output id=videoText8></output><div id=thumb8 class=scrollBox></div><button id=videoSave8>Export scene log</button></article>
<article><h2>Signed provenance and OCR</h2><p>Use the <a href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/RESEARCH.md" target=_blank rel=noreferrer>offline companion</a> for C2PA signature validation and Tesseract text extraction. Load the original and its report here to check the file digest. Imported JSON statements are untrusted until verified independently.</p>
<label>Original asset<input type=file id=original8></label><label>Companion JSON<input type=file id=sidecar8 accept=".json"></label><button id=verify8>Match report to asset</button><output id=matched8></output>
<label>Review extracted text<textarea id=read8 rows=4 style="width:100%"></textarea></label><button id=attach8>Attach review to selected event</button><p id=attachText8></p></article></div>`
const audio=$('listen8'),video=$('screen8')
let au,vi,ar,vr,match,seq=0,vs=0,ms=0
function error(id,msg){$(id).textContent=msg}
function handle(id,dest,fn,ev='onclick'){$(id)[ev]=async e=>{try{await fn(e)}catch(err){error(dest,err.message)}}}
function ensure(v,s){if(!v)throw Error(s)}
function draw(data,bins){
 const w=$('wave8').getContext('2d'),s=$('spectrum8').getContext('2d')
 w.fillStyle='#101f2f';w.fillRect(0,0,600,110)
 const colors=s.createImageData(600,170)
 for(let x=0;x<600;x++){
  let peak=0
  for(let j=Math.floor(x*bins.length/600);j<Math.ceil((x+1)*bins.length/600);j++)peak=Math.max(peak,bins[j]?.peak||0)
  w.fillStyle=peak>=.999?'#ff8b77':'#5ee5cf';w.fillRect(x,54-peak*53,1,2+106*peak)
  const a=new Float64Array(512),b=new Float64Array(512),offset=Math.floor(x*data.length/600)
  for(let i=0;i<512;i++){
   let r=0,k=i;for(let n=0;n<9;n++){r=r*2+(k&1);k>>=1}
   a[r]=(data[offset+i]||0)*(.5-.5*Math.cos(2*Math.PI*i/511))
  }
  for(let size=2;size<=512;size*=2)for(let j=0;j<512;j+=size)for(let n=0;n<size/2;n++){
   const angle=-2*Math.PI*n/size,u=j+n,v=u+size/2,re=a[v]*Math.cos(angle)-b[v]*Math.sin(angle),im=b[v]*Math.cos(angle)+a[v]*Math.sin(angle)
   a[v]=a[u]-re;b[v]=b[u]-im;a[u]+=re;b[u]+=im
  }
  for(let y=0;y<170;y++){
   const k=Math.floor(y*256/170),power=Math.min(1,Math.log1p(Math.hypot(a[k],b[k])*10)/7),i=((169-y)*600+x)*4
   colors.data.set([9+225*power**2,21+218*power,35+180*Math.sqrt(power),255],i)
  }
 }
 s.putImageData(colors,0,0)
}
for(const id of ['wave8','spectrum8'])$(id).onclick=e=>{if(ar)audio.currentTime=e.offsetX/e.target.clientWidth*ar.seconds}
function signal(){
 const b=new ArrayBuffer(44+16000*2*4),view=new DataView(b)
 for(const [pos,t] of [[0,'RIFF'],[8,'WAVEfmt '],[36,'data']])for(let i=0;i<t.length;i++)view.setUint8(pos+i,t.charCodeAt(i))
 for(const [i,v] of [[4,b.byteLength-8],[16,16],[24,16000],[28,32000],[40,b.byteLength-44]])view.setUint32(i,v,true)
 for(const [i,v] of [[20,1],[22,1],[32,2],[34,16]])view.setUint16(i,v,true)
 for(let i=0;i<64000;i++)view.setInt16(44+i*2,(i<32000?4000:21000)*Math.sin(2*Math.PI*440*i/16000),true)
 return new File([b],'test-tone.wav',{type:'audio/wav'})
}
async function sound(f){
 const n=++seq;ar=null;audio.pause();audio.removeAttribute('src');if(au)URL.revokeObjectURL(au)
 for(const id of ['wave8','spectrum8'])$(id).getContext('2d').clearRect(0,0,600,200)
 ensure(f&&f.size<=25000000,'Choose media up to 25 MB.')
 error('soundText8','Decoding first channel at 16 kHz…')
 const buf=await f.arrayBuffer(),hash=await TF.sha(buf)
 const ac=new OfflineAudioContext(1,16000,16000),decoded=await ac.decodeAudioData(buf)
 if(seq!==n)return
 const data=decoded.getChannelData(0).subarray(0,16000*120)
 ensure(data.length>0,'No audio samples.')
 const stats=A.audio(data,16000)
 au=URL.createObjectURL(f);audio.src=au;draw(data,stats.bins)
 ar={sha256:hash,rate:16000,channel:1,seconds:data.length/16000,...stats}
 error('soundText8',ar.seconds.toFixed(2)+' s reviewed of '+decoded.duration.toFixed(2)+' s · peak '+ar.peak.toFixed(3)+' · RMS '+ar.rms.toFixed(3)+' · '+ar.clipped+' near full-scale samples after resampling.\nAbrupt RMS changes (>0.18 per 50 ms) · '+(ar.jumps.slice(0,12).map(x=>x.toFixed(2)+' s').join(', ')||'none')+'\nSHA-256 '+hash)
}
handle('tone8','soundText8',()=>sound(signal()))
handle('sound8','soundText8',e=>sound(e.target.files[0]),'onchange')
handle('audioSave8','soundText8',()=>{ensure(ar,'Analyze a recording first.');saveJSON('audio-review.json',ar)})
let fileHash
async function film(f,demo=false){
 $('cut8').value=demo?2:12
 if(demo)$('step8').value=1
 const n=++vs;video.pause();vr=null;fileHash=null;$('thumb8').replaceChildren();if(vi)URL.revokeObjectURL(vi)
 video.removeAttribute('src');video.load()
 ensure(f&&f.size<=100000000,'Choose a video up to 100 MB.')
 const digest=await TF.sha(await f.arrayBuffer());if(n!==vs)return
 fileHash=digest;vi=URL.createObjectURL(f);video.src=vi;error('videoText8','Ready when video metadata loads. Up to 240 samples from the beginning. SHA-256 '+digest)
}
handle('filmDemo8','videoText8',()=>film(new File([Uint8Array.from(atob(training7.video),c=>c.charCodeAt(0))],'demo.webm',{type:'video/webm'}),true))
handle('film8','videoText8',e=>film(e.target.files[0]),'onchange')
function seek(t){
 return new Promise((ok,bad)=>{
  const done=()=>{clearTimeout(timer);video.removeEventListener('seeked',done);ok()}
  const timer=setTimeout(()=>{video.removeEventListener('seeked',done);bad(Error('Frame seek failed.'))},5000)
  video.addEventListener('seeked',done);video.currentTime=t
 })
}
function frame(w,h){let c=document.createElement('canvas');c.width=w;c.height=h;c.getContext('2d').drawImage(video,0,0,w,h);return c}
handle('scan8','videoText8',async()=>{
 const step=+$('step8').value,threshold=+$('cut8').value
 ensure(fileHash&&Number.isFinite(video.duration)&&video.videoWidth&&step>=.2&&step<=30&&threshold>=1&&threshold<=255,'Load playable video and check scan settings.')
 const n=++vs,hash=fileHash
 video.pause();video.controls=false;vr=null;$('scan8').disabled=true;$('thumb8').replaceChildren()
 try{
  const samples=[];let prev=null
  for(let i=0;i<240&&i*step<video.duration;i++){
   if(n!==vs)return
   const t=i*step;await seek(t);if(n!==vs)return
   const img=frame(96,54),pixels=img.getContext('2d').getImageData(0,0,96,54).data
   const diff=prev?A.scene(prev,pixels):0
   samples.push({t,meanAbsoluteDifference:diff,cut:diff>=threshold})
   if(!prev||diff>=threshold){
    let b=document.createElement('button');b.append(img,document.createTextNode(t.toFixed(2)+' s · Δ '+diff.toFixed(2)));b.style.width='125px';b.onclick=()=>{video.currentTime=t};$('thumb8').append(b)
   }
   prev=pixels;error('videoText8','Sampled '+samples.length+' frames…')
  }
  vr={sha256:hash,samples,threshold,step,duration:video.duration}
  error('videoText8',samples.length+' frames through '+samples.at(-1).t.toFixed(2)+' s · '+samples.filter(x=>x.cut).length+' candidate cuts. Compare motion, lighting and edits. The training file uses a sensitive threshold of 2. Click a thumbnail to seek.')
 }finally{video.controls=true;$('scan8').disabled=false}
})
handle('videoSave8','videoText8',()=>{ensure(vr,'Scan a video first.');saveJSON('scene-review.json',vr)})
handle('frame8','videoText8',()=>{
 ensure(video.readyState>=2&&fileHash,'Choose a playable video first.')
 const t=video.currentTime,hash=fileHash
 frame(video.videoWidth,video.videoHeight).toBlob(blob=>downloadBlob(blob,hash.slice(0,12)+'-'+t.toFixed(3)+'s.png'))
})
function clearReport(){ms++;match=null;$('read8').value='';error('matched8','');error('attachText8','')}
$('original8').onchange=$('sidecar8').onchange=clearReport
handle('verify8','matched8',async()=>{
 clearReport();const n=ms,f=$('original8').files[0],report=$('sidecar8').files[0]
 ensure(f&&f.size<=1e8&&report&&report.size<=1e7,'Select an original up to 100 MB and JSON up to 10 MB.')
 const d=JSON.parse(await report.text()),hash=await TF.sha(await f.arrayBuffer()),state=A.verify(d,hash)
 if(n!==ms)return
 match={hash,state};$('read8').value=String(d.ocr||'').slice(0,5000)
 error('matched8','Digest matches · reported C2PA status '+state+' · '+String(d.interpretation||'Check signer and trust separately.')+'\n'+hash)
})
handle('attach8','attachText8',()=>{
 ensure(match&&selected,'Select a case event and match the companion report first.')
 if(!confirm('Append unverified companion findings to '+selected.title+'?'))return
 selected.note+='\nCompanion report · '+match.hash+' · '+match.state+' · '+$('read8').value.slice(0,5000);selected.review='Unreviewed';change('Attached companion review');render();error('attachText8','Attached to '+selected.title)
})
window.stopAV8=()=>{audio.pause();video.pause();if($('scan8').disabled)vs++}
window.reset8=()=>{
 window.stopAV8();window.clearGeo8?.();seq++;vs++;clearReport();ar=vr=fileHash=null
 for(const u of [au,vi])if(u)URL.revokeObjectURL(u)
 for(const el of [audio,video]){el.removeAttribute('src');el.load()}
 for(const id of ['sound8','film8','original8','sidecar8'])$(id).value=''
 for(const id of ['wave8','spectrum8'])$(id).getContext('2d').clearRect(0,0,600,200)
 for(const id of ['thumb8','soundText8','videoText8'])$(id).replaceChildren()
}
})()
