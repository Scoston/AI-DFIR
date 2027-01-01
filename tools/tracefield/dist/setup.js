'use strict'
;(()=>{
const guide='https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/SETUP.md'
const link=(url,label)=>'<a style="color:#58e6ca" target="_blank" rel="noreferrer" href="'+url+'">'+label+'</a>'
const R=window.SpeechRecognition||window.webkitSpeechRecognition
$('setup10').innerHTML=`<div class=row><h2>Setup & access</h2><span class=push>${link(guide,'Full installation guide ↗')}</span></div>
<p><a href="feeds.html" target=_blank rel=noreferrer>Browse APIs, keys and file downloads ↗</a> · The public workbench needs no installation. Choose an optional connection below. Credentials belong to the operator and should stay out of case exports and GitHub.</p>
<div class=skygrid><article><h2>YouTube live search</h2><ol>
<li>Sign in to ${link('https://console.cloud.google.com/','Google Cloud')} and select or create a project.</li>
<li>Enable ${link('https://console.cloud.google.com/apis/library/youtube.googleapis.com','YouTube Data API v3')} for that project.</li>
<li>Open ${link('https://console.cloud.google.com/apis/credentials','Credentials')} and create a standard API key.</li>
<li>Restrict applications to Websites. Allow only the exact site you operate. For this page use <strong style="overflow-wrap:anywhere">${esc(location.origin)}/*</strong>.</li>
<li>Restrict APIs to YouTube Data API v3, save and allow time for propagation. Review project quotas.</li>
<li>Open YouTube search below. Enter the restricted browser key in the password field, type a topic and choose Fetch latest. Clear the key after use.</li></ol>
<p>A browser key is visible to the browser. Never paste a service account file, client secret or bearer token here. Live search is manual. Results may be empty.</p>
<button id=yt10 class=primary>Open YouTube search</button>
<p>Use is subject to ${link('https://www.youtube.com/t/terms','YouTube terms')} and ${link('https://policies.google.com/privacy','Google privacy policy')}. Requests go directly to Google. Review retention obligations before exporting.</p></article>
<article><h2>Available on this device</h2>
<p>Bluesky and Mastodon · public queries with no account key. Coverage depends on provider availability.</p>
<p>Local translation · ${globalThis.Translator?.create?'browser API present':'API unavailable here'}</p>
<p>Local speech · ${R?.available&&'processLocally' in R.prototype?'browser API present':'API unavailable here'}</p>
<p>Language packs and microphone permission are separate. MyMemory is optional and receives the text you authorize.</p>
<button id=social10>Open social monitor</button><h2>Optional tools</h2>
<p>Historical imagery · NASA GIBS, no key. Select an event, then open the Media lab.</p>
<button id=media10>Open Media lab</button>
<p>Background collection · run the Node companion on your own host. X requires a developer token and may incur charges. Facebook, Instagram and TikTok adapters require approved provider access.</p>
<p>Offline media · FFmpeg, Tesseract, C2PA and Whisper. See the ${link(guide,'setup and troubleshooting guide')}.</p></article></div>`
$('yt10').onclick=()=>{switchPanel('social9');$('provider9').value='YouTube';$('provider9').onchange();$('key9').focus()}
$('social10').onclick=()=>switchPanel('social9')
$('media10').onclick=()=>{switchPanel('lab');$('gibs10').scrollIntoView({block:'center'})}
$('gibs10').innerHTML=`<details><summary>Historical imagery · NASA GIBS</summary>
<p>Load two true-color images from the same instrument (NOAA-20 VIIRS for dates after December 2, 2026, otherwise MODIS Terra) of the same area. NASA receives the tile and dates when requested. Clouds, missing coverage and seasonal changes affect results.</p>
<div class=row><label>Latitude <input id=nlat10 type=number step=any value=28.5></label><label>Longitude <input id=nlon10 type=number step=any value=-80.7></label><button id=point10>Use Explorer point</button></div>
<div class=row><label>Earlier date <input type=date id=dateA10 value=2024-01-01></label><label>Later date <input type=date id=dateB10 value=2024-01-08></label><label>Zoom <select id=zoom10><option>5</option><option>6</option><option selected>7</option><option>8</option></select></label></div>
<button id=load10>Load and compare dates</button> <button id=meta10 hidden>Export tile references</button><p id=tiles10 role=status></p></details>`
let rev=0,meta
function clear(){
 rev++;meta=null;$('tiles10').textContent='';$('meta10').hidden=true;$('load10').disabled=false
}
window.resetSetup10=()=>{clear();$('zoom10').value='7';$('nlat10').value='28.5';$('nlon10').value='-80.7';$('dateA10').value='2024-01-01';$('dateB10').value='2024-01-08'}
$('point10').onclick=()=>{
 clear()
 if(!selected){$('tiles10').textContent='Select an event first.';return}
 $('nlat10').value=selected.lat;$('nlon10').value=selected.lon
}
for(const id of ['nlat10','nlon10','dateA10','dateB10','zoom10','beforePic','afterPic'])$(id).addEventListener('change',clear)
for(const id of ['compare','compareDemo','align8'])$(id).addEventListener('click',clear)
$('meta10').onclick=()=>{if(meta)saveJSON('nasa-tiles.json',meta)}
$('load10').onclick=async()=>{
 clear();const ticket=rev
 $('load10').disabled=true;$('pair').replaceChildren();$('saveMap').hidden=$('changes').hidden=true;$('changeResult').textContent=''
 try{
  const a=$('dateA10').value,b=$('dateB10').value
  if(a>=b)throw Error('Choose an earlier first date.')
  const viirs=b>'2026-12-02'
  if(viirs&&a<'2018-01-05')throw Error('Choose two dates in the NOAA-20 period or two earlier Terra dates.')
  const tiles=[a,b].map(d=>Observations.tile($('nlat10').valueAsNumber,$('nlon10').valueAsNumber,d,+$('zoom10').value,viirs))
  $('tiles10').textContent='Loading NASA imagery…'
  const images=await Promise.all(tiles.map(async t=>{
   const r=await fetch(t.url,{referrerPolicy:'no-referrer',credentials:'omit',signal:AbortSignal.timeout(20000)})
   if(!r.ok||!r.headers.get('content-type')?.startsWith('image/'))throw Error('No image returned. Try another date or use local imagery.')
   const blob=await r.blob()
   const im=await createImageBitmap(blob)
   const c=document.createElement('canvas');c.width=im.width;c.height=im.height;c.getContext('2d').drawImage(im,0,0);im.close()
   t.sha256=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await blob.arrayBuffer())),n=>n.toString(16).padStart(2,'0')).join('')
   return c
  }))
  if(ticket!==rev)return
  compareImages(...images)
  meta={provider:viirs?'NASA GIBS · NOAA-20 VIIRS':'NASA EOSDIS GIBS · MODIS Terra',tiles,loaded:new Date().toISOString(),threshold:+$('threshold').value}
  $('tiles10').textContent='NASA EOSDIS GIBS · '+a+' / '+b+' · west, south, east, north '+tiles[0].bounds.join(', ')+'. Verify coverage in both images below.'
  $('meta10').hidden=false
 }catch(e){if(ticket===rev)$('tiles10').textContent=e.message}
 finally{if(ticket===rev)$('load10').disabled=false}
}
})()
