'use strict'
function directLink(value){
 const u=new URL(value)
 if(u.protocol!=='https:'||u.username||u.password)throw Error('Use a direct HTTPS audio address without credentials.')
 if(/(^|\.)(broadcastify\.com|openmhz\.com)$/i.test(u.hostname))throw Error('Please use the provider links for these stations.')
 return u.href
}
function redactContact(s){
 return s.replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/gi,'[email removed]').replace(/(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b/g,'[phone removed]')
}
function validateCall(r){
 if(!r||!['Sample','Recording','Stream','External'].includes(r.kind)||![r.channel,r.text].every(v=>typeof v==='string'&&v.trim())||r.channel.length>140||r.text.length>2000)throw Error('Enter a channel and an observation.')
 const date=v=>typeof v==='string'&&/^\d{4}-\d\d-\d\dT/.test(v)&&v.endsWith('Z')&&Number.isFinite(Date.parse(v))
 if(!date(r.heard)||r.start!=null&&!date(r.start)||r.offset!=null&&(!Number.isFinite(r.offset)||r.offset<0||r.offset>31536000)||r.digest!=null&&!/^[a-f0-9]{64}$/.test(r.digest))throw Error('Check the radio log timestamps and digest.')
 return {kind:r.kind,channel:r.channel.trim(),text:r.text.trim(),heard:r.heard,start:r.start||null,offset:r.offset??null,digest:r.digest||null}
}
function detailCall(r){
 const offset=r.offset==null?'':' · file +'+r.offset.toFixed(2)+' s'
 const dt=r.start&&r.offset!=null?' · estimated recording time '+new Date(Date.parse(r.start)+r.offset*1000).toISOString():''
 return r.kind+' · '+r.channel+' · marked '+r.heard+offset+dt
}
if(typeof module!=='undefined')module.exports={validateCall,directLink,detailCall,redactContact}
else {
 const player=$('player'),status=$('signal'),feedback=$('feedback')
 const stations=[
 ['OpenMHz','Police and fire systems across the US','https://openmhz.com/'],
 ['Broadcastify','Browse the public radio directory','https://www.broadcastify.com/listen/'],
 ['Manatee County Sheriff','Florida · law enforcement dispatch','https://www.broadcastify.com/listen/feed/45531'],
 ['Volusia County Fire and EMS','Florida · fire and EMS dispatch','https://www.broadcastify.com/listen/feed/1709']]
 let calls=[],kind='External',blob=null,digest=null,marker=null,busy=false,seq=0,unsaved=false
 function safe(fn){return async e=>{feedback.textContent='';try{await fn(e)}catch(err){feedback.textContent=err.message}}}
 function clearMark(){marker=null;$('marked').textContent=''}
 function disconnect(){
  seq++;player.pause();player.removeAttribute('src');player.load()
  if(blob)URL.revokeObjectURL(blob)
  blob=null;kind='External';digest=null;busy=false;clearMark();$('startUTC').value='';$('startUTC').disabled=true
  $('rewind').disabled=true;$('channel').value='';drawRadio();status.textContent='Disconnected. You can log an external channel manually.'
 }
 function setSource(type,label,url){
  kind=type;$('channel').value=label;player.src=url
  $('startUTC').disabled=type!=='Recording';$('rewind').disabled=type==='Stream';drawRadio()
 }
 for(const [label,sub,url] of stations){
  let a=document.createElement('a');a.href=url;a.rel='noopener noreferrer';a.target='_blank'
  a.innerHTML=esc(label)+' ↗<small>'+esc(sub)+'</small>'
  a.onclick=()=>{disconnect();$('channel').value=label;status.textContent='External player · log a listening time manually. No audio is copied.'}
  $('stations').append(a)
 }
 $('startUTC').disabled=$('rewind').disabled=true
 $('stop').onclick=()=>{disconnect();$('stream').value=''}
 $('tune').onclick=safe(async()=>{
  let u=directLink($('stream').value);disconnect();setSource('Stream',new URL(u).hostname,u);status.textContent='Connecting…';await player.play()
 })
 $('example').onclick=safe(async()=>{disconnect();setSource('Sample','Training · bridge inspection',window.sampleRadio);status.textContent='Synthetic exercise · listen for a correction.';await player.play()})
 player.onplaying=()=>{status.textContent=kind==='Sample'?'Synthetic exercise · listen for a correction.':kind==='Recording'?'Local recording · playback time is relative to the file.':'Playing direct stream · provider delay unknown.'}
 player.onerror=()=>{if(player.hasAttribute('src'))status.textContent='Audio unavailable. Check the format or open the provider player.'}
 $('rewind').onclick=()=>{if(player.readyState)player.currentTime=Math.max(0,player.currentTime-5)}
 $('clip').onclick=()=>$('recording').click()
 $('recording').onchange=safe(async e=>{
  let file=e.target.files[0];e.target.value='';if(!file)return
  if(file.size>100000000||!file.type.startsWith('audio/'))throw Error('Choose an audio recording up to 100 MB.')
  disconnect();busy=true;const ticket=seq;status.textContent='Hashing the recording locally…'
  try{
   const hash=await crypto.subtle.digest('SHA-256',await file.arrayBuffer())
   if(ticket!==seq)return
   digest=Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('')
   blob=URL.createObjectURL(file);setSource('Recording','',blob);status.textContent='Ready. Enter the channel label. SHA-256 '+digest
  }finally{if(ticket===seq)busy=false}
 })
 function capture(){
  if(busy)throw Error('Wait for hashing to finish.')
  if(kind!=='External'&&(!player.readyState||player.error))throw Error('Wait until audio is ready or disconnect to enter an external observation.')
  marker={heard:new Date().toISOString(),offset:['Recording','Sample'].includes(kind)?player.currentTime:null}
  $('marked').textContent=marker.heard+(marker.offset==null?'':' · +'+marker.offset.toFixed(2)+' s')
 }
 $('mark').onclick=safe(capture)
 $('observation').oninput=()=>{window.radioDirty=unsaved||!!$('observation').value}
 $('redact').onclick=()=>{let o=$('observation');o.value=redactContact(o.value);o.oninput();feedback.textContent='Check manually for names, addresses and missed identifiers before sharing.'}
 $('saveCall').onclick=safe(()=>{
  if(calls.length>=500)throw Error('Log limit reached. Export before starting a new session.')
  if(!marker)capture()
  const start=kind==='Recording'&&$('startUTC').value?new Date($('startUTC').value+'Z').toISOString():null
  calls.unshift(validateCall({...marker,start,kind,digest,channel:$('channel').value,text:$('observation').value}))
  $('observation').value='';clearMark();window.radioDirty=unsaved=true;feedback.textContent='Saved locally. Use Export log to keep the entry.';drawRadio()
 })
 window.drawRadio=function(){
  $('target').textContent=selected?'Selected event · '+selected.title:'Select an event in Explorer to link observations.'
  $('total').textContent=calls.length+' / 500'
  $('entries').replaceChildren()
  for(let c of calls){
   let item=document.createElement('div')
   item.innerHTML='<small>'+esc(detailCall(c))+'</small><p>'+esc(c.text)+'</p>'+(c.digest?'<code>'+esc(c.digest)+'</code><br>':'')
   if(c.offset!=null&&((kind==='Sample'&&c.kind==='Sample')||(digest&&digest===c.digest)))control(item,'Seek',()=>{player.currentTime=c.offset;return player.play()})
   control(item,'Add correction',()=>{
    if($('observation').value.trim()){feedback.textContent='Save or clear the current draft first.';return}
    if($('channel').value.trim()!==c.channel){feedback.textContent='Select the original channel or enter its label before correcting.';return}
    clearMark();capture();$('observation').value='Correction to entry marked '+c.heard+' — ';$('observation').oninput();$('observation').focus()
   })
   if(selected)control(item,'Link to selected event',()=>{
    const line='[Unverified radio] '+detailCall(c)+'\n'+c.text+(c.digest?'\nSHA-256 '+c.digest:'')
    if(selected.note.includes(line)){feedback.textContent='Already linked.';return}
    selected.note+=(selected.note?'\n':'')+line;selected.review='Unreviewed';change('Linked radio note');render();feedback.textContent='Copied to '+selected.title+'. Review reset. Event time and coordinates unchanged.'
   })
   $('entries').append(item)
  }
 }
 $('exportRadio').onclick=()=>{if(!saveJSON('TraceField-radio.json',{format:'tracefield-radio-1',calls}))return;unsaved=false;window.radioDirty=!!$('observation').value}
 $('importRadio').onclick=()=>$('logFile').click()
 $('logFile').onchange=safe(async e=>{
  const f=e.target.files[0];e.target.value='';if(!f)return
  if(f.size>10000000)throw Error('Maximum 10 MB.')
  const d=JSON.parse(await f.text())
  if(d.format!=='tracefield-radio-1'||!Array.isArray(d.calls)||d.calls.length>500)throw Error('Expected a TraceField radio log.')
  let items=d.calls.map(validateCall)
  if(calls.length&&!confirm('Replace this radio log? Cancel to export it first.'))return
  calls=items;unsaved=false;window.radioDirty=!!$('observation').value;drawRadio();feedback.textContent='Imported entries are unverified.'
 })
}
