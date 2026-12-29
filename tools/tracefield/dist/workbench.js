'use strict'
let panel='map'
function switchPanel(name){
 if(panel==='air40'&&name!==panel)window.stopAir40?.()
 if(panel==='ships1'&&name!==panel)window.stopShip?.()
 if(panel==='faces1'&&name!==panel)window.leaveFace1?.()
 if(panel==="social9"&&name!=="social9")window.stopMic9?.()
 if(panel==='lab'&&name!=='lab')window.stopAV8?.()
 if(panel==='video7'&&name!=='video7')$('player7').pause()
 if(panel==="radio"&&name!=="radio")$("player").pause()
 window.pauseReplay?.();panel=name
 for(const b of $('tabs').querySelectorAll('button')){
 $(b.dataset.view).hidden=b.dataset.view!==name
 b.classList.toggle('active',b.dataset.view===name)
 }
 refreshPanel()
}
function refreshPanel(){
 if(panel==='air40')window.openAir40?.()
 if(panel==='research11')window.timeline11?.()
 if(panel==='sky8')window.openSky8?.()
 if(panel==='geo8')window.viewGeo8?.()
 if(panel==='radio')window.drawRadio?.()
 if(panel==='brief'){$('reportPreview').textContent='';briefing()}
 if(panel==='reviewLab')window.reviewCase?.()
 if(panel==='video7'||panel==='photo7')window.refreshMedia7?.(panel)
 if(panel==='desk')window.drawDesk?.()
 if(panel==='graph'){
 window.showNetwork?.()
 $('nodes').innerHTML=groups(shown).map(group=>`<article><b class=mint>${esc(group[0].origin)}</b> · ${group.length} report(s)${group.length>1?' · Check dependence':''}${group.map(r=>`<div class=branch>${esc(r.source)} → <button data-row="${shown.indexOf(r)}">${esc(r.title)} · ${stamp(r)} UTC</button></div>`).join('')}</article>`).join('')||'No matching events.'
 }
 if(panel==='audit')$('history').innerHTML=trail.slice().reverse().map(r=>`<div><time>${esc(r.time)}</time> · ${esc(r.action)}</div>`).join('')
}
$('tabs').onclick=e=>{if(e.target.dataset.view)switchPanel(e.target.dataset.view)}
$('nodes').onclick=e=>{if(e.target.dataset.row!=null){switchPanel('map');choose(shown[+e.target.dataset.row])}}
function reviewExport8(name){
 const cfg=rows.find(r=>r.project)?.project
 const people=new Set(rows.flatMap(r=>r.links.flatMap(x=>[x.from,x.to])).filter(n=>n.type==='Person').map(n=>n.id))
 const msg=[name,'Case classification · '+(cfg?.level||'Restricted'),rows.length+' events with coordinates · '+people.size+' person IDs · '+rows.reduce((n,r)=>n+r.media.length,0)+' file references',cfg?.hold?'Preservation hold is active. Retain originals.':'','Review the destination, precise locations, notes, identifiers, recorded media and any private answer keys. Export only if authorized.'].filter(Boolean).join('\n')
 return confirm(msg)
}
function saveJSON(name,data){
 if(!reviewExport8(name))return false
 let el=document.createElement('a');el.href=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}));el.download=name;el.click();setTimeout(()=>URL.revokeObjectURL(el.href),15000);return true
}
$('stix').onclick=()=>{if(shown.length)saveJSON('tracefield-stix.json',bundle(shown));else $('notice').textContent='No events to export.'}
$('geo').onclick=()=>saveJSON('tracefield.geojson',{type:'FeatureCollection',features:shown.map(({lat,lon,links,project,...properties})=>({type:'Feature',geometry:{type:'Point',coordinates:[lon,lat]},properties}))})
function addRows(items,source){
 if(!items.length||items.length+rows.length>2000)throw Error('No usable points or the combined case exceeds 2,000 records.')
 Net.validate([...rows,...items]);window.endReplay?.();rows.push(...items);selected=items[0];mode=mode.includes('ynthetic')||source.includes('ynthetic')?'Mixed · includes synthetic data':'Working case'
 change('Added '+items.length+' from '+source);layers();$('query').value='';$('status').selectedIndex=0;fit();render();switchPanel('map');$('notice').textContent='Added '+items.length+' events. Export to keep your work.'
}
function guarded(fn){return async e=>{try{$('notice').textContent='';await fn(e)}catch(err){$('notice').textContent=err.message}}}
$('combine').onclick=$('transport').onclick=()=>$('merge').click()
$('merge').onchange=guarded(async e=>{
 let f=e.target.files[0];e.target.value='';if(!f)return
 if(f.size>25000000)throw Error('Maximum file size is 25 MB.')
 let s=await f.text()
 if(/\.(txt|tle)$/i.test(f.name)){addRows(orbits(s,new Date()).map(normalize),'TLE');return}
 let d=JSON.parse(s);addRows(parse(d),String(d.mode||f.name))
})
for(const [id,src] of Object.entries({nasa:'https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=100',quake:'https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson'})){
 $(id).onclick=guarded(async()=>{
 let rev=revision;$('notice').textContent='Fetching public observations…'
 let r=await fetch(src,{signal:AbortSignal.timeout(15000),credentials:'omit',referrerPolicy:'no-referrer'});if(!r.ok)throw Error('Provider unavailable. Try file import.')
 let items=parse(await r.json(),id==='quake')
 if(rev!==revision)throw Error('Case changed while fetching. Please retry.')
 addRows(items,id==='quake'?'USGS':'NASA EONET')
 })
}
$('verify').onclick=()=>$('proof').click()
$('proof').onchange=guarded(async e=>{
 let f=e.target.files[0];e.target.value='';$('result').textContent='';if(!f)return
 if(f.size>1e8)throw Error('Maximum 100 MB.')
 let hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await f.arrayBuffer())),b=>b.toString(16).padStart(2,'0')).join('')
 let matching=rows.filter(r=>r.media.some(m=>m.sha256===hash))
 $('result').textContent=(matching.length?'Digest matches: '+matching.map(r=>r.title).join(', '):'No matching digest.')+' · '+hash
})
function control(m,title,fn){let b=document.createElement('button');b.textContent=title;b.onclick=guarded(fn);m.append(b)}
function mediaControls(m,el,r,file){
 for(let speed of [.5,1,1.5])control(m,speed+'×',()=>el.playbackRate=speed)
 if(el.tagName!=='VIDEO')return
 for(let dt of [-.1,.1])control(m,(dt>0?'+':'')+dt+' s',()=>{el.pause();el.currentTime=Math.max(0,el.currentTime+dt)})
 let label=document.createElement('label'),slider=document.createElement('input')
 label.textContent='Viewing contrast · preview only';slider.type='range';slider.min=50;slider.max=220;slider.value=100;slider.oninput=()=>el.style.filter='contrast('+slider.value+'%)';label.append(slider);m.append(label)
 control(m,'Save unfiltered frame',()=>{
 if(!el.videoWidth)throw Error('Wait for the video to load.')
 el.pause();let c=document.createElement('canvas');c.width=el.videoWidth;c.height=el.videoHeight;c.getContext('2d').drawImage(el,0,0)
 if(!reviewExport8('Video frame'))return;let a=document.createElement('a');a.href=c.toDataURL();a.download='frame-'+el.currentTime.toFixed(3)+'s.png';a.click();change('Derived frame at '+el.currentTime.toFixed(3)+'s from '+file.name)
 })
}
function audioControls(m,el,samples,rate){
 let times=impulses(samples,rate),p=document.createElement('p');p.textContent=times.length+' candidate audio transients · first 30 shown. These are amplitude changes, not firearm or caliber identification.';m.append(p)
 for(let t of times.slice(0,30))control(m,t.toFixed(2)+' s',()=>{el.pause();el.currentTime=t})
}
let version=null,token='',sharedRevision=null,gateway11=false
function workspaceHeaders(key){return gateway11?{'X-TraceField':'workspace'}:{Authorization:'Bearer '+key}}
for(const kind of ['approve','summary'])$(kind+'6').onclick=guarded(async()=>{
 if(!token||token!==$('key').value||revision!==sharedRevision||dirty)throw Error('Load the current shared revision first.')
 const rev=version
 if(kind==='approve'&&!confirm('Record your peer sign-off on shared revision '+rev+'?'))return
 const result=await fetch('/team/'+kind+'?revision='+rev,{method:kind==='approve'?'PUT':'GET',headers:workspaceHeaders(token),cache:'no-store'})
 if(!result.ok)throw Error('Review refused. Verify the revision, independent editor and disclosure requirements.')
 const value=await result.json()
 if(rev!==version||revision!==sharedRevision)return
 if(kind==='summary')saveJSON('approved-counts.json',value)
 $('report').textContent=JSON.stringify(value,null,2)
})
if(location.protocol!=='file:'&&(['localhost','127.0.0.1'].includes(location.hostname)||location.pathname==='/team-workspace'))fetch('/team/info').then(r=>r.json()).then(d=>{
 if(d.service!=='TraceField')return
 $('teamtab').hidden=false;gateway11=!!d.gateway
 if(gateway11){$('key').value='gateway';$('key').parentElement.hidden=true;$('logout').textContent='Clear local workspace'}
}).catch(()=>{})
$('logout').onclick=()=>{version=null;token='';$('key').value='';$('report').textContent='';location.reload()}
for(let action of ['push','pull','log'])$(action).onclick=guarded(async()=>{
 let key=$('key').value
 if(!key)throw Error('Enter your server token.')
 if(action==='push'&&(version===null||token!==key))throw Error('Load a team case with this token first.')
 if(action==='push'&&!confirm('Upload all case metadata, notes and digests to the team server?'))return
 let rev=revision
 let res=await fetch(action==='log'?'/team/log':'/team/case',{method:action==='push'?'PUT':'GET',headers:{...workspaceHeaders(key),'Content-Type':'application/json'},body:action==='push'?JSON.stringify({version,events:rows,mode,trail}):undefined,cache:'no-store'})
 if(!res.ok)throw Error('Team server returned '+res.status+(res.status===409?' · Reload before saving.':''))
 let d=await res.json()
 if(action==='log'){$('report').textContent=JSON.stringify(d,null,2);return}
 if(rev!==revision||key!==$('key').value)throw Error('Local state changed. Reload the shared version.')
 if(action==='pull'&&token&&token!==key)throw Error('Open a fresh tab before changing team credentials.')
 if(action==='pull'&&!replace(parse(d),d.mode||'Team case',d.trail))return
 token=key;version=d.version;sharedRevision=revision;dirty=false;$('report').textContent='Shared revision '+version+' · '+(d.approvedBy?'Signed off by '+d.approvedBy:'Awaiting independent sign-off');$('notice').textContent='Shared revision '+version
})
function languageTools(){
 const area=$('notes')
 if(!area)return
 const box=document.createElement('details')
 box.innerHTML='<summary>English translation &amp; speech workflow</summary><p>Translate notes on supported browsers. The browser may download a language model. Review the draft against the original. For audio or video, attach the recording, export the case and use the <a target="_blank" rel="noreferrer" href="https://github.com/Scoston/AI-DFIR/tree/feature/tracefield/tools/tracefield">local Whisper companion</a>. Import its output as a case.</p>'
 area.after(box)
 if(!('Translator' in window)){box.append('On-device translation unavailable in this browser.');return}
 const lang=document.createElement('select')
 lang.setAttribute('aria-label','Source language')
 for(let [code,name] of Object.entries({es:'Spanish',fr:'French',de:'German',pt:'Portuguese',it:'Italian',el:'Greek',ru:'Russian',ar:'Arabic',ja:'Japanese',zh:'Chinese'}))lang.add(new Option(name,code))
 box.append(lang)
 control(box,'Translate notes to English',async()=>{
 const original=area.value,src=lang.value
 if(!original.trim())throw Error('Enter notes first.')
 const translator=await Translator.create({sourceLanguage:src,targetLanguage:'en'})
 try{
 let translation=await translator.translate(original)
 if(!area.isConnected||area.value!==original)return
 area.value+='\n[Unverified '+src+' → English]\n'+translation
 selected.note=area.value;selected.review='Unreviewed';$('review').value='Unreviewed';change('Translation draft')
 }finally{translator.destroy()}
 })
}
languageTools()
function briefing(){
 let sets=groups(shown),dupes=sets.filter(g=>g.length>1),media=new Set(shown.flatMap(r=>r.media.map(m=>m.sha256)))
 const stats=[['Events',shown.length],['Origin labels',sets.length],['Shared labels',dupes.length],['Distinct digests',media.size],...reviews.map(v=>[v,shown.filter(r=>r.review===v).length])]
 $('summary').innerHTML=stats.map(([k,v])=>'<article><small>'+k+'</small><h1 class=mint>'+v+'</h1></article>').join('')
 $('insights').textContent=shown.length?stamp(shown.at(-1))+' to '+stamp(shown[0])+' UTC. '+(dupes.length?'Check the original reporting behind '+dupes[0][0].origin+' ('+dupes[0].length+' records).':'No repeated origin labels found.'):'No matching records.'
 $('drafted').textContent=''
 $('draft').hidden=!('Summarizer' in window)||!shown.length
 const literal=v=>String(v).replace(/[\r\n]+/g,' ').replace(/[^\p{L}\p{N}\s.,:·-]/gu,c=>'\\'+c)
 $('briefing').onclick=()=>{
 const result=['# TraceField review',literal(mode),new Date().toISOString(),...stats.map(([k,v])=>'- '+k+' — '+v),'## Events',...shown.flatMap(r=>['### '+literal(r.title),stamp(r)+' UTC · '+r.review+' · '+r.lat+', '+r.lon,'Source — '+literal(r.source),'Origin — '+literal(r.origin),literal(r.note),...r.media.map(m=>literal(m.name)+' · SHA-256 '+literal(m.sha256))])]
 if(!reviewExport8('Review.md'))return;let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([result.join('\n\n')],{type:'text/markdown'}));a.download='Review.md';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),20000)
 }
 $('draft').onclick=guarded(async()=>{
 let snapshot=shown
 let engine=await Summarizer.create({type:'key-points',format:'plain-text',length:'short'})
 try{let draft=await engine.summarize(snapshot.slice(0,20).map(r=>stamp(r)+' '+r.title.slice(0,150)+' '+r.note.slice(0,200)).join('\n'))
 if(shown===snapshot)$('drafted').textContent='Unverified AI draft · up to 20 latest filtered records · titles and notes truncated\n'+draft
 }finally{engine.destroy()}
 })
}
