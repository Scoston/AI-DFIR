'use strict'
;(()=>{
 const S=Sources11
 const guide='https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/OPERATIONS.md'
 const learn='<a style="color:#58e6ca" href="'+guide+'" rel=noreferrer target=_blank>Collector and privacy guide ↗</a>'
 $('research11').innerHTML=`
 <div class=row><h2>Source review</h2><span class=push>${learn}</span></div>
 <p>Review authorized channel exports and provider summaries locally. The report search does not contact hidden services, follow links or send text to translation providers.</p>
 <div class=skygrid><article><h2>Telegram</h2>
 <p>Choose a public channel export in Telegram Desktop JSON format. Confirm the handle against the original channel. Import stops the active watch and automatic translation.</p>
 <label>Public channel handle <input id=handle11 placeholder="@channel"></label><input aria-label="Telegram export" id=tg11 type=file accept=".json">
 <button class=primary id=read11>Import Telegram</button> <button id=sample11>Try training channel</button><output id=tgMsg11 role=status></output>
 <p>For ongoing collection, use a dedicated authorized bot with the local collector. Import its JSONL through Social monitor. Never paste a bot token here.</p>
 <button id=open11>Open social monitor</button></article>
 <article><h2>Dark-web intelligence reports</h2>
 <p>Search licensed provider summaries and STIX 2 report objects. No raw breach dumps or passwords. File contents are unverified.</p>
 <input type=file id=reports11 aria-label="Provider reports" accept=".json"><button id=load11>Load reports</button> <button id=test11>Try training reports</button>
 <div class=row><input id=search11 type=search placeholder="Search reports" aria-label="Search reports"><button id=clear11>Clear reports</button></div>
 <p id=msg11 role=status></p><div class=scrollBox id=results11></div></article></div>
 <article><h2>Reconstruct the social inbox</h2>
 <p>Choose a UTC cutoff to review retained observations by collection time, including earlier edits. Shared links and identical English drafts require review. They do not establish independence or intent.</p>
 <div class=row><label>As of UTC <input id=at11 type=datetime-local step=1></label><button id=rebuild11>Reconstruct</button><button id=all11>Show latest</button><button id=summary11>Export de-identified counts</button></div><p id=counts11 role=status></p>
 <div class=scrollBox id=timeline11></div></article>
 <article><h2>Redaction preview</h2><p>Paste a working copy. Review every result for names, addresses and missed identifiers. For image and video redaction use the local companion in the guide.</p>
 <textarea style="width:100%" id=raw11 aria-label="Text to redact" maxlength=50000></textarea><label>Additional terms separated by commas <input id=terms11></label>
 <button id=mask11>Mask common identifiers</button><pre style="white-space:pre-wrap;overflow-wrap:anywhere" id=out11></pre></article>`
 $('setup10').insertAdjacentHTML('afterbegin','<p>Telegram, Meta, TikTok, intelligence reports, team hosting and model testing · '+learn+'</p>')
 let cache=[],epoch=0,training=false
 async function read(id){
  const f=$(id).files[0]
  if(!f||f.size>10000000)throw Error('Select a JSON file up to 10 MB.')
  return JSON.parse(await f.text())
 }
 $('open11').onclick=()=>switchPanel('social9')
 $('read11').onclick=async()=>{
  const rev=epoch
  try{
   const d=await read('tg11')
   if(rev!==epoch)return
   const items=S.telegram(d,$('handle11').value)
   if(!items.length||items.length>10000)throw Error('Choose an export with 1–10,000 messages.')
   $('tgMsg11').textContent=window.receive11(items)+' new or revised links. Open Social monitor to review.'
  }catch(e){if(rev===epoch)$('tgMsg11').textContent=e instanceof SyntaxError?'Invalid JSON.':e.message}
 }
 $('sample11').onclick=()=>{
  const p=S.telegram({type:'public_channel',messages:[{type:'message',id:1,date_unixtime:'1781449200',text:'Training notice. Ferry service is suspended.'}]},'training')[0]
  Object.assign(p,{type:'Training',link:'https://example.invalid/telegram/1',collected:'2026-06-14T15:01:00Z'})
  window.receive11([p,{...p,text:'Training correction. Ferry service is delayed.',collected:'2026-06-14T15:06:00Z'}])
  $('at11').value='2026-06-14T15:03:00';$('tgMsg11').textContent='Fictional edit at 15:06 UTC. Compare the 15:03 view below with Show latest.';timeline()
 }
 function search(){
  const hits=S.find(cache,$('search11').value),box=$('results11')
  box.replaceChildren();$('msg11').textContent=(training?'Synthetic exercise · ':'')+hits.length+' of '+cache.length+' reports · first 100 shown'
  for(const r of hits.slice(0,100)){
   const d=document.createElement('details'),s=document.createElement('summary'),p=document.createElement('p')
   s.textContent=r.title+' · '+r.published.slice(0,10)
   p.textContent=r.provider+' · '+r.id+' · '+r.summary
   d.append(s,p);box.append(d)
  }
 }
 $('search11').oninput=search
 $('clear11').onclick=()=>{epoch++;cache=[];training=false;$('search11').value=$('reports11').value='';search()}
 $('test11').onclick=()=>{
  $('clear11').onclick();training=true;cache=['Harbor supplier','Transit provider'].map((v,i)=>({title:v+' · fictional mention',summary:'Unverified provider alert. Confirm independently.',published:'2026-06-14T12:00:00Z',provider:'Exercise',id:'T'+i}));search()
 }
 $('load11').onclick=async()=>{
  const rev=++epoch
  try{const input=await read('reports11');if(rev!==epoch)return
   cache=S.reports(input);training=false;$('search11').value='';search()
  }catch(e){if(rev===epoch){cache=[];search();$('msg11').textContent=e instanceof SyntaxError?'Invalid JSON.':e.message}}
 }
 function timeline(){
  const at=$('at11').value
  const list=S.asOf(window.inbox11(),at?Date.parse(at+'Z'):Infinity)
  const {shared,parallel}=S.review(list)
  const linked=new Set(shared.flat()),translated=new Set(parallel.flat())
  const box=$('timeline11');box.replaceChildren()
  for(const p of list){
   const el=document.createElement('p')
   el.textContent=[p.collected,p.type,p.author,linked.has(p)?'Shared reference':'',translated.has(p)?'Matching English':'',p.text].filter(Boolean).join(' · ');box.append(el)
  }
  $('counts11').textContent=list.length+(list.length===1?' observation · ':' observations · ')+shared.length+' shared links · '+parallel.length+' cross-language matches · retained observations only'+(window.inbox11().some(p=>p.truncated)?' · earlier revisions discarded':'')
  return {cutoff:at?at+'Z':'latest',observations:list.length,sharedLinks:shared.length,crossLanguageGroups:parallel.length,training:list.some(p=>p.type==='Training'),scope:'Retained observations only. Unverified.'}
 }
 window.timeline11=timeline
 $('rebuild11').onclick=timeline;$('all11').onclick=()=>{$('at11').value='';timeline()}
 $('summary11').onclick=()=>saveJSON('timeline-counts.json',timeline())
 $('raw11').oninput=$('terms11').oninput=()=>{$('out11').textContent=''}
 $('mask11').onclick=()=>{
  let s=S.redact($('raw11').value)
  for(const t of $('terms11').value.split(',').map(s=>s.trim()).filter(Boolean).slice(0,50))s=s.replaceAll(t,'[withheld]')
  $('out11').textContent=s
 }
 window.clear11=()=>{$('clear11').onclick();for(const id of ['handle11','tg11','raw11','terms11','at11'])$(id).value=''
  for(const id of ['tgMsg11','out11','counts11','timeline11'])$(id).textContent=''}
})()
