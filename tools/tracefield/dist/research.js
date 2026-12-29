'use strict'
;(()=>{
 const archive=window.archive11=Ledger.create()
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
 <div class=row><label>As of UTC <input id=at11 type=datetime-local step=1></label><label>Effective UTC <input id=valid20 type=datetime-local step=1></label><label>Ingested by UTC <input id=entered20 type=datetime-local step=1></label><button id=rebuild11>Reconstruct</button><button id=all11>Show latest</button><button id=summary11>Export de-identified counts</button></div><p id=counts11 role=status></p>
 <p>Session archive · 10,000 observations or 9.5 MB. New batches stop at capacity. Export before clearing or leaving. Conflicting ties remain visible. Effective time falls back to publication if absent. Imported ingestion timestamps are asserted by the file. Keep original files separately.</p>
 <button id=archiveExport>Export observations with identifiers</button>
 <h2>Compare report origins</h2><button id=exampleOrigin>Try related reports</button><div class=row><label>First report <select id=firstOrigin style="max-width:240px"></select></label><label>Second report <select id=secondOrigin style="max-width:240px"></select></label><button id=compareOrigin>Compare origins</button></div>
 <p id=originResult role=status></p><p>The experimental model uses links, wording and bulletin attribution. Trace each report to the original witness or document before counting it as independent. Shared wording can be boilerplate.</p>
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
  $('valid20').value=$('entered20').value='';$('at11').value='2026-06-14T15:03:00';$('tgMsg11').textContent='Fictional edit at 15:06 UTC. Compare the 15:03 view below with Show latest.';timeline()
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
  const readTime=id=>$(id).value?Date.parse($(id).value+'Z'):Infinity
  const list=archive.asOf(readTime('at11'),readTime('valid20'),readTime('entered20'))
  const active=new Map(window.inbox11().map(p=>[p.link,p]))
  if(!at)list.forEach((p,i)=>{const q=active.get(p.link);if(q?.collected===p.collected&&q.text===p.text&&q.english)list[i]={...p,english:q.english}})
  $('originResult').textContent=''
  for(const id of ['firstOrigin','secondOrigin']){
   const select=$(id);select.replaceChildren()
   list.forEach((p,i)=>select.add(new Option((i+1)+' · '+p.author+' · '+p.text.slice(0,48),i)))
  }
  if(list.length>1)$('secondOrigin').selectedIndex=1
  $('compareOrigin').onclick=()=>{
   try{const r=Ledger.compare(list[$('firstOrigin').value],list[$('secondOrigin').value])
    $('originResult').textContent=[r.verdict,...r.signals,r.modelFlag?'Model flagged':'Model did not flag','Independence unverified'].join(' · ')
   }catch(e){$('originResult').textContent=e.message}
  }
  const {shared,parallel,graph}=S.review(list)
  const linked=new Set(shared.flat()),translated=new Set(parallel.flat())
  const box=$('timeline11');box.replaceChildren()
  for(const p of list){
   const el=document.createElement('p')
   el.textContent=[p.collision?'CONFLICT · equal collection time':'',p.collected,p.type,p.author,linked.has(p)?'Shared reference':'',translated.has(p)?'Matching English':'',p.text].filter(Boolean).join(' · ');box.append(el)
  }
  $('counts11').textContent=list.length+(list.length===1?' observation · ':' observations · ')+shared.length+(shared.length===1?' shared link · ':' shared links · ')+parallel.length+' cross-language matches · '+archive.count()+' archived observations'+' · '+graph.families.size+(graph.families.size===1?' potential family · ':' potential families · ')+list.filter(p=>p.collision).length+' tied observations'
  return {effective:$('valid20').value,entered:$('entered20').value,families:graph.families.size,collisions:list.filter(p=>p.collision).length,cutoff:at?at+'Z':'latest',observations:list.length,sharedLinks:shared.length,crossLanguageGroups:parallel.length,training:list.some(p=>p.type==='Training'),scope:'Retained observations only. Unverified.'}
 }
 $('exampleOrigin').onclick=()=>{
  const posts=['Harbor service delayed','New schedule via bulletin'].map((text,i)=>({type:'Training',kind:'Post',author:'Exercise '+(i+1),time:'2026-02-01T12:00:00Z',collected:'2026-02-01T12:0'+i+':00Z',text:text+' https://example.invalid/bulletin',link:'https://example.invalid/report/'+i,language:'en'}))
  try{
   window.receive11(posts);$('valid20').value=$('entered20').value=$('at11').value='';timeline()
   const list=archive.asOf(Infinity)
   for(const [i,id] of ['firstOrigin','secondOrigin'].entries())$(id).selectedIndex=list.findIndex(p=>p.link===posts[i].link)
   $('compareOrigin').click()
  }catch(e){$('originResult').textContent=e.message}
 }
 $('archiveExport').onclick=()=>saveJSON('observations.json',archive.export())
 window.timeline11=timeline
 $('rebuild11').onclick=timeline;$('all11').onclick=()=>{$('valid20').value=$('entered20').value=$('at11').value='';timeline()}
 $('summary11').onclick=()=>saveJSON('timeline-counts.json',timeline())
 $('raw11').oninput=$('terms11').oninput=()=>{$('out11').textContent=''}
 $('mask11').onclick=()=>{
  let s=S.redact($('raw11').value)
  for(const t of $('terms11').value.split(',').map(s=>s.trim()).filter(Boolean).slice(0,50))s=s.replaceAll(t,'[withheld]')
  $('out11').textContent=s
 }
 window.clear11=()=>{$('valid20').value=$('entered20').value='';timeline();$('clear11').onclick();for(const id of ['handle11','tg11','raw11','terms11','at11'])$(id).value=''
  for(const id of ['tgMsg11','out11','counts11','timeline11'])$(id).textContent=''}
})()
