'use strict'
;(()=>{
const S=Social9
$('social9').innerHTML=`
<style>#social9 article{min-width:0;overflow-wrap:anywhere}#social9 textarea{width:100%;min-height:72px}#social9 output{white-space:pre-wrap;display:block;margin:10px 0}#feed9{max-height:570px;overflow:auto}#feed9 button{display:block;text-align:left;width:100%;margin:4px 0;white-space:normal}#feed9 [aria-pressed=true]{border-color:#58e6ca}#post9{white-space:pre-wrap}#social9 a{color:#58e6ca}</style>
<div class=row><h2>Social monitor</h2><small class="mint push" id=count9>0 / 200 recent items</small></div>
<p>Public results only. Posts and video links stay in this tab until exported or added to a case. Open footage at its source. Publication time does not establish capture time.</p>
<div class=row><label>Source <select id=provider9><option>Bluesky</option><option>Mastodon</option><option>YouTube</option></select></label><label><span id=hint9>Account handle</span> <input id=query9 value="bsky.app" maxlength=100></label><input id=key9 type=password placeholder="Restricted YouTube API key" aria-label="YouTube API key" autocomplete=off hidden>
<button class=primary id=get9>Fetch latest</button><button id=watch9>Watch every 90 s</button><button id=sample9>Try sample</button></div>
<output id=status9 role=status>Watching is off. Requests go directly to the provider. Watching pauses when this browser tab is hidden.</output>
<div class=row><button id=help10>Setup and YouTube key</button><label>Keyword alert <input id=alert10 maxlength=100 placeholder="e.g. port closure"></label><button id=brief10>Export count summary</button></div>
<output id=insight10 role=status></output><details><summary>Repeated wording and source review</summary><div id=groups10></div></details>
<details><summary>Import a collector log or authorized posts</summary><p>Use collector JSONL or a JSON posts file in the setup guide format. Import only material you may retain. Import turns off incoming translation. It keeps up to 200 source links and five earlier versions per link.</p>
<label>Independent final SHA-256, optional for logs <input id=root10 size=32></label><input id=file10 type=file accept=".json,.jsonl"><button id=import10>Inspect and import</button><output id=result10></output></details>
<div class=skygrid><article><h2>Inbox</h2><div class=row><input id=filter9 placeholder="Filter text or author" aria-label="Filter posts"><label><input id=filmOnly9 type=checkbox> Video / live only</label><button id=save9>Export inbox</button><button id=clear9>Clear</button></div><div id=feed9></div></article>
<article><h2>Review source</h2><div id=post9>Select a result or try the sample.</div><details id=edits10 hidden><summary>Earlier observations</summary><output id=history10></output></details><output id=english9 class=mint></output>
<div class=row><button id=translate9>Translate selected</button><button id=copy9>Use original below</button></div>
<details><summary>Promote to Explorer</summary><p>Give an independently checked location. Leave unlocated posts in the inbox.</p>
<label>Latitude <input id=lat9 type=number step=any></label> <label>Longitude <input id=lon9 type=number step=any></label>
<label>Location evidence<textarea id=why9 maxlength=1000></textarea></label><button id=add9>Add unreviewed event</button></details><output id=err9 role=status></output></article></div>
<article><h2>Footage viewer</h2><p>Use an authorized direct HTTPS stream in a browser-supported format. Playback contacts the provider. No recording or automatic audio capture. For English captions on authorized audio see the <a href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/SOCIAL.md" target=_blank rel=noreferrer>local streaming guide</a>.</p>
<div class=row><input type=url id=stream9 placeholder="https://…" aria-label="Direct live video URL"><button id=play9>Load stream</button><button id=unload9>Disconnect</button></div><video style="width:100%" controls playsinline id=viewer9></video><output id=viewMsg9></output></article>
<article><h2>English translation</h2>
<p>Choose the source language for untagged posts, pasted text and speech. Tagged posts use their declared language. Check every draft against the original.</p>
<div class=row><label>Source language <select id=lang9></select></label><label>Engine <select id=engine9><option>On device</option><option>MyMemory</option></select></label>
<button id=auto9>Enable incoming translation</button><button id=mic9>Start local microphone</button></div>
<p>On-device translation requires supported desktop browsers and language packs. MyMemory sends text to a third party after confirmation, up to 500 UTF-8 bytes per item. Only use public material. Microphone captions require local recognition and translation, with permission.</p>
<output id=state9 role=status></output><label>Original text<textarea id=raw9 maxlength=5000></textarea></label><button id=manual9>Translate text</button>
<output id=draft9 class=mint></output><output id=captions9></output></article>`
const languages={es:'Spanish',fr:'French',pt:'Portuguese',de:'German',it:'Italian',ru:'Russian',uk:'Ukrainian',ar:'Arabic',zh:'Chinese',ja:'Japanese',ko:'Korean',hi:'Hindi',tr:'Turkish',nl:'Dutch',pl:'Polish',he:'Hebrew',vi:'Vietnamese',id:'Indonesian',fa:'Persian',en:'English'}
$('lang9').innerHTML=Object.entries(languages).map(([k,v])=>'<option value="'+k+'">'+v+'</option>').join('')
let items=[],current=null,timer,controller,auto=false,session=0,models=new Map(),mic,queue=Promise.resolve(),token=0
const val=id=>$(id+'9').value.trim(),say=(id,msg)=>$(id+'9').textContent=msg
const viewer=$('viewer9')
function disconnect(){
 viewer.pause();viewer.removeAttribute('src');viewer.load();$('stream9').value='';say('viewMsg','')
}
$('unload9').onclick=disconnect
$('play9').onclick=()=>{
 const u=S.url(val('stream'))
 if(!u)return say('viewMsg','Enter a valid HTTPS stream address without embedded credentials.')
 viewer.src=u;say('viewMsg','Connecting…')
}
viewer.onloadedmetadata=()=>say('viewMsg','Ready. Press play to review.')
viewer.onerror=()=>say('viewMsg','Unable to open this stream. Check permissions and browser codec support.')
const O=Observations
let generation=0
$('help10').onclick=()=>switchPanel('setup10')
function summarize(){
 const r=O.review(items,$('alert10').value)
 $('insight10').textContent=items.length?r.accounts+' account labels · '+r.video+' video posts · '+r.edits+' earlier versions · '+r.clusters.length+' repeated text groups'+($('alert10').value.trim()?' · '+r.hits+' keyword matches':''):''
 const parent=$('groups10');parent.replaceChildren()
 for(const g of r.clusters){
  const box=document.createElement('details'),label=document.createElement('summary')
  label.textContent=g.length+' matches · '+g[0].text.slice(0,65);box.append(label)
  for(const p of g){
   const b=document.createElement('button');b.textContent=p.type+' · '+p.author;b.onclick=()=>select(p);box.append(b)
  }
  parent.append(box)
 }
 parent.append('Matching wording after removing links and punctuation is a lead. Account counts do not establish independent sources.')
 return r
}
$('brief10').onclick=()=>{
 const {clusters,...counts}=summarize()
 saveJSON('observation-counts.json',{generated:new Date().toISOString(),...counts,repeatedGroups:clusters.map(g=>g.length),trainingIncluded:items.some(p=>p.type==='Training'),scope:'Entire current inbox. Account labels are unverified. Hits use the optional keyword.'})
}
$('alert10').oninput=summarize
$('import10').onclick=async()=>{
 const rev=++generation
 try{
  const f=$('file10').files[0],anchor=$('root10').value.trim().toLowerCase()
  if(!f||f.size>10000000)throw Error('Select a file up to 10 MB.')
  const raw=await f.text()
  let batch,summary
  if(/\.jsonl$/i.test(f.name)){
   const result=await O.verify(raw.trim().split('\n').map(l=>JSON.parse(l)),anchor)
   batch=result.posts;summary=(anchor?'Independent reference matched.':'Internal consistency only. Keep a separate reference.')+' Final digest '+result.head
  }else{
   if(anchor)throw Error('Use a JSONL log to check the final digest.')
   const a=JSON.parse(raw).posts
   if(!Array.isArray(a)||!a.length||a.length>10000)throw Error('Expected 1–10,000 posts.')
   batch=a.map(O.clean);summary='Imported source fields only. No independent validation.'
  }
  if(rev!==generation)return
  stop();disable();say('status','Watch off. Import complete.')
  const n=add(batch);$('result10').textContent=n+' new or revised links. '+summary
 }catch(e){if(rev===generation)$('result10').textContent=e instanceof SyntaxError?'Invalid JSON. Check the setup guide.':e.message}
}
function list(){
 summarize()
 const q=val('filter').toLowerCase(),box=$('feed9')
 box.replaceChildren()
 for(const p of items){
  if($('filmOnly9').checked&&!['Video','Live listing'].includes(p.kind)||![p.text,p.author,p.english||''].join(' ').toLowerCase().includes(q))continue
  const b=document.createElement('button')
  b.setAttribute('aria-pressed',String(p===current));b.onclick=()=>select(p)
  b.textContent=p.type+' · '+p.kind+' · '+p.author+' · '+p.time.slice(0,16).replace('T',' ')+' UTC — '+(p.english||p.text).slice(0,125)
  box.append(b)
 }
 say('count',box.childElementCount+' shown · '+items.length+' / 200 retained')
}
function detail(){
 const p=current
 $('edits10').hidden=!p?.history?.length
 $('history10').textContent=(p?.history||[]).map(h=>h.collected+' · '+h.author+' · '+h.text).join('\n')
 say('post',p?[p.type+' · '+p.author+' · '+p.kind,'Published '+p.time,'Collected '+p.collected,p.text,''].join('\n'):'Select an item.')
 if(p&&p.link&&p.type!=='Training'){
  const a=document.createElement('a');a.href=p.link;a.target='_blank';a.rel='noreferrer noopener';a.textContent='Open original on '+p.type;$('post9').append(a)
 }
 say('english',p?.english?'Draft English · '+p.engine+'\n'+p.english:'')
}
function select(p){
 if(p!==current)for(const id of ['lat','lon','why'])$(id+'9').value=''
 current=p;say('err','');detail();list()
}
function stop(){
 clearInterval(timer);timer=null;controller?.abort();controller=null;say('watch','Watch every 90 s')
}
function provider(){
 stop();const type=val('provider'),yt=type==='YouTube'
 $('key9').hidden=!yt;$('key9').value='';$('watch9').hidden=yt
 say('hint',yt?'Live search':type==='Mastodon'?'Hashtag on mastodon.social':'Account handle')
 $('query9').value=yt?'weather':type==='Mastodon'?'weather':'bsky.app'
 say('status',yt?'Manual live listing search only. Use a referrer-restricted YouTube Data API key. Each search uses quota.':'Watch off. Public access depends on provider policy.')
}
function add(batch){
 window.archive11.append(batch)
 const {fresh,items:next}=S.merge(items,batch);items=next
 if(!current||!items.includes(current))select(items.find(i=>i.link===current?.link)||items[0]||null);else list()
 if(auto)for(const p of fresh)enqueue(p)
 return fresh.length
}
window.inbox11=()=>items
window.receive11=batch=>{generation++;stop();disable();say('status','Watch and incoming translation off after import.');return add(batch)}
async function fetchPosts(){
 if(controller)return
 const job=controller=new AbortController(),type=val('provider')
 say('status','Requesting '+type+'…')
 try{
  const endpoint=S.request(type,val('query'),val('key'))
  if(type==='YouTube')$('key9').value=''
  const r=await fetch(endpoint,{credentials:'omit',referrerPolicy:type==='YouTube'?'origin':'no-referrer',cache:'no-store',signal:AbortSignal.any([job.signal,AbortSignal.timeout(18000)])})
  if(!r.ok&&type==='YouTube'){
   const code=(await r.json().catch(()=>null))?.error?.errors?.[0]?.reason
   throw Error('YouTube HTTP '+r.status+' · '+(code==='quotaExceeded'?'Quota exceeded. Check project usage.':'Check key restrictions, enabled API and quota under Setup and access.'))
  }
  if(!r.ok)throw Error('Provider returned HTTP '+r.status+'. Check access, query and rate limits.')
  const data=await r.json()
  if(job!==controller)return
  const batch=S.parse(type,data),n=add(batch)
  say('status',type+' · '+n+' new or revised of '+batch.length+' returned · '+new Date().toISOString()+(timer?' · Watching every 90 s when visible':' · Watch off'))
 }catch(e){
  if(job!==controller)return
  stop();say('status','Watch stopped. '+(e instanceof TypeError?'Provider unreachable or browser access restricted.':e.message))
 }finally{if(job===controller)controller=null}
}
$('provider9').onchange=provider
$('query9').oninput=()=>{stop();say('status','Query changed. Watch off.')}
$('watch9').onclick=()=>{if(timer){stop();say('status','Watch stopped.');return}
 if(val('provider')==='YouTube')return
 timer=setInterval(()=>{if(!document.hidden)fetchPosts()},90000);say('watch','Stop watching');fetchPosts()}
$('get9').onclick=fetchPosts
$('filter9').oninput=$('filmOnly9').onchange=list
$('sample9').onclick=()=>{
 const p={type:'Training',kind:'Video',link:'https://example.invalid/simulation',text:'El puerto está cerrado por la tormenta.',author:'Synthetic harbor desk',language:'es',time:'2026-06-14T15:00:00.000Z',collected:new Date().toISOString()}
 add([p]);select(items.find(i=>i.link===p.link))
}
$('save9').onclick=()=>items.length?saveJSON('social-inbox.json',{posts:items}):say('status','Inbox empty.')
$('add9').onclick=()=>{try{
 if(!current)throw Error('Select a post first.')
 if(rows.some(r=>r.source===current.link))throw Error('This source is already in the case.')
 addRows([normalize(S.event(current,val('lat'),val('lon'),val('why')))],current.type==='Training'?'Synthetic social example':'Social monitor')
}catch(e){say('err',e.message)}}
$('copy9').onclick=()=>{$('raw9').value=current?.text||'';say('draft','')}
function local(lang){
 if(!globalThis.Translator?.create)throw Error('This browser lacks on-device translation. For public text, select MyMemory.')
 if(!models.has(lang)){
  const pending=Translator.create({sourceLanguage:lang,targetLanguage:'en'}).catch(()=>{models.delete(lang);throw Error('Language pack unavailable. Try translating a single post first.')})
  models.set(lang,pending)
 }
 return new Promise((resolve,reject)=>{
  const timeout=setTimeout(()=>reject(Error('Translation pack still unavailable. Retry after download or choose MyMemory for public text.')),20000)
  models.get(lang).then(resolve,reject).finally(()=>clearTimeout(timeout))
 })
}
const consent=()=>confirm('Send original text to MyMemory for English translation? Incoming mode also sends future public posts while enabled. Do not send confidential material.')
async function translate(text,lang,engine){
 if(!text)throw Error('No text to translate.')
 if(lang==='en')return text
 if(!/^[a-z]{2,3}$/.test(lang))throw Error('Unknown language. Copy the original and select its language.')
 if(engine==='On device')return (await local(lang)).translate(text)
 if(new TextEncoder().encode(text).length>500)throw Error('Over 500 bytes. Translate a shorter selection.')
 const r=await fetch('https://api.mymemory.translated.net/get?'+new URLSearchParams({q:text,langpair:lang+'|en'}),{referrerPolicy:'no-referrer',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(15000)})
 if(!r.ok)throw Error('Translation unavailable. Check provider limits.')
 const d=await r.json()
 if(+d.responseStatus!==200||!d.responseData?.translatedText)throw Error('Translation failed. Check language or quota.')
 return d.responseData.translatedText
}
async function one(p,rev){
 if(!p)return say('err','Select a post first.')
 if(!p.text.trim())throw Error('This item has no text.')
 const lang=p.language==='und'?val('lang'):p.language,engine=val('engine')
 const english=await translate(p.text,lang,engine)
 if(rev!==session||!items.includes(p))return
 Object.assign(p,{english,engine:lang==='en'?'Source marked English':engine+' · '+lang})
 if(current===p)detail()
 list()
}
function enqueue(p){
 if(!p.text.trim())return
 const rev=session
 queue=queue.then(()=>{if(auto&&rev===session&&items.includes(p))return one(p,rev)}).catch(e=>{if(rev===session){disable();say('state','Incoming translation stopped. '+e.message)}})
}
$('translate9').onclick=async()=>{
 if(!current)return say('err','Select a post first.')
 if(val('engine')==='MyMemory'&&!consent())return
 const p=current,rev=session;say('err','Translating…')
 try{await one(p,session);if(rev===session&&p===current)say('err','')}catch(e){if(rev===session&&p===current)say('err',e.message)}
}
$('manual9').onclick=async()=>{
 if(val('engine')==='MyMemory'&&!consent())return
 const rev=session,t=val('raw');say('draft','Translating…')
 try{const x=await translate(t,val('lang'),val('engine'));if(session===rev&&val('raw')===t)say('draft','Draft English · '+x)}
 catch(e){if(session===rev)say('draft',e.message)}
}
$('raw9').oninput=()=>say('draft','')
function disable(){auto=false;session++;say('auto','Enable incoming translation');say('state','Incoming translation off.');say('draft','');say('err','')}
$('auto9').onclick=async()=>{
 if(auto)return disable()
 const rev=session
 try{
  if(val('engine')==='MyMemory'){if(!consent())return}
  else if(val('lang')!=='en')await local(val('lang'))
  if(rev!==session)return
  auto=true;say('auto','Stop incoming translation');say('state','Translating newly collected posts · '+val('engine'))
 }catch(e){say('state',e.message)}
}
function stopMic(){
 token++;const m=mic;mic=null;m?.abort();say('mic','Start local microphone')
}
window.stopMic9=()=>{stopMic();viewer.pause()}
$('lang9').onchange=$('engine9').onchange=()=>{stopMic();disable()}
$('mic9').onclick=async()=>{
 if(mic){stopMic();say('state','Microphone stopped.');return}
 const R=window.SpeechRecognition||window.webkitSpeechRecognition,lang=val('lang'),rev=++token
 const locale=({es:'es-ES',fr:'fr-FR',pt:'pt-BR',zh:'zh-CN',ja:'ja-JP',ar:'ar-SA',uk:'uk-UA',en:'en-US',ko:'ko-KR',hi:'hi-IN',he:'he-IL',vi:'vi-VN',fa:'fa-IR'})[lang]||lang+'-'+lang.toUpperCase()
 try{
  if(val('engine')!=='On device'||!R?.available||!('processLocally' in R.prototype))throw Error('Local microphone translation requires on-device speech support. Use the offline companion for authorized audio.')
  const opts={langs:[locale],processLocally:true}
  let ready=await R.available(opts)
  if(rev!==token)return
  if(ready==='downloadable'&&confirm('Download the local speech language pack?'))ready=await R.install(opts)?'available':'unavailable'
  if(ready!=='available')throw Error('Local speech pack unavailable for '+locale)
  if(lang!=='en')await local(lang)
  if(rev!==token||document.hidden)return
  const m=mic=new R();m.processLocally=true;m.lang=locale;m.continuous=true;m.interimResults=false
  let chain=Promise.resolve()
  m.onresult=e=>{
   for(let i=e.resultIndex;i<e.results.length;i++){
    if(!e.results[i].isFinal)continue
    const t=e.results[i][0].transcript,at=new Date().toISOString()
    chain=chain.then(async()=>{
     if(rev!==token)return
     const x=await translate(t,lang,'On device')
     if(rev===token)say('captions',(at+' · '+t+'\nDraft English · '+x+'\n'+$('captions9').textContent).slice(0,12000))
    }).catch(e=>{if(rev===token)say('state',e.message)})
   }
  }
  m.onerror=e=>{if(rev===token){stopMic();say('state','Local speech error · '+e.error)}}
  m.onend=()=>{if(rev===token){mic=null;say('mic','Start local microphone');say('state','Microphone ended.')}}
  m.start();say('mic','Stop microphone');say('state','Listening locally · '+locale)
 }catch(e){if(rev===token){stopMic();say('state',e.message)}}
}
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopMic()})
window.resetSocial9=$('clear9').onclick=()=>{
 window.archive11.clear();window.clear11?.();generation++;for(const id of ['alert10','root10','file10'])$(id).value='';$('result10').textContent='';disconnect();stop();stopMic();disable();items=[];select(null)
 for(const id of ['key','raw','filter'])$(id+'9').value=''
 $('filmOnly9').checked=false;say('captions','');provider();say('status','Inbox cleared. Watch off.')
}
})()
