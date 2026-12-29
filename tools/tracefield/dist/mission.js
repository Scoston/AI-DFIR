'use strict'
;(()=>{
const Q=Science
const guide='https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/V4.md'
const date=()=>new Date().toISOString()
const el=(tag,t)=>{const e=document.createElement(tag);e.textContent=t;return e}
const fmt=v=>JSON.stringify(v,(_,n)=>typeof n==='number'?+n.toFixed(6):n,2)
const fields={decision:'Decision',question:'Priority question',owner:'Analyst',deadline:'Review by (UTC)',requires:'Required evidence categories, comma separated',assumptions:'Key assumptions',alternative:'Alternative explanation',trigger:'Reassessment trigger',model:'Model or tool and version',prob:'Analyst probability of yes (0–1)',reviewer:'Challenger',challenge:'Contrary evidence or dissent',response:'Analyst response',target:'Target claim key',expected:'Value if yes',window:'Target time or interval (UTC)',domain:'Calibration domain',comparable:'Why this cohort applies',confidence:'Evidence confidence (low, moderate, high)',confidenceBasis:'Confidence rationale',asOf:'Historical cutoff (optional UTC ISO with Z)',handling:'Handling (case or restricted)',peerId:'Assigned editor account ID (required for restricted)',aliasesText:'Verified entity aliases (one per comma)'}
const form=Object.entries(fields).map(([k,v])=>'<label style="display:grid;gap:5px;margin:8px 0">'+v+'<input id="m_'+k+'" maxlength="500" '+(k==='deadline'?'type=datetime-local':'')+'></label>')
$('assess20').innerHTML=`<div class=row><h2>Intelligence assessment</h2><a class=mint href="https://doi.org/10.5281/zenodo.25760468" target=_blank rel=noreferrer>v4.0 study DOI</a><a class="push mint" href="${guide}" target=_blank rel=noreferrer>Methods & replication ↗</a><a class=mint href="https://doi.org/10.5281/zenodo.25736314" target=_blank rel=noreferrer>Replay study ↗</a><a class=mint href="https://doi.org/10.5281/zenodo.25738164" target=_blank rel=noreferrer>v3.0 study DOI ↗</a></div>
<p>Build a decision brief from a snapshot. Shared evidence can connect many reports. A family does not establish independence. Export before leaving this local session.</p>
<div class=row><button class=primary id=try20>Try harbor case</button><button id=case20>Use current case</button><button id=inbox20>Use source timeline</button><button id=clear20>Clear assessment</button></div>
<p role=status id=source20></p>
<div class=skygrid><article><h2>01 · Requirements</h2>${form.slice(0,8).concat(form.slice(13,16)).join('')}</article>
<article><h2>02 · Evidence review</h2><p>Use the same claim key and period for comparable reports. Enter competing values or choose a status suggestion. Use UTC noon, 12:00, 10:00–13:00, or full ISO timestamps with offsets separated by a slash. Clock times assume one common day. Verify entity, tense and origin manually. For open or closed claims, use the exact target or a confirmed alias in the text. Document original evidence for each verification. Use eventId in every calibration record.</p>
<label>Record <select style="max-width:100%" id=pick20></select></label><p id=content20 style="overflow-wrap:anywhere"></p>
<div class=row><label>Category <input maxlength=80 id=cat20></label><label>Claim key <input maxlength=100 id=sub20></label><label>Period <input maxlength=100 id=period20></label><label>Value <input maxlength=100 id=val20></label><label>Original source ID <input maxlength=150 id=orig20></label><label>How verified <input maxlength=300 id=basis20></label><label>Shared original ID (translations)<input id=parent20 maxlength=160></label><label>Independence<select id=state20><option value="">Unknown</option><option value=verified>Independently verified</option><option value=probable>Probable</option><option value=shared>Shared source</option><option value=derived>Derived or translated</option><option value=disputed>Disputed</option></select></label><label>Entity in report<input id=entity20></label><label>Collected UTC (ISO Z)<input id=collected20></label><label>Ingested UTC (ISO Z)<input id=ingested20></label><label>Evidence of independent reporting<input id=ind20 maxlength=300></label><label>Integrity <select id=integrity20><option value="">Unmarked</option><option>disputed</option><option>reviewed</option></select></label></div>
<div class=row><label>Entity as written<input maxlength=100 id=entity30></label><button id=suggest20>Suggest status</button><button id=save20>Apply evidence tags</button></div>
<p class=mint id=family20></p><div class=scrollBox id=cluster20></div>
</article></div>
<div class=skygrid><article><h2>03 · Forecast and challenge</h2>${form.slice(8,13).concat(form.slice(16)).join('')}
<p>Reviewer names are self-declared. For independent scoring, use the sealed exercise described in the guide. Calibration uses resolved forecasts imported in Research lab. No default confidence.</p>
<button id=lock20 class=primary>Record assessment</button> <button id=export20>Export full journal</button></article>
<article><h2>04 · Decision brief</h2><p id=msg20 role=status></p><select id=revision20 aria-label="Assessment revision"></select><pre style="white-space:pre-wrap;overflow-wrap:anywhere" id=brief20></pre></article></div>`
let items=[],history=[],source='',cal=[],calOrigin='',inputVersion=0
const field=k=>$('m_'+k)
function show(){
 const r=items[$('pick20').selectedIndex]||{}; $('entity30').value=''
 $('content20').textContent=[r.text||r.title,r.source||r.link,r.collected||r.time,r.collision?'Conflicting time':''].filter(Boolean).join(' · ')
 for(const [k,f] of Object.entries({cat:'category',sub:'subject',period:'period',val:'value',orig:'origin',basis:'basis',parent:'originalId',state:'independenceStatus',entity:'entity',collected:'collected',ingested:'ingested',ind:'independence',integrity:'integrity'}))$(k+'20').value=r[f]||''
}
function overview(){
 const g=Q.matrix(items)
 $('family20').textContent=items.length+' reports · '+g.families+' possible families · '+g.issues.length+' conflicts'
 const box=$('cluster20');box.replaceChildren()
 for(const issue of g.issues.slice(0,30))box.append(el('p',issue.reason+' · '+issue.records.map(i=>'E'+(i+1)).join(', ')))
 for(const n of g.narratives.filter(n=>n.reports>1).slice(0,25)){
  const labels=n.sequence.slice(0,40).map(i=>'E'+(i+1))
  box.append(el('p','Family '+(n.id+1)+' · time order '+labels.join(' → ')+(n.reports>40?' …':'')))
 }
 for(const [k,v] of Object.entries(g.concepts))box.append(el('p','Status cue · '+k+' · '+v.slice(0,30).map(i=>'E'+(i+1)).join(', ')))
 box.append(el('small','First 30 conflicts and 25 families shown. Time order cannot prove copying. Full links in journal.'))
 return g
}
function loadRows(data,label){
 if(history.length&&!confirm('Replace this assessment and its local journal? Export it first if needed.'))return false
 inputVersion++;items=structuredClone(data);history=[];source=label
 for(const k in fields)field(k).value=''
 $('revision20').replaceChildren();$('brief20').textContent=$('msg20').textContent=''
 $('source20').textContent=label+' · '+items.length+' observations'
 const select=$('pick20');select.replaceChildren()
 const fragment=document.createDocumentFragment()
 items.forEach((r,i)=>fragment.append(new Option('E'+(i+1)+' · '+String(r.title||r.text).slice(0,50),i)))
 select.append(fragment);show();overview();return true
}
$('case20').onclick=()=>loadRows(rows,'Case · '+mode)
$('inbox20').onclick=()=>{
 const cut=id=>$(id).value?Date.parse($(id).value+'Z'):Infinity
 loadRows(window.archive11.asOf(cut('at11'),cut('valid20'),cut('entered20')),'Archive snapshot · '+['at11','valid20','entered20'].map(k=>$(k).value||'latest').join(' / '))
}
$('clear20').onclick=()=>loadRows([],'No snapshot')
$('try20').onclick=()=>{
 const a=['Port closed','Порт закрыт','港口关闭','Port open'].map((text,i)=>({text,origin:i===3?'dispatch':'bulletin',basis:'Exercise source',link:'https://example.invalid/'+i,source:'https://example.invalid/'+(i===3?'dispatch':'bulletin'),time:'2026-12-01T10:0'+i+':00Z',category:i===3?'dispatch':'notice',subject:'port status',period:'10:00–11:00 UTC',value:Evidence.meaning(text)}))
 if(!loadRows(a,'Synthetic harbor exercise'))return
 const info={target:'port status',expected:'closed',window:'10:30',confidence:'low',confidenceBasis:'Reports disagree',domain:'port',decision:'Delay ferry departure?',question:'Is the port closed?',owner:'Training desk',requires:'notice, dispatch, visual',assumptions:'All reports concern the same port',alternative:'Partial closure',trigger:'Check next authority notice',model:'TraceField status dictionary 3.0',prob:'.7',reviewer:'Exercise reviewer',challenge:'Dispatch reports open',response:'Check scope before release',deadline:new Date(Date.now()+3600000).toISOString().slice(0,16)}
 for(const k in info)field(k).value=info[k]
}
$('pick20').onchange=show
$('suggest20').onclick=()=>{const r=items[$('pick20').selectedIndex];if(r)$('val20').value=$('entity30').value.trim()?Evidence.meaning(r.text||r.title,$('entity30').value):'uncertain'}
$('save20').onclick=()=>{
 const r=items[$('pick20').selectedIndex];if(!r)return
 for(const [k,f] of Object.entries({cat:'category',sub:'subject',period:'period',val:'value',orig:'origin',basis:'basis',parent:'originalId',state:'independenceStatus',entity:'entity',collected:'collected',ingested:'ingested',ind:'independence',integrity:'integrity'}))r[f]=$(k+'20').value.trim()
 inputVersion++;overview();$('msg20').textContent='Tags updated. Record a new revision to include changes.'
}
const digest=async v=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(v)))),x=>x.toString(16).padStart(2,'0')).join('')
function display(){
 const v=history[$('revision20').selectedIndex]
 if(v)$('brief20').textContent=v.brief+'\nRecord digest · '+v.digest
}
$('revision20').onchange=display
$('lock20').onclick=async()=>{
 const rev=inputVersion
 $('lock20').disabled=true
 try{
  const f=Object.fromEntries(Object.keys(fields).map(k=>[k,field(k).value.trim()]))
  f.aliases=f.aliasesText.split(',').map(x=>x.trim()).filter(Boolean)
  const {graph,scope,result,brief}=Q.assess(items,f,cal,calOrigin,source)
  const record={at:date(),source,inputs:f,items:structuredClone(items),graph,scope,result,calibration:cal,calOrigin,brief,previous:history.at(-1)?.digest||null,version:'4.0'}
  if(JSON.stringify(history).length+JSON.stringify(record).length>25000000)throw Error('Journal size limit. Export and reduce scope.')
  record.digest=await digest(record)
  if(inputVersion!==rev)return
  history.push(record);$('revision20').add(new Option('Revision '+history.length+' · '+record.at));$('revision20').selectedIndex=history.length-1
  $('msg20').textContent='Saved snapshot. Keep its digest separately.';display()
 }catch(e){$('msg20').textContent=e.message}finally{$('lock20').disabled=false}
}
$('export20').onclick=()=>{if(history.length)saveJSON('assessment-journal.json',{history});else $('msg20').textContent='Record an assessment first.'}
const demoScores=()=>Array.from({length:60},(_,i)=>({study:'synthetic',domain:'demo',model:'example',id:i.toString(16).padStart(32,'0'),resolved:new Date(Date.UTC(2025,0,i+1)).toISOString(),p:.7,y:+(i%10<(i<30?8:4))}))
const tools={
 scores:['Calibration & drift','Include a stable eventId for each event in v4 assessments. Time-ordered resolved forecasts with p from 0 to 1, or null for abstentions, and y of 0 or 1. At least 40. A higher Brier score means worse forecasts. Review alert at +0.05 Brier or −0.10 coverage between halves. Include study, model, domain, UTC resolved date and a study-wide opaque 32-hex id. IDs are linkable. Use comparable cases only.',demoScores,Q.monitor],
 market:['Market event study','Enter a trading date and synchronized ascending benchmark and issuer closing prices. Fits a pre-event model and sums abnormal returns over −1, 0 and +1 sessions. Decimal returns. No causal attribution.',()=>({event:'2026-06-23',prices:Array.from({length:24},(_,i)=>({date:new Date(Date.UTC(2026,5,i+1)).toISOString().slice(0,10),stock:100+i+(i===22?-5:0),market:200+i+i%3}))}),v=>Q.market(v.prices,v.event)],
 cascade:['Service dependencies','Directed provider-to-consumer links with a source for each. The first reachable path represents potential exposure. It cannot establish an outage.',()=>({start:'Clearinghouse',edges:[{provider:'Clearinghouse',consumer:'Billing',evidence:'Exercise contract A'},{provider:'Billing',consumer:'Collections',evidence:'Exercise process B'}]}),v=>Q.cascade(v.edges,v.start)],
 change:['Geospatial change','Compare counts in 0.1° cells for equal collection windows. Period 0 is earlier and 1 later. A cell is labeled by its southwest corner. Check coverage and coordinate accuracy.',()=>[{lat:28.71,lon:-81.2,period:0},{lat:28.74,lon:-81.22,period:1},{lat:28.77,lon:-81.23,period:1}],Q.change],
 pool:['Pool laboratory results','Combine disjoint aggregate packets only. Weight rounded scores by the rated count. Do not reuse overlapping cohorts. No raw records are required.',()=>[Q.aggregate(demoScores().slice(0,30)),Q.aggregate(demoScores().slice(30))],Q.pool]
}
$('lab20').innerHTML=`<div class=row><h2>Research lab</h2><a class=mint href="./research/index.html#pilot">LLM pilot · 24 cases</a><a class=mint href="./research/index.html">Findings &amp; model comparison</a><a class=mint href="./trial.html">Decision study · Practice</a><a class="mint push" href="${guide}" target=_blank rel=noreferrer>Protocols & formats ↗</a></div>
<p>Use local data or run a fictional exercise. The lab does not send data to providers.</p>
<div class=skygrid><article><label>Method <select id=method20></select></label><p id=hint20></p>
<div class=row><button id=demoLab20>Load example</button><input aria-label="Research JSON" type=file accept=".json" id=fileLab20></div>
<textarea id=data20 aria-label="Research data" style="width:100%;min-height:220px;font-family:monospace"></textarea>
<div class=row><button class=primary id=run20>Run analysis</button><button id=use20>Use for calibration</button><button id=agg20>Export aggregate</button><button id=discard20>Clear lab</button></div>
<p role=status id=status20></p></article><article><h2>Results</h2><p id=summary20></p><pre id=stats20 style="overflow-wrap:anywhere;white-space:pre-wrap;max-height:420px;overflow:auto"></pre><button id=out20>Export results</button></article></div>
<p>Calibration is descriptive. A Wilson interval measures sampling uncertainty in a band, not the probability that a particular judgment is true. Calibration needs study, domain, model, resolved (UTC Z) and unique id per forecast. Use shared random study IDs (32 lowercase hex characters). Aggregate packets include linkable IDs to detect overlaps. Share privately only. Never use personal identifiers.</p>`
for(const [k,v] of Object.entries(tools))$('method20').add(new Option(v[0],k))
let output,labRev=0,kind=''
function invalidate(){
 labRev++;output=null;$('stats20').textContent=$('summary20').textContent=$('status20').textContent=''
 $('out20').disabled=true
}
function resetLab(){
 invalidate();$('fileLab20').value=$('data20').value=''
 const k=$('method20').value
 $('hint20').textContent=tools[k][1];$('use20').hidden=$('agg20').hidden=k!=='scores'
}
$('method20').onchange=resetLab
$('data20').oninput=()=>{invalidate();kind='Edited data'}
$('demoLab20').onclick=()=>{resetLab();kind='Synthetic example';$('data20').value=fmt(tools[$('method20').value][2]())}
$('fileLab20').onchange=async()=>{
 invalidate();$('data20').value=''
 const file=$('fileLab20').files[0],rev=labRev
 if(!file||file.size>4000000){$('status20').textContent='Choose JSON up to 4 MB.';return}
 const raw=await file.text()
 if(rev===labRev){kind='Local file';$('data20').value=raw}
}
function run(action){
 invalidate()
 try{
  const k=$('method20').value,a=JSON.parse($('data20').value),result=tools[k][3](a)
  if(action==='use'){
   if(kind==='Synthetic example')throw Error('Example scores are for demonstration only. Import your own comparable resolved forecasts.')
   Decision30.cohort(a);inputVersion++;cal=a;calOrigin=kind+' · '+a[0].study+' · '+date();$('status20').textContent='Calibration selected · '+calOrigin
  }
  if(action==='agg'){saveJSON('aggregate.json',Q.aggregate(a));return}
  output={method:k,source:kind,at:date(),result};$('out20').disabled=false
  $('summary20').textContent=kind+' · '+({scores:()=> (result.alert?'Review change':'Below alert threshold')+' · Brier '+(result.base.brier?.toFixed(3)??'unrated')+' → '+(result.recent.brier?.toFixed(3)??'unrated'),market:()=>'Cumulative abnormal return '+(result.car*100).toFixed(2)+'%',cascade:()=>result.length-1+' downstream services',change:()=>result.cells.length+' observed cells',pool:()=>result.rated+' pooled ratings'})[k]()
  $('stats20').textContent=fmt(result).slice(0,60000)
  if(fmt(result).length>60000)$('stats20').textContent+='… Export for full output.'
 }catch(e){$('status20').textContent=e instanceof SyntaxError?'Check the JSON structure.':e.message}
}
$('out20').onclick=()=>{if(output)saveJSON('research-output.json',output)}
$('run20').onclick=()=>run('run');$('use20').onclick=()=>run('use');$('agg20').onclick=()=>run('agg')
$('discard20').onclick=()=>{inputVersion++;cal=[];calOrigin='';resetLab()}
window.snapshot30=()=>structuredClone({items,history,inputs:Object.fromEntries(Object.keys(fields).map(k=>[k,field(k).value.trim()])),cal,calOrigin,source})
window.reset20=()=>{history=[];loadRows([],'No snapshot');$('discard20').onclick()}
window.reset20()
})()
