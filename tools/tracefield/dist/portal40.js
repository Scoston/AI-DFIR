// SPDX-License-Identifier: Apache-2.0
'use strict'
;(()=>{
 const $=id=>document.getElementById(id),el=(tag,s)=>{const x=document.createElement(tag);x.textContent=s;return x}
 $('reliability40').innerHTML=`
 <div class=row><h2>Assessment reliability</h2><a class=mint href="https://doi.org/10.5281/zenodo.25760468" target=_blank rel=noreferrer>v4.0 study DOI</a><a class=mint href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/validation40/README.md" target=_blank rel=noreferrer>Follow-up validation</a><a class="mint push" href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/V4.md">Methods and limitations</a></div>
 <p><a class=mint href="assurance.html" target=_blank rel=noreferrer>Open standalone review and offline download ↗</a> · <a class=mint href="https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/study50/README.md" target=_blank rel=noreferrer>Research notes ↗</a></p><p>Check which reports carry a judgment. The decision follows evidence rules. Probability scenarios use assumed source accuracy and cannot approve a claim.</p>
 <div class=row><button id=example40>Load port exercise</button><button id=copy40>Copy assessment</button><button class=primary id=run40>Evaluate evidence</button><button id=clear40>Clear</button></div>
 <p role=status id=status40></p>
 <div class=skygrid><article><h3>Evidence and assumptions</h3>
 <label>Scenario JSON<textarea spellcheck=false id=data40 rows=13 style="display:block;width:100%;font:14px monospace"></textarea></label>
 <p>The exercise includes a bilingual entity registry and linked questions. Edit the JSON and select Evaluate evidence. Use up to 500 observations. Work stays in this browser. Do not paste restricted data on a public site.</p>
 <label>Prior probability <output id=read40></output><input type=range id=prior40 min=1 max=99 value=50 style="width:100%"></label>
 <p><button id=export40 disabled>Save full local analysis</button> <button id=aggregate40 disabled>Save calibration summary</button></p>
 <small>The summary excludes identifiers and raw rows. At least 40 distinct events are required. Repeated summary releases can leak information.</small></article>
 <article aria-live=polite><h3>Decision and sensitivity</h3><div id=result40></div></article></div>
 <article><h3>Requirements and claim review</h3><p>Suggested language matches require verification. Coverage tracks submitted records, not their accuracy.</p><div id=reviewResults40></div></article>
 <details><summary>Requirements, timeline, sources and cost scenarios</summary><pre id=audit40></pre></details>
 <article><h3>Replication checks</h3><p>Run a local control against the current engine or compare your reproduced results with six synthetic studies. Select the generated results.json file from study40. No data is uploaded.</p>
 <div class=row><button id=test40>Run local controls</button><a class=mint href="./studies40.json">Reference results</a><label>Compare results <input id=file40 type=file accept=".json"></label></div>
 <pre id=checks40></pre></article>`
 function demo(){
  const target='Pier 7',origin=['authority','dispatch','observer']
  const items=origin.map((o,i)=>({subject:target,value:'closed',category:i?'report':'notice',origin:o,text:[target+' closed',target+' is closed','七号码头关闭'][i],entity:i===2?'七号码头':target,
    language:i===2?'zh':'en',period:'12:00',basis:'Synthetic direct observation',locator:'Exercise '+i,independenceStatus:'verified',independence:'Separate observer '+i,collected:'2026-10-01T12:00:00Z',ingested:'2026-10-01T12:03:00Z',credibility:.95,dependence:i===2?.4:0}))
  items.forEach((r,i)=>r.requirements=i?['confirm']:['primary'])
  const due=new Date(Date.now()+3600000).toISOString()
  const requirements=[{id:'primary',owner:'Desk A',priority:1,question:'Obtain a primary notice',categories:['notice'],due},
   {id:'confirm',owner:'Desk B',priority:2,question:'Verify operating status',categories:['report','visual'],parents:['primary'],due}]
  const entities=[{id:'pier7',name:target,aliases:['七号码头']}]
  return {source:'Synthetic harbor exercise',items,entities,requirements,targetId:'pier7',inputs:{target,aliases:['七号码头'],expected:'closed',window:'12:00',owner:'Desk A',reviewer:'Desk B',question:'Is Pier 7 closed?',decision:'Delay departure?',deadline:new Date(Date.now()+3600000).toISOString().slice(0,16),requires:'notice,report',prob:'.9',confidence:'moderate',confidenceBasis:'Training fixture',assumptions:'Single berth',alternative:'Partial closure',challenge:'Other berth?',response:'Pier 7 only',trigger:'New notice',model:'exercise',domain:'ports',comparable:'Simulated',handling:'restricted'},
  prior:.5,costs:{fp:500,fn:1200,review:45,delay:15,miss:.1,falseAlarm:.1},calOrigin:'Synthetic demonstration only',
  cal:Array.from({length:40},(_,i)=>({eventId:'e'+i,id:i.toString(16).padStart(32,'0'),study:'exercise',model:'exercise',domain:'ports',p:.9,y:+(i%10!==0),resolved:new Date(Date.UTC(2026,0,i+1)).toISOString()})),
  history:Array.from({length:60},(_,i)=>({eventId:'source'+i,domain:'ports',origin:origin[i%3],correct:i%5!==0,resolved:'2026-05-01T00:00:00Z'}))}
 }
 let current=null
 function clear(){
  current=null;$('reviewResults40').replaceChildren();$('result40').replaceChildren();$('audit40').textContent='';$('status40').textContent=''
  $('aggregate40').disabled=$('export40').disabled=true;$('read40').textContent=$('prior40').value+'%'
 }
 function load(data){$('data40').value=JSON.stringify(data,null,2);$('prior40').value=Math.round((data.prior??.5)*100);clear()}
 $('example40').onclick=()=>{load(demo());run()}
 $('copy40').onclick=()=>{const {history,...s}=window.snapshot30();s.previous=history.at(-1);s.inputs.aliases=s.inputs.aliasesText.split(',').map(x=>x.trim()).filter(Boolean);load(s)}
 const reset=window.reset20
 $('clear40').onclick=()=>{clear();$('data40').value='';$('checks40').textContent='';$('file40').value=''}
 window.reset20=()=>{reset();$('clear40').onclick()}
 $('data40').oninput=()=>{clear();try{const {prior}=JSON.parse($('data40').value);if(prior>0&&prior<1)$('prior40').value=prior*100}catch{}clear()}
 $('prior40').oninput=clear
 $('prior40').onchange=run
 function run(){
  clear()
  try{
   const data=JSON.parse($('data40').value);data.prior=+$('prior40').value/100
   if(data.entities){data.inputs.entities=data.entities;data.inputs.targetId=data.targetId||data.inputs.targetId}
   const a=Insights40.analyze(data),b=a.base,box=$('result40')
   const review=$('reviewResults40')
   a.plan=Review40.plan(data.items,data.requirements||[],Date.now())
   a.comparison=Review40.align(data.items,data.entities||[{id:'target',name:data.inputs.target,aliases:data.inputs.aliases||[]}])
   if(data.causalGraph)a.adjustment=Review40.causal(data.causalGraph,Insights40.causal)
   for(const r of a.plan)review.append(el('p','P'+r.priority+' · '+r.owner+' · '+r.question+' · '+(r.overdue?'overdue · ':'')+(r.readyForReview?'ready for review':'missing '+r.gaps.join(', ')+' '+(r.blocked.length?'awaiting '+r.blocked.join(', '):''))))
   review.append(el('p',a.comparison.claims.filter(x=>!x.id).length+' unresolved entities · '+a.comparison.links.filter(x=>x.crossLanguage).length+' cross-language comparisons'))
   for(const x of a.comparison.links.slice(0,10))review.append(el('p','E'+x.pair.join(' / E')+' · '+x.relation))
   if(a.adjustment)review.append(el('p',a.adjustment.admissible?'Adjusted risk difference '+a.adjustment.effect.toFixed(3)+' · conditional SE '+a.adjustment.conditionalSE.toFixed(3):'Unblocked back-door path. Estimate withheld.'))
   a.assurance=Assurance.review(data,Date.now(),Reliability40.interpret)
   const hold=a.assurance.issues.length>0||b.result.decision==='Abstain'||a.plan.some(x=>!x.readyForReview)
   box.append(el('h3',hold?'Hold for review':'Peer review only'),el('p',a.assurance.families+' eligible families · '+a.assurance.issues.length+' review issues'))
   for(const issue of a.assurance.issues.slice(0,8))box.append(el('p',issue))
   for(const x of a.assurance.hypotheses.competing)box.append(el('p',x.status.toUpperCase()+' · support '+(x.support.join(', ')||'none')+' · contrary '+(x.against.join(', ')||'none')))
   for(const x of a.assurance.counterfactuals)box.append(el('p',x.assumption+' → '+x.remaining+' groups · '+(hold||x.withhold?'hold':'peer review only')))
   const h=el('h2',hold?'Abstain':'Draft · '+b.result.decision);h.style.color=hold?'#ffbd79':'#58e6ca'
   box.append(h,el('p',b.scope.families.length+' supporting families · '+b.scope.events+' calibration events · '+b.scope.coverage.pairs+' pairs screened'))
   for(const reason of b.result.reasons.slice(0,5))box.append(el('p',reason))
   const failures=Object.entries(a.quality).filter(([,pass])=>!pass).map(([name])=>name)
   box.append(el('p',failures.length?'Review needed · '+failures.join(', '):'Source and rationale fields complete. Verify accuracy separately.'))
   if(!a.hypotheses.votes.length||!data.history?.length)box.append(el('p','No usable history or votes. The prior alone may determine these estimates.'))
   box.append(el('h3','Exploratory probability'))
   for(const s of a.scenarios.slice(0,10)){
    const row=el('p',s.name+' · '+(100*s.p).toFixed(1)+'%'+(s.decision?' · '+s.decision:''))
    const bar=el('progress','');bar.max=1;bar.value=s.p;bar.setAttribute('aria-label',s.name);bar.style.cssText='display:block;width:100%;accent-color:#58e6ca'
    box.append(row,bar)
   }
   box.append(el('p',a.scenarios.some(s=>s.decision&&s.decision!==b.result.decision)?'The judgment changes after family removal.':'No judgment change under tested family removals.'))
   const out=JSON.stringify(a,null,2)
   $('audit40').textContent=out.slice(0,65000)+(out.length>65000?' … save full local analysis to inspect the rest.':'')
   const blocked=hold||data.inputs.handling!=='public'
   current=blocked?null:{a,data};$('export40').disabled=blocked;$('aggregate40').disabled=blocked||b.scope.events<40
   if(blocked)box.append(el('p','Exports disabled for held or nonpublic assessments.'))
   $('status40').textContent='Local draft · '+data.source+' · '+data.items.length+' records. The slider sets the prior.'
  }catch(e){$('status40').textContent=e.message}
 }
 $('run40').onclick=run
 $('export40').onclick=()=>{if(current)saveJSON('assessment40.json',current)}
 $('aggregate40').onclick=()=>{if(current){const events=Reliability40.events(current.data.cal),s=Science.scores(events)
  if(s.rated<40){$('status40').textContent='At least 40 rated events required.';return}
  saveJSON('summary40.json',{format:'TF4-summary',n:s.n,rated:s.rated,brier:+s.brier.toFixed(3)})}}
 $('test40').onclick=()=>{
  const d=demo(),tests=[]
  for(const [name,patch,expected] of [['Control',{},'Leans yes'],['Dependent',{independence:'Not independent'},'Abstain'],['Contradiction',{text:'Pier 7 is not closed'},'Abstain'],['Acquired later',{collected:'2099-01-01T00:00:00Z'},'Abstain']]){
   const x=structuredClone(d);Object.assign(x.items[0],patch)
   const actual=Insights40.analyze(x).base.result.decision
   tests.push((actual===expected?'PASS':'FAIL')+' · '+name+' · '+actual)
  }
  $('checks40').textContent=tests.join('\n')
 }
 $('file40').onchange=async()=>{
  try{
   const f=$('file40').files[0];if(!f||f.size>1000000)throw Error('Supply results.json up to 1 MB')
   const local=JSON.parse(await f.text()),ref=await (await fetch('./studies40.json')).json()
   $('checks40').textContent=Object.keys(ref).map(k=>k+' · '+(JSON.stringify(local[k])===JSON.stringify(ref[k])?'match':'difference or missing')).join('\n')
  }catch(e){$('checks40').textContent=e.message}
 }
 load(demo());run()
})()
