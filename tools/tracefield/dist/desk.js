'use strict'
;(()=>{
const S=Studio,D=$('desk'),tabs=['Evidence','Networks','Hypotheses','Blind review','Case controls']
let tab=0,claimId='',anchor='',packet=null,started=0
const val=id=>$(id).value.trim(),today=()=>new Date().toISOString().slice(0,10)
const input=(id,label,v='',type='text')=>'<label>'+label+'<input type="'+type+'" id="'+id+'" value="'+esc(v)+'"></label>'
const select=(id,label,items,v)=>'<label>'+label+'<select id="'+id+'">'+items.map(item=>{
 let [k,t]=Array.isArray(item)?item:[item,item]
 return '<option value="'+esc(k)+'" '+(k===v?'selected':'')+'>'+esc(t)+'</option>'
}).join('')+'</select></label>'
const btn=(id,text)=>'<button id="'+id+'">'+text+'</button>'
const card=(title,body)=>'<article><h2>'+title+'</h2>'+body+'</article>'
const line=t=>'<div class=deskline>'+t+'</div>'
const on=(id,fn,ev='onclick')=>$(id)[ev]=async()=>{try{await fn()}catch(e){alert(e.message)}}
const cfg=()=>S.settings(rows.find(r=>r.project)?.project,rows)
function commit(c,message){
 if(!rows.length)throw Error('Add an event first.')
 const target=rows.find(r=>r.project)||rows[0]
 target.project=S.settings(c,rows);change(message);drawDesk();$('deskMessage').textContent=message
}
function evidence(c){
 const claims=shown.flatMap(r=>r.links.map(x=>({x,r}))),map=S.entities(rows)
 const name=n=>n.type==='Event'?rows.find(r=>r.uid===n.id)?.title:n.label+' · '+n.id.slice(-6)
 const current=claims.find(v=>v.x.id===claimId)||claims[0]
 const opts=[...map].map(([k,n])=>[k,n.type+' · '+name(n)])
 const x=current?.x
 $('deskGrid').innerHTML=card('Dates and pinpoint citations',x?
 select('editClaim','Relationship',claims.map(({x})=>[x.id,name(x.from)+' → '+x.verb+' → '+name(x.to)]),x.id)+
 '<p>'+esc(current.r.title)+' · '+esc(current.r.time)+'<br>'+esc(x.basis)+'</p><div class=row>'+input('dStart','Effective from',x.start,'date')+input('dEnd','Through',x.end,'date')+'</div>'+
 input('dLoc','Page, paragraph, file reference or timecode',x.locator)+
 '<p>Dates are inclusive. Leave unknown bounds blank. Use Effective on in Link analysis to filter paths.</p>'+btn('applyDates','Save evidence details'):'Add a relationship in Link analysis.')+
 card('Reversible identity review','<p>Combine two records only after independent confirmation. This changes the graph view. Original IDs and evidence remain intact. Reviewer names are self-reported.</p>'+
 select('idKeep','Keep in graph',opts)+select('idHide','Combine with',opts,opts[1]?.[0])+input('idWhy','Evidence for identity')+'<div class=row>'+input('idBy','Analyst')+input('idCheck','Second reviewer')+'</div>'+btn('idMerge','Apply reviewed merge')+
 c.merges.map((m,i)=>line(esc(name(map.get(m.from))+' → '+name(map.get(m.to))+' · '+m.reason+' · '+m.by+' / '+m.check)+'<br>'+btn('undo'+i,'Undo merge'))).join(''))
 if(x){
  on('editClaim',()=>{claimId=val('editClaim');drawDesk()},'onchange')
  on('applyDates',()=>{
   const next=S.detail({start:val('dStart'),end:val('dEnd'),locator:val('dLoc')})
   Object.assign(x,next);claimId=x.id;commit(c,'Updated dates and citation · '+x.id)
  })
 }
 on('idMerge',()=>{c.merges.push({from:val('idHide'),to:val('idKeep'),by:val('idBy'),check:val('idCheck'),reason:val('idWhy')});commit(c,'Merged '+val('idHide')+' into '+val('idKeep')+' · '+val('idWhy'))})
 c.merges.forEach((m,i)=>on('undo'+i,()=>{c.merges.splice(i,1);commit(c,'Reversed merge · '+m.from+' / '+m.to)}))
}
function networks(c){
 const graph=Net.build(shown,{origins:false,files:false,policy:'supported',aliases:S.aliases(rows,c)})
 const groups=S.clusters(graph).filter(a=>a.length>1)
 const latest=shown[0]?.time.slice(0,10)||today(),earliest=shown.at(-1)?.time.slice(0,10)||today()
 $('deskGrid').innerHTML=card('Compare effective dates','<p>Compare supported claims in Explorer scope using the current review status. This does not reconstruct a historical case version.</p><div class=row>'+input('dayA','Earlier',earliest,'date')+input('dayB','Later',new Date(Date.parse(latest)+86400000).toISOString().slice(0,10),'date')+'</div><label><input id=strictDates type=checkbox checked> Require both bounds</label>'+btn('compareDates','Compare dates')+'<div id=delta class=scrollBox></div>')+
 card('Communities · '+groups.length,'<p>Label propagation over supported relationships, all effective dates. Shared publishers, file links and singletons are excluded. Group membership is exploratory.</p><div class=scrollBox>'+groups.map((group,i)=>line('<b class=mint>Group '+(i+1)+' · '+group.length+'</b><p>'+group.map(k=>esc(graph.nodes.get(k).label)).join(' · ')+'</p>')).join('')+'</div>')
 function compare(){
  const d=S.compare(shown,val('dayA'),val('dayB'),$('strictDates').checked)
  $('delta').innerHTML='<p class=mint>'+d.added.length+' entered · '+d.lost.length+' left · '+d.stable+' active on both</p><p>'+d.unknown+' with incomplete dates</p>'+[d.added,d.lost].map((list,i)=>list.map(({r,x})=>line((i?'Left':'Entered')+' · '+esc(r.title+' · '+(x.from.label||'Event')+' → '+x.verb+' → '+(x.to.label||'Event')+' · '+x.locator))).join('')).join('')
 }
 on('compareDates',compare);compare()
}
function hypotheses(c){
 const r=shown.find(v=>v.uid===anchor)||shown[0]
 const tally=S.summary(c,shown)
 const saved=c.ratings.find(x=>x.uid===r?.uid)
 $('deskGrid').innerHTML=card('Competing explanations',input('ideaA','Hypothesis A',c.ideas[0])+input('ideaB','Hypothesis B',c.ideas[1])+btn('keepIdeas','Save hypotheses')+
 '<p>Potential dependency families, counted once per column. Shared URLs, origins, hashes or wording can group distinct accounts. A family can appear on both sides.</p>'+tally.map((v,i)=>line((i?'B':'A')+' · '+v.against+' against / '+v.consistent+' consistent · '+v.conflict+' mixed')).join('')+
 '<div class=scrollBox>'+c.ratings.filter(x=>shown.some(v=>v.uid===x.uid)).map(x=>line(esc(rows.find(v=>v.uid===x.uid).title+' · '+x.a+' / '+x.b+' · '+x.why))).join('')+'</div>')+
 card('Assess one report',r?select('chooseReport','Evidence',shown.map(v=>[v.uid,v.title]),r.uid)+'<p>'+esc(r.origin+' · '+r.note)+'</p><div class=row>'+select('markA','Against A',S.marks,saved?.a)+select('markB','Against B',S.marks,saved?.b)+'</div>'+input('whyMark','Reason or falsifying observation',saved?.why)+btn('rateEvidence','Save assessment')+'<h2>Local model suggestions</h2><p>TF-IDF nearest neighbors over titles and notes. Similarity measures vocabulary overlap. Inspect the shared words and source before adding a proposed link.</p><div id=relatedDesk></div>':'No reports in scope.')
 on('keepIdeas',()=>{
  const ideas=[val('ideaA'),val('ideaB')]
  if(!ideas.every(Boolean)||ideas[0]===ideas[1])throw Error('Enter two different hypotheses.')
  if(c.ratings.length&&JSON.stringify(ideas)!==JSON.stringify(c.ideas)){if(!confirm('Changing hypotheses clears prior ratings. Continue?'))return;c.ratings=[]}
  c.ideas=ideas;commit(c,'Saved competing hypotheses')
 })
 if(!r)return
 on('chooseReport',()=>{anchor=val('chooseReport');drawDesk()},'onchange')
 on('rateEvidence',()=>{
  if(!c.ideas.every(Boolean)||val('ideaA')!==c.ideas[0]||val('ideaB')!==c.ideas[1]||!val('whyMark'))throw Error('Save both hypotheses and give a reason.')
  c.ratings=c.ratings.filter(v=>v.uid!==r.uid);c.ratings.push({uid:r.uid,a:val('markA'),b:val('markB'),why:val('whyMark')});commit(c,'Assessed '+r.title)
 })
 const list=S.suggest(shown,r)
 $('relatedDesk').innerHTML=list.map(({q,score,shared},i)=>line(esc(q.title+' · '+q.origin+' · '+score.toFixed(3))+'<p>'+esc(shared.slice(0,10).join(', '))+'</p>'+btn('propose'+i,'Add proposed similarity'))).join('')||'No matching words in other reports.'
 list.forEach(({q,shared,score},i)=>on('propose'+i,()=>{
  if(r.links.length>=100||rows.some(v=>v.links.some(x=>x.verb==='shares wording with'&&[x.from.id,x.to.id].includes(r.uid)&&[x.from.id,x.to.id].includes(q.uid))))throw Error('Duplicate or claim limit reached.')
  const ref=v=>({type:'Event',id:v.uid})
  const x=Net.claim({from:ref(r),to:ref(q),id:crypto.randomUUID(),state:'Proposed',verb:'shares wording with',locator:'Report titles and notes',basis:('TF-IDF cosine '+score.toFixed(3)+' · '+shared.slice(0,10).join(', ')).slice(0,500)})
  Net.validate(rows.map(v=>v===r?{...r,links:[...r.links,x]}:v));r.links.push(x);commit(c,'Added proposed similarity · '+x.id)
 }))
}
const file=id=>'<input type=file accept=".json" id="'+id+'">'
async function read(id){
 const f=$(id).files[0]
 if(!f||f.size>25000000)throw Error('Select a JSON file up to 25 MB.')
 return JSON.parse(await f.text())
}
let batch=null
function blinded(){
 $('deskGrid').innerHTML=card('Coordinator','<p>Generate a randomized review packet from supported and disputed claims in Explorer scope. The key uses existing analyst decisions. Send only the review packet to a separate reviewer. Check notes, identifiers and citations for sensitive details or clues first.</p>'+btn('makeBlind','Prepare batch')+'<div id=batchInfo></div><h2>Compare returned answers</h2><label>Private key file '+file('keyFile')+'</label><label>Completed review '+file('returned')+'</label>'+btn('scoreReview','Score agreement')+'<output id=scoreOut></output>')+
 card('Independent reviewer','<p>Open the supplied packet here in a separate session. Choose Unsure if the provided information is insufficient. Record reasons. Download your response before leaving.</p><label>Review packet '+file('blindFile')+'</label><div id=blindQuestions></div>')
 function showBatch(){
  if(!batch)return
  $('batchInfo').innerHTML='<p>'+batch.packet.items.length+' items · '+batch.packet.batch.slice(0,8)+'</p>'+btn('getKey','Download private key')+btn('getQuestions','Download review packet')
  on('getKey',()=>saveJSON('private-key-'+batch.key.batch+'.json',batch.key))
  on('getQuestions',()=>saveJSON('review-'+batch.packet.batch+'.json',batch.packet))
 }
 on('makeBlind',()=>{batch=S.blind(shown);showBatch()});showBatch()
 on('scoreReview',async()=>{
  $('scoreOut').textContent=''
  const k=await read('keyFile'),s=await read('returned'),v=S.score(k,s)
  $('scoreOut').textContent=v.agree+' of '+v.total+' agreed · '+v.over+' supported against disputed · '+v.miss+' disputed against supported · '+v.unsure+' unsure. Reviewer time '+Number(s.seconds)+' seconds. Agreement with a provisional key cannot establish accuracy.'
 })
 on('blindFile',async()=>{
  const p=await read('blindFile')
  if(p.kind!=='TF-review'||typeof p.batch!=='string'||!Array.isArray(p.items)||!p.items.length||p.items.length>10000||new Set(p.items.map(t=>t.id)).size!==p.items.length)throw Error('Invalid review packet')
  packet=p;started=Date.now()
  $('blindQuestions').innerHTML=input('reviewCode','Reviewer code')+'<div class=scrollBox>'+p.items.map((t,i)=>line('<b>'+esc(t.claim)+'</b><p>'+esc([t.report,t.source,t.time,t.locator,t.excerpt].join(' · '))+'</p>'+select('decision'+i,'Assessment',['','Supported','Disputed','Unsure'])+input('comment'+i,'Reason'))).join('')+'</div>'+btn('sendBlind','Download answers')
  on('sendBlind',()=>{
   const answers=packet.items.map((t,i)=>({id:t.id,decision:val('decision'+i),reason:val('comment'+i)}))
   if(!val('reviewCode')||answers.some(x=>!x.decision||!x.reason))throw Error('Enter reviewer code and all assessments with reasons.')
   saveJSON('answers-'+packet.batch+'.json',{kind:'TF-response',batch:packet.batch,reviewer:val('reviewCode'),seconds:Math.round((Date.now()-started)/1000),answers})
  })
 },'onchange')
}
function controls(c){
 const due=c.retain&&c.retain<today()
 $('deskGrid').innerHTML=card('Assignment and review','<div class=row>'+input('owner6','Case owner',c.owner)+input('peer6','Peer reviewer',c.reviewer)+'</div><div class=row>'+select('phase6','Stage',S.states,c.stage)+input('due6','Review due',c.due,'date')+'</div>'+select('class6','Disclosure',S.levels,c.level)+input('retain6','Retention review date',c.retain,'date')+'<label><input type=checkbox id=hold6 '+(c.hold?'checked':'')+'> Preservation hold</label>'+btn('storeCase','Save case controls')+
 '<p>Save before adding tasks. Export the full case to keep these decisions. Shared revisions require the private team service.</p>')+
 card('Work queue · '+c.tasks.filter(t=>!t.done).length+' open',input('task6','Task')+'<div class=row>'+input('worker6','Assigned to')+input('deadline6','Deadline','','date')+'</div>'+btn('addTask6','Add task')+'<div class=scrollBox>'+c.tasks.map((t,i)=>line(esc(t.name+' · '+t.assignee+' · '+(t.deadline||'No deadline')+(t.deadline&&t.deadline<today()&&!t.done?' · overdue':''))+' '+btn('taskFlip'+i,t.done?'Reopen':'Complete'))).join('')+'</div>')+
 card('Disclosure and retention','<p class=mint>'+esc(c.level)+(due?' · Retention review overdue':'')+(c.hold?' · On hold':'')+'</p><p>Release exports counts only. Requires a closed case, completed tasks, separate named reviewers, a current retention date and clearance. Holds block release and this cleanup action. These are local workflow checks. Full backups, GraphML and other exports can contain identifying information.</p>'+btn('release6','Download cleared counts')+'<p>Clear the current browser case after review. This leaves team records, backups and originals untouched.</p>'+btn('purge6','Clear reviewed session'))
 on('storeCase',()=>commit({...c,owner:val('owner6'),reviewer:val('peer6'),due:val('due6'),stage:val('phase6'),level:val('class6'),retain:val('retain6'),hold:$('hold6').checked},'Saved case controls · '+val('phase6')+' · '+val('class6')+($('hold6').checked?' · hold':'')))
 on('addTask6',()=>{c.tasks.push({name:val('task6'),assignee:val('worker6'),deadline:val('deadline6'),done:false});commit(c,'Assigned task · '+val('task6'))})
 c.tasks.forEach((t,i)=>on('taskFlip'+i,()=>{t.done=!t.done;commit(c,(t.done?'Completed ':'Reopened ')+t.name)}))
 on('release6',()=>{
  if($('hold6').checked||val('class6')!==c.level)throw Error('Check hold or unsaved disclosure changes.')
  const data=S.release(rows,c,today());saveJSON('TraceField-counts.json',data);record('Exported cleared counts')
 })
 on('purge6',()=>{
  if(c.hold||$('hold6').checked||!c.retain||c.retain>today())throw Error('Remove any hold through review and wait for the scheduled date.')
  if(confirm('Clear the current local case? Export any needed backup first.'))replace([],'Working case')
 })
}
window.resetDesk=()=>{D.replaceChildren();packet=batch=null;claimId=anchor='';tab=0}
window.drawDesk=()=>{
 const c=cfg()
 D.innerHTML='<div class=row><h2>Case desk</h2><small class=push>'+rows.length+' reports · '+shown.length+' in scope · '+esc(c.stage)+' · '+esc(c.level)+(c.hold?' · HOLD':'')+(c.retain&&c.retain<today()?' · RETENTION REVIEW DUE':'')+'</small></div><div class=row>'+tabs.map((t,i)=>'<button id="deskTab'+i+'" class="'+(tab===i?'selected':'')+'" aria-pressed="'+(tab===i)+'">'+t+'</button>').join('')+'</div><p id=deskMessage role=status>Save each edit before changing views. Evidence and analysis follow Explorer filters. Case controls and identity decisions apply across the case.</p><div class=cards id=deskGrid></div>'
 tabs.forEach((t,i)=>on('deskTab'+i,()=>{tab=i;drawDesk()}))
 ;[evidence,networks,hypotheses,blinded,controls][tab](c)
}
})()
