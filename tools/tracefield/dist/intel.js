'use strict'
;(()=>{
const ref='https://github.com/Scoston/AI-DFIR/blob/feature/tracefield/tools/tracefield/V11.md'
const node=(tag,text)=>{const el=document.createElement(tag);el.textContent=text;return el}
function link(box,label,url){
 if(!url)return
 const a=node('a',label);a.href=url;a.target='_blank';a.rel='noreferrer';a.style.color='#58e6ca';box.append(a,'  ')
}
$('breaches').innerHTML=`<div class=row><h2>Public breach register</h2><button id=exportB class=push>Export visible records</button></div>
<p>Six selected US issuers · 28 Dec 2026 snapshot. Inclusion does not establish an AI connection. Dates refer to the event or detection and the public disclosure separately.</p>
<div class=row><label>Sector <select id=sector><option value="">All sectors</option></select></label><label>Search companies or data exposed <input type=search id=filterB placeholder="e.g. passport"></label><label>Price baseline <select id=anchorB><option value=incident>Incident or detection</option><option value=disclosed>Disclosure</option></select></label></div>
<p>USD · Digrin unadjusted monthly observations through Dec 28, including a partial December. Changes exclude dividends. Timing alone cannot establish the financial effect of a breach.</p>
<details><summary>Update from daily closing prices</summary><p>Upload a CSV with ticker,date,close in USD. Uses the first supplied trading day within seven days of an exact anchor and the last supplied quote. Month-only dates stay monthly. No automatic market feed.</p><input aria-label="Daily closing prices" type=file id=pricesB accept=".csv"><button id=resetB>Restore snapshot</button><output id=statusB role=status></output></details>
<p id=totalB role=status></p><div id=cardsB></div><p id=guideB></p>`
link($('guideB'),'SEC reporting rules','https://www.sec.gov/resources-small-businesses/small-business-compliance-guides/cybersecurity-risk-management-strategy-governance-incident-disclosure')
link($('guideB'),'Methods and sources',ref)
const sectors=[...new Set(Disclosures.map(r=>r.sector))].sort()
for(const s of sectors)$('sector').add(new Option(s,s))
let daily=new Map(),visible=[],generation=0,epoch=0
function render(){
 const q=$('filterB').value.trim().toLowerCase(),target=$('anchorB').value,box=$('cardsB')
 box.replaceChildren();visible=[]
 for(const sector of sectors){
  if($('sector').value&&$('sector').value!==sector)continue
  const rows=Disclosures.filter(r=>r.sector===sector&&[r.company,r.ticker,r.data,r.note].join(' ').toLowerCase().includes(q))
  if(!rows.length)continue
  box.append(node('h2',sector))
  const grid=node('div','');grid.className='skygrid';box.append(grid)
  for(const r of rows){
   const a=node('article',''),d=r[target].split('/')[0],series=Object.entries(r.prices)
   const custom=Watch.change(daily.get(r.ticker),d)
   const [from,base,to,last]=custom||[d.slice(0,7),r.prices[d.slice(0,7)],...series.at(-1)]
   const pct=(last/base-1)*100
   const label=node('strong',(pct>0?'+':'')+pct.toFixed(1)+'% · $'+base.toFixed(2)+' → $'+last.toFixed(2))
   label.style.color=pct<0?'#ffac9e':'#58e6ca'
   a.append(node('h3',r.ticker+' · '+r.company),node('p','Incident '+r.incident+' · Disclosed '+r.disclosed),node('strong','Reported exposure'),node('p',r.data),node('p',r.note),label,node('p',from+' → '+to+(custom?' · imported daily prices':' · monthly snapshot')))
   const detail=node('details','');detail.append(node('summary','Monthly price history'),node('p',series.map(([k,v])=>k+'  $'+v.toFixed(2)).join('  ·  ')));a.append(detail)
   const links=node('p','')
   link(links,r.ticker==='UNH'?'8-K/A':'8-K',r.eight);link(links,'10-K',r.annual);link(links,'Notice',r.notice);link(links,'Stock history','https://www.digrin.com/stocks/detail/'+r.ticker+'/price')
   a.append(links);grid.append(a)
   visible.push({...r,target,from,base,to,last,pct,basis:custom?'user CSV':'Digrin monthly snapshot as of 2026-12-28'})
  }
 }
 $('totalB').textContent=visible.length+(visible.length===1?' issuer · ':' issuers · ')+new Set(visible.map(r=>r.sector)).size+(new Set(visible.map(r=>r.sector)).size===1?' sector':' sectors')
}
$('sector').onchange=$('anchorB').onchange=$('filterB').oninput=render
$('exportB').onclick=()=>saveJSON('disclosures.json',visible)
$('pricesB').onchange=async()=>{
 const rev=++generation
 try{const f=$('pricesB').files[0];if(!f||f.size>5000000)throw Error('Select a CSV up to 5 MB.')
 const raw=await f.text();if(rev!==generation)return
 daily=Watch.prices(raw);$('statusB').textContent=daily.size+' tickers loaded. Check each displayed basis.';render()}
 catch(e){if(rev===generation){daily.clear();render();$('statusB').textContent=e.message}}
}
$('resetB').onclick=()=>{generation++;daily.clear();$('pricesB').value=$('statusB').textContent='';render()}
render()
$('bots').innerHTML=`<div class=row><h2>Bot activity</h2><button id=demoBot class=primary>Try example traffic</button><button id=clearBot>Clear traffic</button></div>
<p>Review your own gateway or WAF logs on this device. Agent names are claims. An automated scan, browser signature or burst of requests cannot establish AI use or malicious intent.</p>
<article><details><summary>Check crawler network ranges</summary><p>Download the operator’s current <a href="https://openai.com/gptbot.json" target=_blank rel=noreferrer>GPTBot</a> or <a href="https://openai.com/searchbot.json" target=_blank rel=noreferrer>OAI-SearchBot</a> range file. Choose it before importing a log with trusted clientIp fields. Local IPv4 range membership only. Verify file origin and date independently. IPs are omitted from summaries unless included as aliases or labels.</p>
<label>Operator <select id=op20><option>GPTBot</option><option>OAI-SearchBot</option></select></label>
<input type=file id=prefix20 accept=".json" aria-label="Operator prefixes"></details><div class=row><input type=file aria-label="Request log"  id=botInput accept=".json,.jsonl"><label><input type=checkbox id=priorBot> Review queue only</label><button id=saveBot>Export summaries</button></div>
<p>JSON array or JSONL · source alias, time with zone, numeric status. Optional agent, path, provider label and defensive alert. Remove secrets and personal identifiers first. Up to 25,000 rows and 8 MB.</p>
<p role=status id=botStatus></p><div id=botList class=scrollBox></div></article>
<div class=skygrid><article><h2>AI-assisted campaigns</h2><p>ARTEX is a framework. GTG-1002 is a reported campaign actor. Compare approved incident reports with your own security alerts, access records and endpoint evidence. Never attribute a tool from timing or a single header.</p><p id=attackLinks></p></article>
<article><h2>Crawlers and internet scanners</h2><p>Separate indexing, user-requested retrieval and internet measurement. Corroborate claimed names with operator records or verified edge labels. Shodan and Censys visibility alone does not prove attacker activity.</p><p id=botLinks></p></article></div>`
for(const [name,url] of [['CERT-EU · ARTEX','https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex'],['Anthropic · GTG-1002','https://www-cdn.anthropic.com/d7dd50dd1185f59be051b307150d877f2b82bd2c.pdf'],['Review guide',ref]])link($('attackLinks'),name,url)
for(const [name,url] of [['Shodan','https://book.shodan.io/behind-the-scenes/crawler-algorithm/'],['Censys','https://docs.censys.com/docs/internet-scanning'],['OpenAI','https://developers.openai.com/api/docs/bots'],['Google','https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests'],['Cloudflare','https://developers.cloudflare.com/bots/concepts/bot/verified-bots/']])link($('botLinks'),name,url)
let groups=[],origin=''
function draw(){
 const list=$('botList');list.replaceChildren()
 const subset=groups.filter(g=>!$('priorBot').checked||g.priority)
 $('botStatus').textContent=origin+' · '+subset.length+(subset.length===1?' group · ':' groups · ')+groups.filter(g=>g.priority).length+' for review · first 200 shown'
 for(const g of subset.slice(0,200)){
  const el=node('details','')
  el.append(node('summary',(g.priority?'Review':'Observed')+' · '+g.source+' · '+g.claim+' (claim) · '+g.count+(g.count===1?' request':' requests')),node('p',g.first+' → '+g.last),node('p',g.peak+' peak/min · '+g.paths+' route keys · '+g.denied+' denied · '+g.limited+' limited'),node('p',g.verification.join(' · ')||'Network unverified'),node('p','Reported provider labels · '+(g.labels.join(', ')||'none')+' · Alerts · '+(g.alerts.join(', ')||'none')))
  list.append(el)
 }
 $('saveBot').disabled=!subset.length
}
$('priorBot').onchange=draw
$('saveBot').onclick=()=>saveJSON('traffic-review.json',{origin,groups:groups.filter(g=>!$('priorBot').checked||g.priority)})
$('clearBot').onclick=()=>{epoch++;$('prefix20').value='';groups=[];origin='No traffic';$('botInput').value='';$('priorBot').checked=false;draw()}
$('demoBot').onclick=()=>{
 $('clearBot').onclick();origin='Synthetic traffic'
 groups=Watch.review(Array.from({length:14},(_,i)=>({source:'sample-'+Math.min(i,4),time:new Date(Date.UTC(2026,1,1,0,0,i)).toISOString(),agent:['GPTBot','CensysInspect','Shodan','ClaudeBot'][i]||'unknown',status:i<4?200:403,path:'/example',alert:i===4?'Gateway policy alert':''})));draw()
}
$('op20').onchange=$('prefix20').onchange=()=>{epoch++;groups=[];origin='Reimport log to check';$('botInput').value='';draw()}
$('botInput').onchange=async()=>{
 const rev=++epoch
 try{const f=$('botInput').files[0];if(!f||f.size>8000000)throw Error('Use a file up to 8 MB.')
 const raw=(await f.text()).trim();if(rev!==epoch)return
 const ranges=$('prefix20').files[0]
 if(ranges?.size>1000000)throw Error('Range file exceeds 1 MB.')
 const check=ranges?Watch.prefixCheck(JSON.parse(await ranges.text())):null
 if(rev!==epoch)return
 groups=Watch.review(raw.startsWith('[')?JSON.parse(raw):raw.split(/\r?\n/).map(s=>JSON.parse(s)),check,$('op20').value);origin='Imported · attribution unverified';draw()}
 catch(e){if(rev===epoch){groups=[];origin=e instanceof SyntaxError?'Invalid JSON':e.message;draw()}}
}
window.resetIntel=()=>{$('filterB').value=$('sector').value='';$('anchorB').value='incident';$('resetB').onclick();$('clearBot').onclick()}
$('clearBot').onclick()
})()
