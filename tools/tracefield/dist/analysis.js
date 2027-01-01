'use strict'
const analysisEvidence=typeof module!=="undefined"?require("./evidence.js"):Evidence
const TF=(()=>{
const key=s=>s.toLowerCase().trim().replace(/\s+/g,' ')
function redact(s,extra=[]){
 let t=s.replace(/[\w.+-]+@[\w.-]+\.[\w-]+/g,'[email]').replace(/https?:\/\/[^\s]+/gi,'[link]').replace(/\b\d{3}-\d{2}-\d{4}\b/g,'[ID]').replace(/(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b/g,'[phone]').replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,'[IP]')
 for(const x of extra)if(x.trim())t=t.replace(new RegExp(x.trim().replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi'),'[masked]')
 return t
}
function claims(r){
 let all=[],s=r.title+'\n'+r.note
 for(const m of s.matchAll(/^claim:\s*([^=\n]{1,80})=([^\n]{1,100})$/gim))all.push([key(m[1]),key(m[2])])
 for(const m of s.matchAll(/\b(bridge|airport|road|harbor|port|runway|school|station)\s+(?:is |was |remains )?(open|closed|reopened|closure|shut)\b/gi))all.push([key(m[1])+' status',/open/i.test(m[2])?'open':'closed'])
 return all
}
function analyze(rows){
 const groups=new Map(),items=new Map(),seen=new Map(),issues=[]
 for(const [i,r] of rows.entries()){
 let origin=key(r.origin||r.source)
 if(!groups.has(origin))groups.set(origin,[])
 groups.get(origin).push(i)
 for(let media of r.media||[])if(/^[a-f0-9]{64}$/i.test(media.sha256)){
 let k=media.sha256.toLowerCase()
 if(!items.has(k))items.set(k,new Set())
 items.get(k).add(i)
 }
 for(let [field,value] of claims(r)){
 let previous=seen.get(field)||[]
 let match=previous.find(v=>v.value!==value&&Math.abs(Date.parse(v.r.time)-Date.parse(r.time))<=86400000&&Math.abs(v.r.lat-r.lat)<=.05&&Math.abs(v.r.lon-r.lon)<=.05)
 if(match&&issues.length<100)issues.push({field,i,j:match.i,value,other:match.value})
 previous.unshift({value,i,r});seen.set(field,previous)
 }
 }
 const repeated=[...items.values()].filter(a=>a.size>1)
 const shared=new Set(repeated.flatMap(a=>[...a]))
 const lineage=analysisEvidence.graph(rows)
 const scores=rows.map((r,i)=>{
 let n=lineage.families.get(lineage.ids[i]).length
 return {count:n,shared:shared.has(i),dependency:shared.has(i)?100:Math.round(100*(1-1/n)),provenance:25*(Number(!!r.source)+Number(!!r.time)+Number(!!r.origin&&key(r.origin)!==key(r.source))+Number(r.media.some(m=>/^[a-f0-9]{64}$/i.test(m.sha256))))}
 })
 return {scores,issues,groups,repeated}
}
function search(q,rows){
 let text=key(q),days=Number(text.match(/last (\d+) hours?/)?.[1]),latest=Math.max(...rows.map(r=>Date.parse(r.time)))
 let {scores,issues}=analyze(rows),flag=new Set(issues.flatMap(x=>[x.i,x.j]))
 let words=text.replace(/last \d+ hours?/g,'').replace(/\b(show|find|which|were|are|the|me|with|have|has|all|events?|cases?|reports?|from|in|on|and|for|of|a|an|shared|origins?|duplicate|evidence|media|unreviewed|disputed|supported|conflicts?|contradictions?|sources?|list|what|only|there|saw|contains?|about|last|recordings?)\b/g,' ').split(/[^\p{L}\p{N}-]+/u).filter(Boolean)
 return rows.map((r,i)=>i).filter(i=>{
 let r=rows[i],body=key([r.title,r.layer,r.note,r.source,r.origin].join(' '))
 return (!days||latest-Date.parse(r.time)<=days*3600000)&&(!/shared|duplicate/.test(text)||scores[i].dependency>0)&&(!/conflict|contradiction/.test(text)||flag.has(i))&&(!/media|evidence|recording/.test(text)||r.media.length)&&(!/unreviewed|disputed|supported/.test(text)||text.includes(key(r.review)))&&words.every(w=>body.includes(w))
 })
}
function diffs(a,b,threshold){
 if(a.length!==b.length||!a.length||a.length%4||!Number.isFinite(threshold)||threshold<0||threshold>255)throw Error('Check image dimensions and threshold.')
 let rgba=new Uint8ClampedArray(a.length),changed=0,total=0
 for(let i=0;i<a.length;i+=4){
 if(!a[i+3]||!b[i+3])continue
 total++
 const delta=(Math.abs(a[i]-b[i])+Math.abs(a[i+1]-b[i+1])+Math.abs(a[i+2]-b[i+2]))/3
 if(delta>threshold){changed++;rgba.set([255,83,53,255],i)}
 else rgba.set([b[i]*.45,b[i+1]*.45,b[i+2]*.45,255],i)
 }
 if(!total)throw Error('No shared opaque pixels.')
 return {changed,total,rgba}
}
async function sha(value){
 return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',typeof value==='string'?new TextEncoder().encode(value):value)),v=>v.toString(16).padStart(2,'0')).join('')
}
async function seal(data){
 let head='TraceField custody 1'
 const hashes=[]
 for(let entry of data.trail){head=await sha(JSON.stringify([head,entry]));hashes.push(head)}
 return {hashes,root:await sha(JSON.stringify([head,data.events,data.mode,data.exported]))}
}
async function verify(packet,anchor){
 const {hashes,root}=await seal(packet.data)
 return root===anchor.trim().toLowerCase()&&packet.root===root&&JSON.stringify(packet.hashes)===JSON.stringify(hashes)
}
function transcript(a,b){
 const tok=s=>(s.normalize('NFC').toLowerCase().match(/[\p{L}\p{N}]+/gu)||[])
 let x=tok(a),y=tok(b)
 if(!x.length||!y.length||x.length>2000||y.length>2000)throw Error('Use 1 to 2,000 words in each field.')
 let row=Array.from({length:y.length+1},(_,i)=>i)
 x.forEach((v,i)=>{let next=[i+1];y.forEach((w,j)=>next.push(Math.min(next[j]+1,row[j+1]+1,row[j]+Number(v!==w))));row=next})
 return {words:x.length,edits:row.at(-1),wer:row.at(-1)/x.length}
}
function report(rows,mask=true,extra=[],identityScope=rows){
 if(mask){
  const names=new Set(extra)
  for(const r of identityScope)for(const c of r.links||[])for(const n of [c.from,c.to])if(n?.type==='Person'){
   if(n.label)names.add(n.label)
   if(n.alias)names.add(n.alias)
  }
  extra=[...names].sort((a,b)=>b.length-a.length)
 }
 const {scores,issues,groups}=analyze(rows)
 let clean=v=>mask?redact(String(v),extra):String(v)
 let lines=['TraceField | Investigation report',new Date().toISOString(),mask?'Masked draft · check manually before release':'Full draft · contains case information',rows.length+' reports / '+groups.size+' origin labels / '+analysisEvidence.graph(rows).families.size+' potential dependency families','', 'Findings and review priorities']
 for(const x of issues)lines.push(clean(x.field+': '+x.value+' [E'+(x.i+1)+'] vs '+x.other+' [E'+(x.j+1)+']. Verify timing and subject.'))
 for(const g of groups.values())if(g.length>1)lines.push('Shared origin label: '+g.map(i=>'[E'+(i+1)+']').join(', '))
 if(!issues.length)lines.push('No conflicts detected by the limited claim rules. This does not establish agreement.')
 lines.push('','Evidence register · source descriptions and notes are unverified.')
 rows.forEach((r,i)=>lines.push('', '[E'+(i+1)+'] '+clean(r.title)+' | '+r.time+' | '+r.review,mask?'Source S'+([...groups.keys()].indexOf(key(r.origin||r.source))+1)+' · coordinates and file details withheld':r.source+' / '+r.origin+' / '+r.lat+', '+r.lon+' / '+r.media.map(m=>m.sha256).join(', '),'Dependency '+scores[i].dependency+' / provenance fields '+scores[i].provenance+' (heuristics, not truth scores)',clean(r.note)))
 const refs=new Map(rows.map((r,i)=>[r.uid,'[E'+(i+1)+']']))
 const label=n=>n.type==='Event'?refs.get(n.id):n.label+' ('+n.type+' '+n.id+')'
 if(rows.some(r=>r.links?.length)){
  lines.push('',mask?'Relationship details withheld. Review free text for names.':'Relationship ledger including withdrawn claims. Status is analyst supplied.')
  if(!mask)rows.forEach((r,i)=>{for(const x of r.links||[]){
   if(label(x.from)&&label(x.to))lines.push('[E'+(i+1)+'] '+x.state+' | '+label(x.from)+' — '+x.verb+' → '+label(x.to)+' | '+x.basis+' | '+(x.locator||'No pinpoint citation')+' | '+(x.start||'?')+' to '+(x.end||'?'))
  }})
 }
 return lines.join('\n')
}
return {redact,analyze,search,diffs,sha,seal,verify,transcript,report}
})()
if(typeof module!=='undefined')module.exports=TF
