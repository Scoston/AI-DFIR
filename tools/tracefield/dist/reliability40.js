// SPDX-License-Identifier: Apache-2.0
'use strict'
const Reliability40=(()=>{
 const E=typeof module==='undefined'?Evidence:require('./evidence.js')
 const norm=s=>String(s??'').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,' ')
 const group=(m,k,v)=>{if(!m.has(k))m.set(k,[]);m.get(k).push(v)}
 const clean=s=>norm(s).replace(/https?:\/\/\S+/gu,'').replace(/\bvia bulletin\b/g,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
 const validDate=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\dT([01]\d|2[0-3]):[0-5]\d(:[0-5]\d(\.\d{1,3})?)?(Z|[+-]\d\d:\d\d)$/.test(s)&&isFinite(Date.parse(s))&&new Date(s.slice(0,10)).toISOString().slice(0,10)===s.slice(0,10)
 // Only direct identifiers and exact media join families. References and wording are leads.
 function graph(rows){
  return E.graph(rows.map(({origin,originalId,source,link,media})=>({origin,originalId,source,link,media})))
 }
 function screen(rows,ids){
  if(rows.length!==ids.length)throw Error('Missing family identifiers')
  const count=n=>n*(n-1)/2, sizes=new Map(),index=new Map(),refs=new Map(),attribution=[]
  for(const [i,r] of rows.entries()){
   sizes.set(ids[i],(sizes.get(ids[i])||0)+1)
   const body=String(r.text||r.title||'')
   for(const [type,text] of [['wording',body],['translation',r.english]]){
    const key=clean(text)
    if(key)group(index,type+' '+key,i)
   }
   if(/\bvia bulletin\b/i.test(body))attribution.push(i+1)
   for(const url of new Set((body+' '+(r.note||'')).match(/https?:\/\/[^\s<>]+/gi)||[]))group(refs,url,i)
  }
  const total=count(rows.length)-[...sizes.values()].reduce((s,n)=>s+count(n),0)
  const matches=m=>[...m].filter(([,a])=>new Set(a.map(i=>ids[i])).size>1)
    .map(([k,a])=>({records:[...new Set(a)].map(i=>i+1),signals:[m===refs?'background reference':k.split(' ')[0]]}))
  const signals=matches(index)
  if(attribution.length&&total)signals.push({records:attribution,signals:['unresolved bulletin origin']})
  return {pairs:total,truncated:false,signals,references:matches(refs),method:'Exact indexed rules only. No semantic coverage implied.'}
 }
 function interpret(r,f){
  const text=r.text||r.title||'',target=norm(f.target),entity=norm(r.entity||target)
  const alias=Array.isArray(f.aliases)&&f.aliases.some(a=>norm(a)===entity)
  if(!entity||entity!==target&&!alias)return 'unlinked entity'
  // Constrained grammar prevents a status about a second entity being bound to the target.
  const phrase=clean(text)
  const name=clean(entity)
  if(!phrase.startsWith(name)||!name)return 'unlinked entity'
  const suffix=phrase.slice(name.length).trim()
  if(!/^(?:(?:status|is|est|está|ist|é) )?(?:open|closed|abiert[oa]|cerrad[oa]|ouvert[e]?|ferm[ée]e?|geöffnet|geschlossen|открыт[аоы]?|закрыт[аоы]?|关闭|封闭|开放|開放|مفتوح|مغلق|閉鎖|chius[oa]|apert[oa]|fechad[oa]|abert[oa])$/u.test(suffix))return 'outside controlled language'
  const value=norm(r.value)
  if(!['open','closed'].includes(value))return 'unsupported predicate'
  if(E.meaning(text,entity)!==value)return 'unresolved entity, modality or polarity'
  if(r.english&&(!r.translator||interpret({...r,text:r.english,english:'',entity:target},f)!=='supports'))return 'translation conflict'
  return 'supports'
 }
 function check(r,f,now){
  const issues=[]
  if(typeof r.independence!=='string'||r.independenceStatus!=='verified'||!norm(r.independence)||/unknown|shared|common upstream|unverified|not\b|same\b|dependent\b|derived|disputed|uncertain|unsure|^n\/?a$|^no$|неизвест|未知|不独立/u.test(norm(r.independence).replace(/\bindependent\b/g,'')))issues.push('Independence unverified')
  if(r.integrity==='disputed'||(r.media||[]).some(m=>!/^[a-f0-9]{64}$/i.test(m.sha256)||!m.locator||r.integrity!=='reviewed'))issues.push('Media review incomplete')
  const meaning=interpret(r,f)
  if(meaning!=='supports')issues.push(meaning)
  const cut=f.asOf?Math.min(now,Date.parse(f.asOf)):now
  if(f.asOf&&!validDate(f.asOf)||!r.collected||!r.ingested)issues.push('Missing acquisition or cutoff time')
  for(const k of ['collected','ingested','effective','time'])if(r[k]!=null&&(!validDate(r[k])||Date.parse(r[k])>cut))issues.push('Invalid or future '+k)
  if(Date.parse(r.ingested)<Date.parse(r.collected))issues.push('Ingestion precedes collection')
  if(r.until!=null&&(!validDate(r.until)||Date.parse(r.until)<=cut))issues.push('Expired observation')
  return issues
 }
 function events(cal){
  const bins=new Map(),seen=new Set()
  for(const r of cal){
   const k=norm(r.eventId)
   if(typeof r.eventId!=='string'||!k||!validDate(r.resolved)||seen.has(r.id))throw Error('Supply unique records, event IDs and resolution times')
   seen.add(r.id);group(bins,k,r)
  }
  const out=[]
  for(const rows of bins.values()){
   if(rows.some(r=>r.y!==rows[0].y||r.p!==rows[0].p||r.resolved!==rows[0].resolved))throw Error('Resolve repeated event differences')
   out.push(rows[0])
  }
  return out.sort((a,b)=>Date.parse(a.resolved)-Date.parse(b.resolved)||a.id.localeCompare(b.id))
 }
 function audit(rows,f,cal,scope,now){
  const selected=scope.index.map(i=>rows[i]),g=graph(selected),coverage=screen(selected,g.ids)
  const gaps=scope.index.flatMap(i=>check(rows[i],f,now).map(t=>t+' E'+(i+1)))
  for(const bucket of [...coverage.signals,...coverage.references])bucket.records=bucket.records.map(n=>scope.index[n-1]+1)
  if(f.entities){
   const registry=(typeof module==='undefined'?Review40:require('./review40')).registry(f.entities)
   if(!f.targetId||registry(f.target,f.region).id!==f.targetId)gaps.push('Ambiguous target registry entry')
   for(const i of scope.index)if(registry(rows[i].text||rows[i].title,rows[i].region||f.region).id!==f.targetId)gaps.push('Resolve entity E'+(i+1))
  }
  if(coverage.signals.length)gaps.push('Resolve cross-family dependencies')
  if(f.handling&&!['case','restricted'].includes(f.handling))gaps.push('Unsupported handling label')
  if(!validDate(f.deadline+'Z'))gaps.push('Invalid UTC deadline')
  let unique=[]
  try{
   unique=events(cal)
   const times=new Set(unique.map(r=>Date.parse(r.resolved)))
   const band=Math.min(4,Math.floor(+f.prob*5))
   const bandTimes=new Set(unique.filter(r=>r.p!==null&&Math.min(4,Math.floor(r.p*5))===band).map(r=>Date.parse(r.resolved)))
   if(unique.length&&(times.size<20||bandTimes.size<20))gaps.push('Insufficient distinct resolution times')
   if(f.asOf&&unique.some(r=>Date.parse(r.resolved)>Date.parse(f.asOf)))gaps.push('Calibration after cutoff')
  }catch(e){gaps.push(e.message)}
  return {gaps,coverage,unique}
 }
 return {norm,graph,screen,interpret,check,events,audit,validDate}
})()
if(typeof module!=='undefined')module.exports=Reliability40
