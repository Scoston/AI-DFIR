'use strict'
const ledgerEvidence=typeof module!=="undefined"?require("./evidence.js"):Evidence
const Ledger=(()=>{
 const S=typeof module==='undefined'?Sources11:require('./sources.js')
 function create(){
  let rows=[],size=0
  function append(batch){
   const add=batch.map(p=>{
    if(!p.link||!Number.isFinite(Date.parse(p.collected)))throw Error('Missing link or collection time')
    const {history,truncated,...copy}=p
    for(const f of ['ingested','effective','until'])if(copy[f]&&!Number.isFinite(Date.parse(copy[f])))throw Error('Invalid evidence interval')
    if(copy.until&&!(Date.parse(copy.effective||copy.time)<Date.parse(copy.until)))throw Error('Invalid effective interval')
    return {...copy,ingested:copy.ingested||new Date().toISOString()}
   })
   const bytes=new TextEncoder().encode(JSON.stringify(add)).length
   if(rows.length+add.length>10000||size+bytes>9500000)throw Error('Archive full. Export observations and clear before retrying. Batch declined.')
   rows.push(...add);size+=bytes
  }
  function asOf(at,valid,entered){return ledgerEvidence.replay(rows,at,valid,entered)}
  return {append,asOf,export:()=>({posts:rows.map(p=>({...p}))}),clear(){rows=[];size=0},count:()=>rows.length}
 }
 function compare(a,b){
  if(!a||!b||a.link===b.link)throw Error('Select two distinct reports.')
  const norm=s=>s.normalize('NFKC').toLowerCase().replace(/https?:\/\/\S+/g,'').replace(/\bvia bulletin\b/g,'').replace(/[^\p{L}\p{N}]+/gu,' ').trim()
  const x=norm(a.text),y=norm(b.text)
  const shared=!!S.review([a,b]).shared.length,same=!!x&&x===y,via=[a,b].some(p=>/\bvia bulletin\b/i.test(p.text))
  const signals=[]
  if(shared)signals.push('Shared URL')
  if(same)signals.push('Matching wording')
  if(via)signals.push('Bulletin attribution')
  if(a.english&&b.english&&norm(a.english)&&norm(a.english)===norm(b.english))signals.push('Matching translation')
  const score=-2.2956+2.70074*shared+2.12858*same+1.92331*via
  return {signals,modelFlag:score>=0,verdict:signals.length?'Review possible dependence':'Unresolved origin'}
 }
 return {create,compare}
})()
if(typeof module!=='undefined')module.exports=Ledger
