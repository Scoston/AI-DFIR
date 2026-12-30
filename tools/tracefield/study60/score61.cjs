// SPDX-License-Identifier: Apache-2.0
// Score resolved binary forecasts. One row per event/model. No network.
const assert=require('node:assert/strict')
function score(rows){
 const models=new Map(),truth=new Map(),pairs=[]
 for(const {model,family,event,domain,language,p,y,issued,resolved} of rows){
  assert([model,family,event,domain,language].every(s=>typeof s==='string'&&s.trim()))
  assert([0,1].includes(y)&&(p===null||Number.isFinite(p)&&p>=0&&p<=1))
  assert(Date.parse(issued)<Date.parse(resolved)&&Date.parse(resolved)<=Date.now())
  assert(!truth.has(event)||truth.get(event)===y);truth.set(event,y)
  const key=JSON.stringify([domain,language,model])
  if(!models.has(key))models.set(key,{model,family,domain,language,values:new Map()})
  const m=models.get(key);assert(m.family===family&&!m.values.has(event))
  m.values.set(event,{p,y,issued})
 }
 const all=[...models.values()]
 for(const a of all)for(const b of all.slice(all.indexOf(a)+1)){
  if(a.domain!==b.domain||a.language!==b.language)continue
  const shared=[...a.values].filter(([id,x])=>x.p!==null&&b.values.get(id)?.p!=null)
  const errors=shared.map(([id,x])=>[Number((x.p>=.5)!==!!x.y),Number((b.values.get(id).p>=.5)!==!!x.y)])
  const n=errors.length,u=errors.reduce((s,x)=>s+x[0],0),v=errors.reduce((s,x)=>s+x[1],0),both=errors.filter(([x,y])=>x&&y).length
  const den=Math.sqrt(u*v*(n-u)*(n-v))
  pairs.push({domain:a.domain,language:a.language,models:[a.model,b.model],sameFamily:a.family===b.family,n,bothWrong:both,correlation:den?(n*both-u*v)/den:null})
 }
 return {pairs,groups:all.map(({values,...meta})=>{
  const a=[...values.values()].filter(x=>x.p!==null).sort((x,y)=>Date.parse(x.issued)-Date.parse(y.issued))
  const loss=row=>(row.p-row.y)**2
  const avg=l=>l.length?l.reduce((s,x)=>s+loss(x),0)/l.length:null
  const bins=Array.from({length:10},(_,i)=>a.filter(x=>Math.min(9,Math.floor(x.p*10))===i))
  return {...meta,total:values.size,answered:a.length,abstained:values.size-a.length,brier:avg(a),calibrationGap:a.length?bins.reduce((s,l)=>s+Math.abs(l.reduce((t,x)=>t+x.p-x.y,0)),0)/a.length:null,
  confidentWrong:a.filter(x=>Math.abs(x.p-x.y)>=.9).length,driftDelta:a.length>=40?avg(a.slice(-20))-avg(a.slice(-40,-20)):null}
 })}
}
module.exports=score
if(require.main===module){
 if(process.argv[2])console.log(JSON.stringify(score(JSON.parse(require('fs').readFileSync(process.argv[2],'utf8'))),null,2))
 else{
 const rows=Array.from({length:41},(_,i)=>({event:String(i),model:'A',family:'X',domain:'test',language:'en',p:i===40?null:i<20?1:0,y:1,issued:new Date(i).toISOString(),resolved:'2025-01-01T00:00:00Z'}))
 const r=score([...rows,...rows.map(x=>({...x,model:'B'}))])
 assert.equal(r.groups[0].driftDelta,1);assert.equal(r.groups[0].brier,.5);assert.equal(r.groups[0].calibrationGap,.5);assert.equal(r.groups[0].confidentWrong,20);assert.equal(r.groups[0].abstained,1);assert.equal(r.pairs[0].correlation,1)
 assert.throws(()=>score([...rows,rows[0]]));assert.throws(()=>score([{...rows[0],p:2}]))
 console.log('Forecast fixture passed')
 }
}
