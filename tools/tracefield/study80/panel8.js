// SPDX-License-Identifier: Apache-2.0
const el=id=>document.getElementById(id),box=el('input')
let result,epoch=0
function reset(){epoch++;result=null;el('save').disabled=true;el('status').textContent='Awaiting review';el('output').textContent=''}
function loadExample(){
 reset()
 const i=el('sample').selectedIndex,t=Date.now()
 const reports=['A','B'].map(id=>({id,entity:'Port A',lang:'en',quote:'Port A is open.',origin:'Observer '+id,independent:true,receipt:'Record '+id,reviewer:'Example '+id,at:t-60000,period:'Current shift',definition:'Access',scope:'Whole port'}))
 const c={entity:'Port A',answer:'open',citations:['A','B'],expected:2,hold:false,alternative:'Only one gate is open',uncertainty:'Two observers',reversal:'Updated closure notice',reports}
 if(i===0)reports[1].quote='Port A is closed.'
 if(i===1)reports[1].origin=reports[0].origin
 box.value=JSON.stringify(i===3?[{input:c,truth:'open',asOf:t,confidence:.8},{input:{...c,answer:'closed'},truth:'open',asOf:t,confidence:.8}]:c,null,2)
}
el('run').onclick=async()=>{
 reset();const current=epoch
 try{
 const raw=box.value,now=Date.now()
 if(raw.length>2000000)throw Error('Limit input to two million characters')
 const data=JSON.parse(raw),batch=Array.isArray(data)
 const report=batch?Review8.score(data):Review8.inspect(data,now)
 const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw))),x=>x.toString(16).padStart(2,'0')).join('')
 if(current!==epoch)return
 result={version:'8.0',now,raw,digest,report}
 el('status').textContent=batch?report.passed+' of '+report.size+' passed • '+report.falsePass+' incorrect':report.decision
 el('output').textContent=JSON.stringify(report,null,2)
 el('save').disabled=false
 }catch(e){el('status').textContent='Hold • '+e.message}
}
el('save').onclick=()=>{if(!result)return;const a=document.createElement('a');a.download='TraceField-review.json';a.href=URL.createObjectURL(new Blob([JSON.stringify(result)],{type:'application/json'}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
box.oninput=reset;el('clear').onclick=()=>{box.value='';reset()};el('load').onclick=loadExample;el('sample').onchange=loadExample;loadExample();el('run').click()
