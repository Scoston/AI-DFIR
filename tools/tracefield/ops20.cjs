'use strict'
// Local research operations. No network or background service on the public site.
const fs=require('node:fs'),{digest,verify}=require('./verify20.cjs'),Q=require('./dist/science.js')
function prepare(journal,anchor){
 verify(journal,anchor)
 const r=journal.history.at(-1)
 return {anchor,question:r.inputs.question,deadline:r.inputs.deadline,evidence:r.items.map(({text,title,source,link,origin,collected,time,effective,until,ingested})=>({text,title,source,link,origin,collected,time,effective,until,ingested}))}
}
function reconcile(journal,anchor,reply){
 const pack=prepare(journal,anchor),r=journal.history.at(-1)
 if(reply.packet!==digest(pack)||![reply.reviewer,reply.finding,reply.basis].every(x=>typeof x==='string'&&x.trim())||reply.reviewer.trim().toLowerCase()===r.inputs.owner.trim().toLowerCase())throw Error('Invalid reviewer or packet')
 return {anchor,reviewer:reply.reviewer,finding:reply.finding,basis:reply.basis,replyDigest:digest(reply),original:r.brief}
}
function read(file){
 if(fs.statSync(file).size>50000000)throw Error('File too large')
 return JSON.parse(fs.readFileSync(file,'utf8'))
}
function monitor(file){
 let previous=''
 function step(){
  try{
   const a=read(file),sig=digest(a)
   if(sig===previous)return
   const r=Q.monitor(a)
   console.log(JSON.stringify({at:new Date().toISOString(),sig,...r}))
   previous=sig
  }catch(e){console.error('No measurement. Check format, access and sample count.');previous=''}
 }
 step();fs.watchFile(file,{interval:5000},step)
}
if(require.main===module){
 const [cmd,file,anchor,target]=process.argv.slice(2)
 if(cmd==='monitor')monitor(file)
 else if(cmd==='prepare'){
  const packet=prepare(read(file),anchor)
  fs.writeFileSync(target,JSON.stringify({packet,reply:{packet:digest(packet),reviewer:'',finding:'',basis:''}},null,2),{mode:0o600,flag:'wx'})
 }else if(cmd==='compare')console.log(JSON.stringify(reconcile(read(file),anchor,read(target).reply)))
 else throw Error('Use monitor, prepare or compare. See V2.md.')
}
module.exports={prepare,reconcile}
