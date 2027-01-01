'use strict'
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto')
const {execFileSync}=require('node:child_process'),start=require('./team.cjs'),a=require('node:assert/strict')
const root=fs.mkdtempSync(path.join(os.tmpdir(),'tf-drill-')),file=n=>path.join(root,n)
const env={...process.env,TRACE_BACKUP_KEY:crypto.randomBytes(32).toString('hex')}
async function phase(name,write){
 const token=crypto.randomBytes(20).toString('hex')
 const {app,db}=await start([{token,role:'editor',caseId:1,name:'fixture'}],file(name),0)
 const get=(method='GET',body)=>fetch('http://127.0.0.1:'+app.address().port+'/team/case',{method,headers:{authorization:'Bearer '+token,'X-TraceField':'workspace'},body})
 try{
  if(write){
   const events=[{lat:0,lon:1,time:'2026-12-01T12:00:00Z',layer:'training',title:'Ferry',source:'demo'}]
   a.equal((await get('PUT',JSON.stringify({version:0,events}))).status,200)
  }
  const before=Date.now()
  const results=await Promise.all(Array.from({length:24},async()=>{const r=await get();a.equal(r.status,200);return r.json()}))
  for(const r of results){a.equal(r.version,1);a.equal(r.events[0].title,'Ferry')}
  a.equal((await db.query('SELECT * FROM points')).rows.length,1)
  console.log(name,'24 concurrent local reads',Date.now()-before,'ms')
 }finally{app.close();await db.close()}
}
;(async()=>{
 try{
  await phase('source',true)
  for(const args of [['backup','source','offline'],['restore','offline','restored']])
   execFileSync('python',['-B','recovery.py',args[0],...args.slice(1).map(file)],{env})
  await phase('restored',false)
 }finally{fs.rmSync(root,{recursive:true,force:true})}
})()
