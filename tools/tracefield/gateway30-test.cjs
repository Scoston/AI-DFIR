'use strict'
// Local integration rehearsal with disposable identities and storage.
const a=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os')
const {generateKeyPair,SignJWT,exportJWK,createLocalJWKSet}=require('jose')
const {fixture,cal}=require('./study40/fixture.cjs'),Q=require('./dist/science')
const {digest}=require('./verify20.cjs'),start=require('./team.cjs')
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tf-gateway-'))
async function run(){
 const {privateKey,publicKey}=await generateKeyPair('RS256')
 const origin='https://test.example',config={issuer:origin,audience:'tracefield',jwks:origin+'/keys'}
 const auth=require('./identity.cjs')(config,createLocalJWKSet({keys:[await exportJWK(publicKey)]}))
 const mint=(sub,trace_case=1,trace_role='editor')=>new SignJWT({trace_case,trace_role}).setSubject(sub).setIssuer(origin).setAudience(config.audience).setIssuedAt().setExpirationTime('10m').setProtectedHeader({alg:'RS256'}).sign(privateKey)
 const [author,peer,other,reader]=await Promise.all([mint('one'),mint('two'),mint('two',2),mint('three',1,'reader')])
 const {rows:items,f:inputs}=fixture()
 const r={at:new Date().toISOString(),version:'4.0',items,inputs,source:'test',calibration:cal,calOrigin:'test',previous:null,...Q.assess(items,inputs,cal,'test','test')}
 const anchor=r.digest=digest(r),journal={history:[r]},vote={anchor,verdict:'approve',reason:'Reviewed synthetic fixture'}
 for(const first of [true,false]){
  const {app,db}=await start([],dir,0,auth,{origin,days:7})
  try{
   const req=(token,body,site=origin)=>fetch('http://127.0.0.1:'+app.address().port+'/team/decisions',{method:body?'POST':'GET',headers:{'x-forwarded-access-token':token,'x-tracefield':'workspace',origin:site},body:JSON.stringify(body)})
   if(first){
    a.equal((await req(author,{anchor,journal},'https://other.example')).status,403)
    a.equal((await req(author,{anchor,journal})).status,200)
    a.equal((await req(author,vote)).status,409)
    a.equal((await req(other,vote)).status,409)
    a.equal((await req(peer,vote)).status,409)
    a.equal((await req(peer,{anchor,initial:'closed',reason:'Read evidence'})).status,200)
    const choices=await Promise.all([req(peer,vote),req(peer,vote)])
    a.deepEqual(choices.map(x=>x.status).sort(),[200,409])
   }
   a.deepEqual(await (await req(other)).json(),[])
   const batch=await Promise.all(Array.from({length:64},async()=>{const response=await req(reader);a.equal(response.status,200);return response.json()}))
   for(const list of batch){a.equal(list.length,1);a.equal(list[0].anchor,anchor);a.equal(list[0].verdict,'approve');a(!list[0].journal)}
   console.log(first?'Initial':'Restart','64 authenticated reads passed')
  }finally{app.close();await db.close()}
 }
}
run().finally(()=>fs.rmSync(dir,{recursive:true,force:true})).catch(e=>{console.error(e);process.exitCode=1})
