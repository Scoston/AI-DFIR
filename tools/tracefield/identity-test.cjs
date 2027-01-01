const assert=require('node:assert/strict')
const {generateKeyPair,SignJWT,exportJWK,createLocalJWKSet}=require('jose')
const enterprise=require('./identity.cjs')
const start=require('./team.cjs')
;(async()=>{
 const {privateKey,publicKey}=await generateKeyPair('RS256')
 const config={issuer:'https://issuer.example',audience:'tf-test',jwks:'https://issuer.example/keys'}
 const auth=enterprise(config,createLocalJWKSet({keys:[await exportJWK(publicKey)]}))
 const mint=(cid,role,aud='tf-test',exp='5m')=>new SignJWT({trace_case:cid,trace_role:role}).setSubject('test').setIssuer(config.issuer).setAudience(aud).setIssuedAt().setExpirationTime(exp).setProtectedHeader({alg:'RS256'}).sign(privateKey)
 const {app,db}=await start([],'memory://',0,auth)
 try{
 let req=async(token,path='case',data)=>fetch('http://127.0.0.1:'+app.address().port+'/team/'+path,{method:data?'PUT':'GET',headers:{Authorization:'Bearer '+token},body:data?JSON.stringify(data):undefined})
 let a=await mint(1,'editor'),b=await mint(2,'editor')
 const pack={version:0,events:[{lat:0,lon:0,title:'one',layer:'A',time:new Date().toISOString(),source:'test'}]}
 assert.equal((await req(a,'case',pack)).status,200)
 assert.equal((await (await req(b)).json()).events.length,0)
 assert.equal((await req(b,'case',{...pack,events:[{...pack.events[0],title:'two',lat:40}]})).status,200)
 assert.equal((await (await req(a)).json()).events[0].title,'one')
 assert.equal((await (await req(b,'near?lat=0&lon=0&km=5')).json()).length,0)
 const logs=await (await req(await mint(2,'auditor'),'log')).json()
 assert(logs.length&&logs.every(l=>l.case_id===2))
 for(const t of [await mint(1,'unknown'),await mint(1,'reader','other'),await mint(1,'reader','tf-test','-1m'),await mint(0,'editor')])assert.equal((await req(t)).status,401)
 console.log('10 identity and case scope checks passed')
 }finally{app.close();await db.close()}
})()
