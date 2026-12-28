const start=require('./team.cjs'),assert=require('node:assert/strict')
;(async()=>{
 const users=['reader','editor','auditor'].map(role=>({name:role,role,token:require('crypto').randomBytes(32).toString('hex')}))
 const {app,db}=await start(users,'memory://',0)
 try{
 const req=async(i,path='case',obj)=>fetch('http://127.0.0.1:'+app.address().port+'/team/'+path,{method:obj?'PUT':'GET',headers:{authorization:'Bearer '+users[i]?.token},body:obj?JSON.stringify(obj):undefined})
 let data={version:0,events:[0,5].map(lon=>({lat:0,lon,title:'Test',layer:'Test',source:'Test',time:new Date().toISOString()}))}
 assert.equal((await req(3)).status,401)
 assert.equal((await req(0,'case',data)).status,403)
 assert.equal((await req(2)).status,403)
 assert.equal((await req(1,'case',data)).status,200)
 assert.equal((await req(1,'case',data)).status,409)
 assert.deepEqual((await (await req(0)).json()).events,data.events)
 assert.equal((await req(1,'log')).status,403)
 assert.deepEqual(await (await req(0,'near?lon=0&lat=0&km=100')).json(),[{idx:0}])
 assert.equal((await (await req(2,'log')).json()).length,4)
 console.log('9 team and PostGIS checks passed')
 }finally{app.close();await db.close()}
})()
