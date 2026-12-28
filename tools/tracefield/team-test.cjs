const start=require('./team.cjs'),assert=require('node:assert/strict')
;(async()=>{
 const users=['reader','editor','auditor'].map(role=>({name:role,role,token:require('crypto').randomBytes(32).toString('hex')}))
 users.push({...users[1],name:'second',token:require('crypto').randomBytes(32).toString('hex')})
 const {app,db}=await start(users,'memory://',0)
 try{
 for(const asset of ["social","monitor","observations","setup"])assert.equal((await fetch("http://127.0.0.1:"+app.address().port+"/"+asset+".js")).status,200)
 const req=async(i,path='case',obj)=>fetch('http://127.0.0.1:'+app.address().port+'/team/'+path,{method:obj?'PUT':'GET',headers:{authorization:'Bearer '+users[i]?.token},body:obj?JSON.stringify(obj):undefined})
 let data={version:0,events:[0,5].map(lon=>({lat:0,lon,title:'Test',layer:'Test',source:'Test',time:new Date().toISOString()}))}
 assert.equal((await req(4)).status,401)
 assert.equal((await req(0,'case',data)).status,403)
 assert.equal((await req(2)).status,403)
 assert.equal((await req(1,'case',data)).status,200)
 assert.equal((await req(1,'case',data)).status,409)
 assert.deepEqual((await (await req(0)).json()).events,data.events)
 assert.equal((await req(1,'log')).status,403)
 assert.deepEqual(await (await req(0,'near?lon=0&lat=0&km=100')).json(),[{idx:0}])
 assert.equal((await (await req(2,'log')).json()).length,4)
 const managed={...data,version:1,events:data.events.map((v,i)=>i?v:{...v,project:{owner:'Alex',stage:'Peer review',tasks:[{name:'Review',assignee:'Pat',done:false}]}})}
 assert.equal((await req(1,'case',managed)).status,200)
 assert.equal((await (await req(0)).json()).events[0].project.tasks[0].assignee,'Pat')
 managed.events[0].project.stage='Unknown'
 assert.equal((await req(1,'case',{...managed,version:2})).status,400)
 const project={stage:'Closed',owner:'editor',reviewer:'second',level:'Cleared summary',retain:'2099-01-01'}
 managed.events[0].project=project
 assert.equal((await req(1,'case',{...managed,version:2})).status,200)
 assert.equal((await req(1,'approve?revision=3',{})).status,409)
 assert.equal((await req(0,'approve?revision=3',{})).status,403)
 assert.equal((await req(3,'approve?revision=2',{})).status,409)
 assert.equal((await req(3,'approve?revision=3',{})).status,200)
 assert.deepEqual(await (await req(0,'summary?revision=3')).json(),{records:2,relationships:0})
 project.hold=true
 assert.equal((await req(1,'case',{...managed,version:3})).status,200)
 assert.equal((await req(0,'summary?revision=4')).status,409)
 assert.equal((await req(3,'approve?revision=4',{})).status,200)
 assert.equal((await req(0,'summary?revision=4')).status,403)
 console.log('26 team, static asset and PostGIS checks passed')
 }finally{app.close();await db.close()}
})()
