'use strict'
const a=require('node:assert/strict'),S=require('./dist/sources.js'),C=require('./channels.cjs'),social=require('./dist/social.js'),start=require('./team.cjs'),{policy,sweep}=require('./retention.cjs')
;(async()=>{
 const schedule=require("./supervise.cjs")
 a.equal(schedule({provider:"Telegram",query:"publicnews",seconds:120}),"channels.cjs")
 a.throws(()=>schedule({provider:"X",query:"sample",seconds:300}))
 const raw={type:'public_channel',messages:[{type:'message',id:3,text:['Alert ',{text:'now'}],date_unixtime:'1000'}]}
 const [p]=S.telegram(raw,'@publicnews','2026-01-01T00:00:00Z')
 a.equal(p.text,'Alert now');a.equal(p.link,'https://t.me/publicnews/3')
 a.throws(()=>S.telegram({...raw,type:'private_group'},'publicnews'))
 const m={message_id:3,date:1000,chat:{type:'channel',username:'publicnews'},text:'Update'}
 const update=C.parse('Telegram',{ok:true,result:[{edited_channel_post:m},{channel_post:{...m,chat:{type:'private'}}}]},'publicnews','2026-01-01T01:00:00Z')
 a.equal(update.length,1)
 const items=social.merge([p],update).items
 a.equal(S.asOf(items,Date.parse('2026-01-01T00:20:00Z'))[0].text,'Alert now')
 a.equal(S.asOf(items,Infinity)[0].text,'Update')
 a.equal(S.asOf(items,0).length,0)
 a.equal(C.parse('Facebook',{data:[{message:'A',created_time:p.time,permalink_url:p.link}]},'123')[0].text,'A')
 a.equal(C.parse('Instagram',{data:[{media_type:'VIDEO',timestamp:p.time,permalink:p.link}]},'123')[0].kind,'Video')
 a.equal(C.parse('TikTok',{data:{videos:[{id:'123',username:'test',video_description:'ok',create_time:1000}]}})[0].text,'ok')
 a.throws(()=>C.config('Telegram','who',0,{}))
 a.equal(JSON.parse(C.config('Telegram','publicnews',55,{TRACE_TELEGRAM_TOKEN:'123:mock'})[1].body).offset,55)
 const docs=S.reports({type:'bundle',objects:[{type:'report',name:'Fictional alert',published:p.time,id:'test',description:'Shipping delay'}]})
 a.equal(S.find(docs,'shipping alert').length,1)
 a.equal(S.find(docs,'unknown').length,0)
 a.throws(()=>S.reports({reports:[{}]}))
 a.equal(S.redact('team@example.org @user'), '[email] [handle]')
 const draft='The port is closed until tomorrow.'
 const v=S.review([{...p,language:'fr',english:draft,text:'https://example.org?utm_source=ad'},{...p,link:'https://example.org/2',language:'en',text:draft+' https://example.org'}])
 a.equal(v.parallel.length,1);a.equal(v.shared.length,1)
 a.equal(policy({events:[{project:{hold:true}}]},1,0,864000001),'hold')
 const origin='https://private.example.org'
 const {app,db}=await start([],'memory://',0,async h=>h==='Bearer valid'?{name:'alice',caseId:9,role:'editor'}:null,{origin,days:7})
 try{
 const req=(data,o=origin,key='valid')=>fetch('http://127.0.0.1:'+app.address().port+'/team/case',{method:data?'PUT':'GET',headers:{'X-TraceField':'workspace','X-Forwarded-Access-Token':key,origin:o},body:data?JSON.stringify(data):undefined})
 a.equal((await req(null,origin,'bad')).status,401)
 a.equal((await req({},'https://elsewhere.example')).status,403)
 const e={lat:1,lon:2,title:'demo',source:'training',layer:'demo',time:p.time}
 a.equal((await req({version:0,events:[e]})).status,200)
 a.equal(await sweep(db,7),0)
 a.equal(await sweep(db,7,Date.now()+9*86400000),1)
 a.equal((await (await req()).json()).events.length,0)
 a.equal((await db.query('select * from points where case_id=9')).rows.length,0)
 a.equal((await req({version:0,events:[e]})).status,409)
 a.equal((await req({version:2,events:[{...e,project:{hold:true}}]})).status,200)
 a.equal(await sweep(db,7,Date.now()+9*86400000),0)
 a.equal((await req({version:3,events:[]})).status,409)
 }finally{app.close();await db.close()}
 console.log('Channel, report, timeline, gateway and retention fixtures passed')
})()
