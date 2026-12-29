'use strict'
const a=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),D=require('./dist/decision30'),E=require('./dist/evidence'),Q=require('./dist/science'),L=require('./dist/lab30')
const {now,cal,fixture}=require('./study40/fixture.cjs'),{rows,f}=fixture()
const assess=(r=rows,b=f,c=cal)=>Q.assess(r,b,c,'file','test',now).result.decision
const changed=x=>[rows[0],{...rows[1],...x}]
a.equal(assess(),'Leans yes')
for(const x of [{independence:''},{subject:'road'},{period:'12:01'},{basis:''},{origin:' DESK    0'},{origin:''},{value:'open'},{text:'open'},{integrity:'disputed'}])a.equal(assess(changed(x)),'Abstain')
for(const x of [{confidence:'low'},{domain:'other'},{model:'other'},{comparable:''},{prob:'.2'}])a.equal(assess(rows,{...f,...x}),'Abstain')
for(const c of [cal.map(v=>({...v,y:0})),cal.map(v=>({...v,resolved:''})),cal.map(v=>({...v,id:cal[0].id}))])a.equal(assess(rows,f,c),'Abstain')
a.equal(D.conflict(changed({period:'11:30–12:30 UTC',value:'open'})).length,1)
a.equal(D.conflict(changed({period:'11:30-12:00',value:'open'})).length,0)
a(D.overlaps(D.period('2026-05-12T10:00:00Z'),D.period('2026-05-12T12:00:00+02:00')))
a(!D.period('2026-02-30T00:00Z'))
for(const t of ['港口并非关闭','Порт будет закрыт завтра','harbor will be closed tomorrow','Port not closed','Port open while bridge closed'])a.equal(E.meaning(t),'uncertain')
a.equal(E.meaning('Road closed','Port'),'uncertain')
a.throws(()=>Q.pool([Q.aggregate(cal),Q.aggregate(cal.slice(10))]))
const data={inputs:f,items:rows,cal,calOrigin:'file',hypotheses:['closed','open'],exclude:[1]}
const r=L.analyze(data)
a.equal(r.ach[1].contradictingFamilies,2);a.equal(r.baseline.decision,'Leans yes');a.equal(r.scenario.decision,'Abstain');a(r.removal.every(x=>x.decision==='Abstain'))
const conflict=changed({value:'open'}).map(x=>({...x,media:[{sha256:'a'.repeat(64)}]}))
a(L.analyze({...data,items:conflict,reconcile:[{issue:0,keep:1,reason:'fixture'}]}).media[0].contextMismatch)
a.equal(L.analyze({...data,items:changed({period:'11:00'}),inputs:{...f,window:'10:00-13:00'}}).uncoveredMs.length,3)
a.equal(Q.matrix(rows.map(x=>({...x,originalId:'source'}))).families,1)
a.equal(L.geo({lat:0,lon:179.99,km:10,dates:['2026-01-01','2026-02-01']}).links.length,4)
a.equal(L.costs({p:.6,fp:100,fn:100,defer:20}).lowest[0],'review')
a(L.drift(cal.map((x,i)=>i<20?x:{...x,y:0}))[0].alert)
async function exercise(){
 const dom={},$=k=>dom[k]??={value:k==='method20'?'scores':'',selectedIndex:0,add(){},append(){},replaceChildren(){}},window={}
 vm.runInNewContext(fs.readFileSync('dist/mission.js','utf8'),{mode:'test',Science:Q,Evidence:E,Decision30:D,$,rows,structuredClone,crypto,TextEncoder,Option:class{},window,document:{createElement:()=>({}),createDocumentFragment:()=>({append(){}})}})
 $('case20').onclick();for(const k in f)$('m_'+k).value=f[k]
 $('data20').value=JSON.stringify(cal);$('data20').oninput();$('use20').onclick();await $('lock20').onclick()
 a.match($('brief20').textContent,/Leans yes/)
 const journal={history:window.snapshot30().history},anchor=journal.history[0].digest
 const {seal,check}=require('./preserve30.cjs'),pair=require('node:crypto').generateKeyPairSync('ed25519')
 const sig=seal(journal,anchor,pair.privateKey)
 a(check(journal,anchor,pair.publicKey,sig))
 a.throws(()=>check(journal,anchor,pair.publicKey,'AA'))
 a.throws(()=>check(journal,'0'.repeat(64),pair.publicKey,sig))
 const users=['editor','editor','reader','editor','auditor','editor'].map((role,i)=>({role,name:'u'+i,token:crypto.randomUUID().replaceAll('-',''),caseId:i===3?2:1}))
 const {app,db}=await require('./team.cjs')(users,'memory://',0)
 try{
  const request=(i,body,path='')=>fetch('http://127.0.0.1:'+app.address().port+'/team/decisions'+path,{method:body?'POST':'GET',headers:{authorization:'Bearer '+users[i].token},body:body?JSON.stringify(body):undefined})
  for(const i of [2,4])a.equal((await request(i,{journal,anchor})).status,403)
  a.equal((await request(0,{journal,anchor:'a'.repeat(64)})).status,400)
  a.equal((await request(0,{journal,anchor})).status,200)
  a.deepEqual(await (await request(3)).json(),[])
  const vote={anchor,verdict:'approve',reason:'Independently checked'}
  for(const i of [0,3])a.equal((await request(i,vote)).status,409)
  const blind=(await (await request(1,null,'?anchor='+anchor)).json())[0]
  a(blind.blind&&!blind.journal&&!blind.verdict&&blind.evidence.length===2)
  const first={anchor,initial:'closed',reason:'Independent view'}
  a.equal((await request(1,vote)).status,409)
  a.equal((await request(1,first)).status,200)
  a.equal((await request(1,first)).status,409)
  a.equal((await request(1,vote)).status,200)
  a.equal((await request(1,vote)).status,409)
  const meta=await (await request(2)).json()
  a.equal(meta.length,1);a(!meta[0].journal)
  a.equal((await request(2,null,'?anchor='+anchor)).status,403)
  $('m_confidence').value='low';await $('lock20').onclick()
  const j={history:window.snapshot30().history},b=j.history.at(-1).digest
  a.equal((await request(0,{journal:j,anchor:b})).status,200)
  a.equal((await request(1,{...first,anchor:b})).status,200)
  a.equal((await request(1,{...vote,anchor:b})).status,409)
  a.equal((await request(1,{...vote,anchor:b,verdict:'dissent'})).status,200)
  a.equal((await (await request(1,null,'?anchor='+b)).json())[0].verdict,'dissent')
  $('m_confidence').value='high';$('m_handling').value='restricted';$('m_peerId').value='u1';await $('lock20').onclick()
  const restricted={history:window.snapshot30().history},h=restricted.history.at(-1).digest
  a.equal((await request(0,{journal:restricted,anchor:h})).status,200)
  a.deepEqual(await (await request(5,null,'?anchor='+h)).json(),[])
  a.equal((await request(5,{...first,anchor:h})).status,409)
  a(!(await (await request(5)).json()).some(r=>r.anchor===h))
  a.equal((await request(1,{...first,anchor:h})).status,200)
  a.equal((await request(1,{...vote,anchor:h})).status,200)
  a.equal((await (await request(2)).json()).length,1)
  await require('./retention.cjs').sweep(db,1,Date.now()+2*86400000)
  a.deepEqual(await (await request(1)).json(),[])
  a.equal((await db.query('SELECT * FROM first40')).rows.length,0)
 }finally{app.close();await db.close()}
 console.log('v3 assessment, lab, team decisions and expiry passed')
}
exercise().catch(e=>{console.error(e);process.exitCode=1})
const linked=[{text:'Pier open'},{text:'Pier open via bulletin'}]
a.deepEqual(L.dependencyReview(linked,[0,0]).signals,[])
a.equal(L.dependencyReview(linked,[0,1]).signals.length,2)
a.equal(L.dependencyReview([{text:'Порт'},{text:'Harbor'}],[0,1]).signals.length,0)
a.equal(L.dependencyReview(Array.from({length:102},()=>({text:'x'})),Array.from({length:102},(_,i)=>i)).truncated,false)
