'use strict'
const a=require('node:assert/strict'),R=require('../dist/review40'),I=require('../dist/insights40')
const entities=[{id:'pier',name:'Pier 7',aliases:['七号码头','Dock'],region:'west'},{id:'pier2',name:'South pier',aliases:['Dock'],region:'east'}]
const resolve=R.registry(entities)
a.equal(resolve('Dock open').id,null)
a.equal(resolve('Dock open','east').id,'pier2')
a.equal(resolve('Pier 71 open').id,null)
a.equal(resolve('Pier 7 and South pier').id,null)
const data=R.align(['Pier 7 closed','七号码头开放','七号码头关闭','Pier 7 could be closed'].map(text=>({text,period:'12:00'})),entities)
a.equal(data.links[0].relation,'contradiction')
a.equal(data.links[1].relation,'agreement')
a(data.links[1].crossLanguage)
const checks=[['is operating today','open'],['снова принимает суда','open'],['已经恢复通行','open'],['ya está en servicio','open'],['reste hors service','closed'],['jetzt in betrieb','open'],['ما زال خارج الخدمة','closed']]
console.log('Additional authored phrase probes',checks.map(([text,y])=>[text,y,R.classify(text).label]))
for(const text of ['not closed','will open','не закрыт','将关闭','no está cerrado','pas fermé','nicht geschlossen','غير مغلق','could be closed'])a.equal(R.classify(text).label,'uncertain')
const req={id:'one',question:'Confirm',priority:2,owner:'A',categories:['notice'],due:'2020-02-02T00:00:00Z'}
const other={...req,id:'two',parents:['one'],priority:1}
const plan=R.plan([{requirements:['two'],category:'notice'}],[other,req],Date.now())
a(plan[0].overdue&&plan[1].blocked.includes('one')&&!plan[1].readyForReview)
a.throws(()=>R.plan([ ],[other,{...req,parents:['two']}],Date.now()))
const g={edges:[['z','x'],['z','y'],['x','y']],treatment:'x',outcome:'y',adjust:['z'],observations:[]}
for(const [z,x,n,hits] of [[0,0,8,2],[0,1,2,0],[1,0,2,2],[1,1,8,6]])
 for(let i=0;i<n;i++)g.observations.push({x,y:+(i<hits),z})
const effect=R.causal(g,I.causal)
a(effect.crude>0&&effect.effect===-.25&&effect.conditionalSE>0)
a.equal(R.causal({...g,adjust:[]},I.causal).effect,null)
a.throws(()=>R.backdoor({...g,edges:[...g.edges,['x','z']]}))
a.throws(()=>R.backdoor({...g,edges:[['x','z'],['z','y']]}))
console.log('Entity, claim alignment, requirements and back-door checks passed')
const {fixture,cal,now}=require('../study40/fixture.cjs')
const {rows,f}=fixture()
const Q=require('../dist/science')
const run=entities=>Q.assess(rows,{...f,targetId:'p',entities},cal,'test','test',now).result.decision
a.equal(run([{id:'p',name:'port 0'}]),'Leans yes')
a.equal(run([{id:'p',name:'port 0'},{id:'q',name:'quay',aliases:['port 0']}]),'Abstain')
