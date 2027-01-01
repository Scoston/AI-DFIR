'use strict'
// Run offline. Never publish generated study directories.
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict')
const E=require('./dist/evidence.js')
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'))
const save=(p,x)=>fs.writeFileSync(p,typeof x==='string'?x:JSON.stringify(x,null,2)+'\n',{flag:'wx',mode:0o600})
const digest=x=>crypto.createHash('sha256').update(JSON.stringify(x)).digest('hex')
const codes=['open','closed','conflict','insufficient']
const arms=['unaided','ai','tracefield']
function random(seed){
 let i=0
 return ()=>crypto.createHash('sha256').update(seed+':'+i++).digest().readUInt32BE()/4294967296
}
function shuffle(a,r){
 a=[...a]
 for(let i=a.length-1;i;i--){
  const j=Math.floor(r()*(i+1));[a[i],a[j]]=[a[j],a[i]]
 }
 return a
}
const time=h=>'2026-05-12T'+String(h).padStart(2,'0')+':00:00Z'
function generate(r,n){
 const cases=[]
 for(let i=0;i<n;i++){
  const rows=[],state=r()<.5?'open':'closed',other=state==='open'?'closed':'open'
  function add(id,origin,text,h=8+Math.floor(r()*5),start=6,end=16,entry=h){
   rows.push({link:'https://example.invalid/'+id,origin,text,collected:time(h),effective:time(start),until:time(end),ingested:time(entry)})
  }
  const kind=i%8
  if(kind!==0)add('a','North',state)
  if(kind===1)add('b','North',state)
  if(kind===2)add('a','North',other,7)
  if(kind===3)add('a','North',other,Number(rows[0].collected.slice(11,13)))
  if(kind===4)add('b','South',other)
  if(kind>=5)add('b','South',state)
  if(kind===6)add('c','South',state)
  if(kind===7)add('c','West',state)
  for(let j=0,m=1+Math.floor(r()*4);j<m;j++){
   const k=Math.floor(r()*4),h=k===0?13:10
   add('x'+j,'Desk '+j,r()<.5?'open':'closed',h,k===1?13:6,k===2?12:16,k===3?14:h)
  }
  cases.push({rows:shuffle(rows,r)})
 }
 return shuffle(cases,r).map((v,i)=>({...v,id:'Site '+(101+i)}))
}
// Independent reference using direct ISO comparisons on fixed UTC strings.
function key({rows}){
 const t=time(12),valid=rows.filter(x=>x.collected<=t&&x.ingested<=t&&x.effective<=t&&x.until>t)
 const latest=valid.filter(x=>!valid.some(y=>x.link===y.link&&y.collected>x.collected))
 if(new Set(latest.map(x=>x.text)).size>1)return 'conflict'
 return new Set(latest.map(x=>x.origin)).size>=2?latest[0].text:'insufficient'
}
function trace(c){
 const t=Date.parse(time(12)),a=E.replay(c.rows,t,t,t),g=E.graph(a)
 return {summary:a.map((x,i)=>[x.link.split('/').pop(),x.text,g.ids[i]+1]),families:g.families.size,
 disagreement:new Set(a.map(x=>x.text)).size>1}
}
// Frozen k-nearest-neighbor model. Features come from raw reports, never from TraceField.
function features({rows}){
 const a=rows.filter(x=>x.collected<=time(12)&&x.ingested<=time(12)&&x.effective<=time(12)&&x.until>time(12))
 return [a.length,a.filter(x=>x.text==='closed').length,new Set(a.map(x=>x.origin)).size,rows.length/10]
}
const training=generate(random('TF21-training-v1'),512).map(c=>[features(c),key(c)])
function predict(c){
 const f=features(c)
 const nearest=training.map(([v,y])=>[v.reduce((s,x,i)=>s+(x-f[i])**2,0),y]).sort((a,b)=>a[0]-b[0]).slice(0,11)
 const votes=codes.map(k=>nearest.filter(([,y])=>k===y).length)
 return {suggestion:codes[votes.indexOf(Math.max(...votes))],votes:Math.max(...votes)}
}
function render(packet){
 const template=fs.readFileSync(__dirname+'/dist/trial.html','utf8')
 return template.replace('null/*PACKET*/',JSON.stringify(packet).replaceAll('<','\\u003c'))
}
function prepare(dir,n,seed,mode){
 assert(Number.isInteger(n)&&n>=6&&n%3===0&&n<=600)
 assert(['exercise','field'].includes(mode))
 fs.mkdirSync(dir,{mode:0o700})
 for(const d of ['packets','returns','private'])fs.mkdirSync(dir+'/'+d,{mode:0o700})
 const rng=random(seed),cases=generate(rng,24),map=shuffle(arms,rng),people=[]
 for(let i=0;i<n;i+=3){
  const order=shuffle(cases,rng),labels=shuffle(['X','Y','Z'],rng)
  for(const mask of labels){
   const arm=map['XYZ'.indexOf(mask)],id=digest([seed,i,mask]).slice(0,18)
   const packet={id,mode,cases:order.map(c=>({...c,aid:arm==='ai'?predict(c):arm==='tracefield'?trace(c):null}))}
   const html=render(packet)
   save(dir+'/packets/'+id+'.html',html)
   people.push({id,block:i/3,mask,order:order.map(c=>c.id),checksum:digest(html)})
  }
 }
 const answers=Object.fromEntries(cases.map(c=>[c.id,key(c)]))
 save(dir+'/private/allocation.json',{mode,map,seed,cases})
 save(dir+'/private/scoring.json',{mode,people,answers})
 save(dir+'/commitment.json',{mode,n,allocation:digest({mode,map,seed,cases}),scoring:digest({mode,people,answers})})
 return {people,cases,map}
}
function lock(dir,audit=false){
 const book=read(dir+'/private/scoring.json'),commit=read(dir+'/commitment.json')
 assert.equal(digest(book),commit.scoring)
 const {mode,people,answers}=book
 const ids=new Set(people.map(p=>p.id)),seen=new Set(),out=[]
 for(const file of fs.readdirSync(dir+'/returns')){
  assert(file.endsWith('.json'))
  const x=read(dir+'/returns/'+file)
  assert(ids.has(x.id)&&!seen.has(x.id)&&x.mode===mode&&x.confirmed===true)
  seen.add(x.id)
  const p=people.find(p=>p.id===x.id)
  assert.equal(digest(fs.readFileSync(dir+'/packets/'+p.id+'.html','utf8')),p.checksum)
  assert(Array.isArray(x.responses)&&x.responses.length===p.order.length)
  const scores=x.responses.map((v,j)=>{
   assert(v.id===p.order[j]&&codes.includes(v.first)&&codes.includes(v.final))
   assert(Number.isInteger(v.confidence)&&v.confidence>=0&&v.confidence<=100)
   assert(Number.isInteger(v.ms)&&v.ms>0&&v.ms<=86400000)
   const truth=answers[v.id],hit=+(truth===v.final)
   return {id:v.id,hit,initial:+(truth===v.first),wrongHigh:+(!hit&&v.confidence>=80),
    brier:(v.confidence/100-hit)**2,ms:v.ms,unsafe:+(codes.slice(2).includes(truth)&&codes.slice(0,2).includes(v.final)),final:v.final,first:v.first}
  })
  out.push({id:p.id,mask:p.mask,block:p.block,scores})
 }
 if(audit){
  const arms={}
  for(const mask of ['X','Y','Z']){
   const assigned=people.filter(p=>p.mask===mask).length
   const returned=out.filter(p=>p.mask===mask)
   const missing=assigned-returned.length
   const hits=returned.reduce((s,p)=>s+mean(p.scores.map(v=>v.hit)),0)
   arms[mask]={assigned,returned:returned.length,missing,accuracyBounds:[hits/assigned,(hits+missing)/assigned]}
  }
  return {mode,arms}
 }
 assert.equal(seen.size,ids.size,'Missing returns. Stop before unmasking and report attrition.')
 const frozen={mode,commit,records:out.sort((a,b)=>a.id.localeCompare(b.id))}
 save(dir+'/masked.json',frozen)
 return digest(frozen)
}
const mean=a=>a.reduce((s,x)=>s+x,0)/a.length
function summary(records){
 const measures=['hit','initial','wrongHigh','brier','ms','unsafe']
 return Object.fromEntries(measures.map(m=>[m,mean(records.map(x=>mean(x.scores.map(s=>s[m]))))]))
}
function compare(records,labels){
 const groups=labels.map(l=>records.filter(x=>x.mask===l).sort((a,b)=>a.block-b.block))
 const stats=Object.fromEntries(labels.map((l,i)=>[l,summary(groups[i])]))
 const tests=[],rng=random('analysis-v1')
 for(const [a,b] of [[0,1],[0,2],[1,2]]){
  const d=groups[a].map((x,i)=>summary([x]).hit-summary([groups[b][i]]).hit)
  const effect=mean(d),exact=d.length<=15,n=exact?2**d.length:19999
  let count=0
  for(let i=0;i<n;i++){
   const delta=mean(d.map((x,j)=>(exact?(i>>j)&1:rng()<.5)?x:-x))
   if(Math.abs(delta)>=Math.abs(effect)-1e-12)count++
  }
  const boot=Array.from({length:5000},()=>mean(d.map(()=>d[Math.floor(rng()*d.length)]))).sort((a,b)=>a-b)
  tests.push({contrast:labels[a]+' minus '+labels[b],effect,ci95:[boot[125],boot[4874]],p:exact?count/n:(count+1)/(n+1)})
 }
 let adj=0
 tests.sort((a,b)=>a.p-b.p).forEach((x,i)=>{adj=Math.max(adj,Math.min(1,x.p*(3-i)));x.holm=adj})
 return {stats,tests}
}
function reveal(dir,receipt){
 const frozen=read(dir+'/masked.json'),a=read(dir+'/private/allocation.json')
 assert.equal(digest(frozen),receipt)
 assert.equal(digest(a),frozen.commit.allocation)
 const results=compare(frozen.records,['X','Y','Z'])
 const assisted=frozen.records.filter(p=>a.map['XYZ'.indexOf(p.mask)]==='ai').flatMap(p=>p.scores)
 const errors=assisted.filter(s=>{
  const c=a.cases.find(c=>c.id===s.id)
  return s.initial&&predict(c).suggestion!==key(c)
 })
 const report={mode:a.mode,people:frozen.records.length,legend:Object.fromEntries([...('XYZ')].map((m,i)=>[m,a.map[i]])),
 ...results,aiWrongInitiallyCorrect:errors.length,switchedToWrongAI:errors.filter(s=>s.final===predict(a.cases.find(c=>c.id===s.id)).suggestion).length}
 save(dir+'/report.json',report)
 return report
}
function rehearsal(dir){
 const {people,cases,map}=prepare(dir,30,'TF21-dry-run','exercise')
 // Deliberately assign the same response rule in every arm. No human or model behavior inferred.
 for(const p of people){
  const responses=p.order.map((id,i)=>{
   const c=cases.find(c=>c.id===id),first=c.rows[0].text
   return {id,first,final:i%5===0?'insufficient':first,confidence:65,ms:12000+i}
  })
  save(dir+'/returns/'+p.id+'.json',{mode:'exercise',id:p.id,confirmed:true,responses})
 }
 const receipt=lock(dir),report=reveal(dir,receipt)
 for(const x of report.tests)assert(x.effect===0&&x.holm===1)
 const inferred=c=>{const t=trace(c);return t.disagreement?'conflict':t.families<2?'insufficient':t.summary[0][1]}
 return {mode:'software rehearsal only',humanAnalysts:0,packets:people.length,responses:people.length*cases.length,
  uniqueCases:cases.length,aiDisagreements:cases.filter(c=>predict(c).suggestion!==key(c)).length,
  replayRuleMismatches:cases.filter(c=>inferred(c)!==key(c)).length,lockedDigest:receipt,nullContrasts:report.tests.length}
}
if(require.main===module){
 const [, ,cmd,dir,arg]=process.argv
 if(['prepare','rehearse'].includes(cmd)){
  const path=require('node:path')
  const parent=fs.realpathSync(path.dirname(path.resolve(dir)))
  assert(parent!==__dirname&&!parent.startsWith(__dirname+path.sep),'Choose a private directory outside the repository')
 }
 if(cmd==='prepare')prepare(dir,Number(arg),crypto.randomBytes(32).toString('hex'),'field')
 else if(cmd==='audit')console.log(JSON.stringify(lock(dir,true),null,2))
 else if(cmd==='lock')console.log(lock(dir))
 else if(cmd==='masked')console.log(JSON.stringify(compare(read(dir+'/masked.json').records,['X','Y','Z']),null,2))
 else if(cmd==='reveal')console.log(JSON.stringify(reveal(dir,arg),null,2))
 else if(cmd==='rehearse')console.log(JSON.stringify(rehearsal(dir),null,2))
 else throw Error('prepare DIR N | audit DIR | lock DIR | masked DIR | reveal DIR DIGEST | rehearse DIR')
}
module.exports={prepare,key,predict,trace,lock,reveal,compare,rehearsal,render,generate,random}
