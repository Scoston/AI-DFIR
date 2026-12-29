'use strict'
const T=require('./trial.cjs'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os')
const root=fs.mkdtempSync(os.tmpdir()+'/tf21-')
try{
 const d=root+'/exercise',r=T.rehearsal(d)
 assert.deepEqual(r,require('./REHEARSAL.json'))
 const book=JSON.parse(fs.readFileSync(d+'/private/scoring.json'))
 assert(!book.map)
 for(let i=0;i<30;i+=3){
  const block=book.people.slice(i,i+3)
  assert.equal(new Set(block.map(x=>x.mask)).size,3)
  for(const p of block){
   const html=fs.readFileSync(d+'/packets/'+p.id+'.html','utf8')
   assert(!html.includes('null/*PACKET*/')&&!html.includes('"answers"')&&!html.includes('"mask"'))
   new Function(html.split('<script>')[1].split('</script>')[0])
   assert.deepEqual(p.order,block[0].order)
  }
 }
 const s=root+'/study',study=T.prepare(s,30,'independent-test','field')
 assert.throws(()=>T.prepare(s,30,'test','field'))
 assert.throws(()=>T.lock(s))
 assert.deepEqual(T.lock(s,true).arms.X.accuracyBounds,[0,1])
 for(const p of study.people){
  const responses=p.order.map(id=>{
   const c=study.cases.find(x=>x.id===id),correct=T.key(c)
   return {id,first:correct,final:p.mask==='X'?correct:correct==='closed'?'open':'closed',confidence:95,ms:1500}
  })
  fs.writeFileSync(s+'/returns/'+p.id+'.json',JSON.stringify({id:p.id,confirmed:true,mode:'field',responses}))
 }
 const file=s+'/returns/'+study.people[0].id+'.json',valid=fs.readFileSync(file,'utf8')
 fs.copyFileSync(file,s+'/returns/copy.json');assert.throws(()=>T.lock(s));fs.unlinkSync(s+'/returns/copy.json')
 for(const change of [x=>x.confirmed=false,x=>x.mode='exercise',x=>x.responses.reverse(),x=>x.responses[1].confidence=102,x=>x.responses.pop(),x=>x.responses[0].ms=-1,x=>x.responses[0].final='bad']){
  const x=JSON.parse(valid);change(x);fs.writeFileSync(file,JSON.stringify(x));assert.throws(()=>T.lock(s))
 }
 fs.writeFileSync(file,valid)
 assert.equal(T.lock(s,true).arms.X.missing,0)
 const receipt=T.lock(s)
 assert.throws(()=>T.lock(s))
 assert.throws(()=>T.reveal(s,'wrong'))
 const report=T.reveal(s,receipt)
 assert.equal(report.stats.X.hit,1);assert.equal(report.stats.Y.hit,0)
 assert.equal(report.tests.filter(t=>t.holm<.05).length,2)
 assert.throws(()=>T.reveal(s,receipt))
 const large=Array.from({length:60},(_,i)=>({mask:'XYZ'[i%3],block:Math.floor(i/3),scores:[{hit:+(i%3===0)}]}))
 assert.equal(T.compare(large,['X','Y','Z']).tests.filter(x=>x.holm<.05).length,2)
 console.log('Decision study passed. Balance, masking, null and positive controls, integrity and validation.')
}finally{fs.rmSync(root,{recursive:true,force:true})}
