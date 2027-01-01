'use strict'
// Export a separate, label-free review pack. Keep completed ratings private.
const fs=require('node:fs'),assert=require('node:assert/strict')
const hash=x=>require('node:crypto').createHash('sha256').update(JSON.stringify(x)).digest('hex')
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'))
const write=(p,x)=>fs.writeFileSync(p,JSON.stringify(x,null,2)+'\n',{flag:'wx',mode:0o600})
function inspect(dir){
 const c=read(dir+'/commitment.json'),a=read(dir+'/private/allocation.json')
 assert.equal(c.allocation,hash(a))
 return {cases:a.cases,mode:a.mode}
}
function review(dir,files){
 const pack=inspect(dir),book=read(dir+'/private/scoring.json')
 assert.equal(hash(book),read(dir+'/commitment.json').scoring)
 assert([2,3].includes(files.length))
 const ratings=files.map(read),codes=['open','closed','insufficient','conflict']
 assert.equal(new Set(ratings.map(x=>x.reviewer)).size,ratings.length)
 const ids=pack.cases.map(c=>c.id)
 for(const r of ratings){
  assert(/^[a-z0-9-]{2,32}$/i.test(r.reviewer)&&typeof r.reviewer==='string')
  assert.equal(r.packDigest,hash(pack))
  assert.deepEqual(Object.keys(r.answers).sort(),[...ids].sort())
  for(const id of ids)assert(codes.includes(r.answers[id]))
 }
 const [a,b,t]=ratings.map(x=>x.answers)
 const disputed=ids.filter(id=>a[id]!==b[id])
 const chance=codes.reduce((s,k)=>s+ids.filter(id=>a[id]===k).length*ids.filter(id=>b[id]===k).length,0)/ids.length**2
 const agreement=1-disputed.length/ids.length
 const conflicts=ids.filter(id=>(a[id]===b[id]?a[id]:t?.[id])!==book.answers[id])
 return {mode:pack.mode,packDigest:hash(pack),n:ids.length,agreement,kappa:chance===1?null:(agreement-chance)/(1-chance),
 disputed,conflicts,ratings:ratings.map(hash),consistent:!conflicts.length}
}
if(require.main===module){
 const [cmd,dir,...files]=process.argv.slice(2)
 if(cmd==='export'){
  const pack=inspect(dir)
  write(dir+'/review.json',{...pack,packDigest:hash(pack)})
 }else if(cmd==='compare'){
  const result=review(dir,files)
  console.log(JSON.stringify(result,null,2))
  if(result.consistent)write(dir+'/private/review-receipt.json',result)
  else process.exitCode=2
 }else throw Error('export DIR or compare DIR A.json B.json [C.json]')
}
module.exports={review,inspect,hash}
