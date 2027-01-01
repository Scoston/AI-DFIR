'use strict'
const assert=require('node:assert/strict'),fs=require('node:fs')
const T=require('./trial.cjs'),R=require('./adjudicate.cjs')
const root=fs.mkdtempSync(require('node:os').tmpdir()+'/review-'),dir=root+'/run'
try{
 const {cases}=T.prepare(dir,6,'review-synthetic','exercise')
 const pack=R.inspect(dir),packDigest=R.hash(pack)
 assert.deepEqual(Object.keys(pack),['cases','mode'])
 const answers=Object.fromEntries(cases.map(c=>[c.id,T.key(c)]))
 const files=['R1','R2','R3'].map(reviewer=>{
  const path=root+'/'+reviewer
  fs.writeFileSync(path,JSON.stringify({reviewer,packDigest,answers}));return path
 })
 assert.equal(R.review(dir,files.slice(0,2)).kappa,1)
 assert.throws(()=>R.review(dir,[files[0],files[0]]))
 const x=JSON.parse(fs.readFileSync(files[0]))
 x.answers[cases[0].id]=x.answers[cases[0].id]==='open'?'closed':'open'
 fs.writeFileSync(files[0],JSON.stringify(x))
 assert.equal(R.review(dir,files.slice(0,2)).consistent,false)
 assert.equal(R.review(dir,files).consistent,true)
 x.packDigest='wrong';fs.writeFileSync(files[0],JSON.stringify(x))
 assert.throws(()=>R.review(dir,files))
 console.log('Synthetic adjudication, tie breaking, mismatched banks and duplicate reviewer checks passed')
}finally{fs.rmSync(root,{recursive:true,force:true})}
