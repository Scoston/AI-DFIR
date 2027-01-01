// SPDX-License-Identifier: Apache-2.0
// Map immutable NDJSON shards independently, then reduce across all shards.
'use strict'
const fs=require('node:fs'),readline=require('node:readline'),crypto=require('node:crypto')
const {Worker,parentPort,workerData}=require('node:worker_threads')
const {canonical}=require('../dist/evidence')
const norm=s=>String(s??'').normalize('NFKC').toLowerCase().trim().replace(/\s+/g,' ')
const hash=x=>crypto.createHash('sha256').update(x).digest('hex')
function tokens(r){
 if(typeof r.uid!=='string'||!r.uid.trim())throw Error('Each row needs a stable, unique uid')
 const a=[]
 for(const [k,v] of [['original',norm(r.originalId)],['origin',norm(r.origin)],['source',canonical(r.source)||norm(r.source)],['source',canonical(r.link)||r.link]]){
  if(v)a.push(hash(k+':'+v))
 }
 for(const f of r.media||[])if(/^[a-f0-9]{64}$/i.test(f.sha256))a.push(hash('hash:'+norm(f.sha256)))
 return [r.uid,[...new Set(a)].sort()]
}
async function map(file,out){
 const fd=fs.openSync(out,'wx',0o600)
 try{for await(const line of readline.createInterface({input:fs.createReadStream(file)}))fs.writeSync(fd,JSON.stringify(tokens(JSON.parse(line)))+'\n')}
 finally{fs.closeSync(fd)}
}
async function reduce(files){
 const parents=new Map(),first=new Map()
 function root(k){while(parents.get(k)!==k){parents.set(k,parents.get(parents.get(k)));k=parents.get(k)}return k}
 for(const f of files)for await(const line of readline.createInterface({input:fs.createReadStream(f)})){
  const [uid,keys]=JSON.parse(line)
  if(typeof uid!=='string'||!uid.trim()||parents.has(uid)||!Array.isArray(keys)||keys.some(k=>!/^[a-f0-9]{64}$/.test(k)))throw Error('Duplicate or invalid mapped row')
  parents.set(uid,uid)
  for(const k of keys){
   if(!first.has(k))first.set(k,uid)
   const a=root(uid),b=root(first.get(k));parents.set(a<b?b:a,a<b?a:b)
  }
 }
 return [...parents.keys()].sort().map(k=>[k,root(k)])
}
async function parallel(files){
 if(!files.length||files.length>16)throw Error('Use 1–16 workers')
 await Promise.all(files.map(([file,out])=>new Promise((resolve,reject)=>{
  const w=new Worker(__filename,{workerData:{file,out}})
  w.on('error',reject);w.on('exit',code=>code?reject(Error('Worker failed')):resolve())
 })))
 return reduce(files.map(x=>x[1]))
}
if(parentPort)map(workerData.file,workerData.out).catch(e=>{console.error(e);process.exitCode=1})
else if(require.main===module){
 const [mode,...args]=process.argv.slice(2)
 if(mode==='map'&&args.length===2)map(...args).catch(e=>{console.error(e);process.exitCode=1})
 else if(mode==='reduce'&&args.length)reduce(args).then(rows=>console.log(JSON.stringify(rows)))
 else throw Error('map input.ndjson shard.ndjson | reduce shard1.ndjson ...')
}
module.exports={tokens,map,reduce,parallel}
