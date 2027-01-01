// SPDX-License-Identifier: Apache-2.0
const fs=require('node:fs'),a=require('node:assert/strict'),os=require('node:os'),h=s=>require('node:crypto').createHash('sha256').update(s).digest('hex')
const {map,reduce}=require('../extension40/partitions.cjs')
const host=h(os.hostname()+' '+fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8'))
const uid=i=>'u'+String(i).padStart(6,'0')
async function run(k){
 if(['0','1'].includes(k)){
  const fd=fs.openSync('in'+k,'wx')
  for(let i=+k;i<100000;i+=2)fs.writeSync(fd,JSON.stringify({uid:uid(i),origin:'desk'+Math.floor(i/2),originalId:[1,2].includes(i%4)?'shared'+Math.floor(i/4):''})+'\n')
  fs.closeSync(fd)
  await map('in'+k,'out'+k)
  const info={host,k,digest:h(fs.readFileSync('out'+k))}
  fs.writeFileSync('meta'+k,JSON.stringify(info));console.log(info);return
 }
 a.equal(k,'verify')
 const hosts=new Set([host]),files=['out0','out1']
 for(let i=0;i<2;i++){
  const meta=JSON.parse(fs.readFileSync('meta'+i))
  a.equal(meta.k,String(i));a.equal(meta.digest,h(fs.readFileSync(files[i])));hosts.add(meta.host)
 }
 a.equal(hosts.size,3,'Expected three distinct boot sessions')
 const rows=await reduce(files)
 a.equal(rows.length,100000)
 rows.forEach((r,i)=>a.deepEqual(r,[uid(i),uid(i-i%4)]))
 a.deepEqual(await reduce(files.reverse()),rows)
 await a.rejects(reduce(['out0','out0']),/Duplicate/)
 console.log('TRACEFIELD_VERIFIED',JSON.stringify({hosts:[...hosts],records:rows.length,families:new Set(rows.map(x=>x[1])).size,digest:h(JSON.stringify(rows))}))
}
run(process.argv[2]).catch(e=>{console.error(e);process.exitCode=1})
