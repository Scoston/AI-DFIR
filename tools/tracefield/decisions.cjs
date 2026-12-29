'use strict'
const {verify}=require('./verify20.cjs'),Q=require('./dist/science')
exports.schema=`CREATE TABLE IF NOT EXISTS reviews30(
 cid int, anchor text, author text NOT NULL, journal text NOT NULL, submitted timestamptz default now(),
 reviewer text, verdict text, reason text, decided timestamptz, PRIMARY KEY(cid,anchor))`
function check(journal,anchor){
 verify(journal,anchor)
 const r=journal.history.at(-1)
 if(r.version!=='3.0')throw Error('Version')
 const live=Q.assess(r.items,r.inputs,r.calibration,r.calOrigin,r.source)
 if(['brief','result','graph','scope'].some(k=>JSON.stringify(live[k])!==JSON.stringify(r[k])))throw Error('Stale assessment')
 return live.result.decision
}
exports.route=async({req,db,u,cid,log,send,url})=>{
 if(req.method==='GET'){
  const anchor=url.searchParams.get('anchor')
  if(anchor&&u.role!=='editor')return send(403)
  if(!anchor&&u.role==='auditor')return send(403)
  const query=anchor?'SELECT * FROM reviews30 WHERE cid=$1 AND anchor=$2':"SELECT anchor,submitted,verdict,decided FROM reviews30 WHERE cid=$1 "+(u.role==='reader'?"AND verdict='approve' ":'')+'ORDER BY submitted DESC LIMIT 100'
  const rows=await db.transaction(async tx=>{
   await log(tx,anchor?'read decision':'list reviews',0)
   return (await tx.query(query,anchor?[cid,anchor]:[cid])).rows
  })
  return send(200,rows)
 }
 if(req.method!=='POST'||u.role!=='editor')return send(403)
 let size=0,parts=[]
 for await(const b of req){if((size+=b.length)>4000000)return send(413);parts.push(b)}
 try{
  const {anchor,journal,verdict,reason}=JSON.parse(Buffer.concat(parts))
  if(!/^[0-9a-f]{64}$/.test(anchor))return send(400)
  const ok=await db.transaction(async tx=>{
   if(journal){
    check(journal,anchor)
    const r=await tx.query('INSERT INTO reviews30(cid,anchor,author,journal) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING anchor',[cid,anchor,u.name,JSON.stringify(journal)])
    if(!r.rows.length)return false
    await log(tx,'submitted '+anchor,0)
   }else{
    if(!['approve','dissent'].includes(verdict)||typeof reason!=='string'||!reason.trim()||reason.length>2000)return false
    const r=(await tx.query('SELECT * FROM reviews30 WHERE cid=$1 AND anchor=$2 AND reviewer IS NULL FOR UPDATE',[cid,anchor])).rows[0]
    if(!r||u.name===r.author)return false
    if(verdict==='approve'&&check(JSON.parse(r.journal),anchor)==='Abstain')return false
    await tx.query('UPDATE reviews30 SET reviewer=$3,verdict=$4,reason=$5,decided=now() WHERE cid=$1 AND anchor=$2',[cid,anchor,u.name,verdict,reason])
    await log(tx,verdict+' '+anchor,0)
   }
   return true
  })
  return send(ok?200:409,{anchor,ok})
 }catch{return send(400,{error:'Invalid, changed or expired assessment'})}
}
