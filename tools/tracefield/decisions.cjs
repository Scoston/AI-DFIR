'use strict'
const {verify}=require('./verify20.cjs'),Q=require('./dist/science')
exports.schema=`CREATE TABLE IF NOT EXISTS reviews30(
 cid int, anchor text, author text NOT NULL, journal text NOT NULL, submitted timestamptz default now(),
 reviewer text, verdict text, reason text, decided timestamptz, PRIMARY KEY(cid,anchor));
ALTER TABLE reviews30 ADD COLUMN IF NOT EXISTS handling text NOT NULL DEFAULT 'restricted';
ALTER TABLE reviews30 ADD COLUMN IF NOT EXISTS designated_peer text;
CREATE TABLE IF NOT EXISTS first40(
 cid int, anchor text, actor text, judgment text NOT NULL, rationale text NOT NULL, entered timestamptz default now(),
 PRIMARY KEY(cid,anchor,actor), FOREIGN KEY(cid,anchor) REFERENCES reviews30(cid,anchor) ON DELETE CASCADE)`
function check(journal,anchor){
 verify(journal,anchor)
 const r=journal.history.at(-1)
 if(r.version!=='4.0')throw Error('Version')
 const live=Q.assess(r.items,r.inputs,r.calibration,r.calOrigin,r.source)
 if(['brief','result','graph','scope'].some(k=>JSON.stringify(live[k])!==JSON.stringify(r[k])))throw Error('Stale assessment')
 return live.result.decision
}
exports.route=async({req,db,u,cid,log,send,url})=>{
 if(req.method==='GET'){
  const anchor=url.searchParams.get('anchor')
  if(anchor&&u.role!=='editor')return send(403)
  if(!anchor&&u.role==='auditor')return send(403)
  const query=anchor?'SELECT * FROM reviews30 WHERE cid=$1 AND anchor=$2':"SELECT anchor,submitted,verdict,decided FROM reviews30 WHERE cid=$1 "+(u.role==='reader'?"AND verdict='approve' AND handling='case' ":"AND (handling='case' OR author=$2 OR designated_peer=$2) ")+'ORDER BY submitted DESC LIMIT 100'
  const rows=await db.transaction(async tx=>{
   await log(tx,anchor?'read decision':'list reviews',0)
   const records=(await tx.query(query,anchor?[cid,anchor]:u.role==='reader'?[cid]:[cid,u.name])).rows
   if(!anchor||!records.length)return records
   const row=records[0]
   if(row.handling==='restricted'&&row.author!==u.name&&row.designated_peer!==u.name)return []
   const first=(await tx.query('SELECT judgment,rationale,entered FROM first40 WHERE cid=$1 AND anchor=$2 AND actor=$3',[cid,anchor,u.name])).rows[0]
   if(row.author===u.name||first)return [{...row,first}]
   const {items,inputs}=JSON.parse(row.journal).history.at(-1)
   return [{anchor,blind:true,target:inputs.target,window:inputs.window,
    evidence:items.map(({text,title,period,collected,origin,link})=>({text,title,period,collected,origin,link}))}]
  })
  return send(200,rows)
 }
 if(req.method!=='POST'||u.role!=='editor')return send(403)
 let size=0,parts=[]
 for await(const b of req){if((size+=b.length)>4000000)return send(413);parts.push(b)}
 try{
  const {anchor,journal,verdict,reason,initial}=JSON.parse(Buffer.concat(parts))
  if(!/^[0-9a-f]{64}$/.test(anchor))return send(400)
  const ok=await db.transaction(async tx=>{
   if(journal){
    check(journal,anchor)
    const handling=journal.history.at(-1).inputs.handling||'restricted'
    if(!['case','restricted'].includes(handling))return false
    const peer=journal.history.at(-1).inputs.peerId?.trim()||null
    if(handling==='restricted'&&(!peer||peer===u.name||peer.length>255))return false
    if(journal.history.some(h=>(h.inputs?.handling||'restricted')==='restricted'&&(handling!=='restricted'||h.inputs?.peerId?.trim()!==peer)))return false
    const r=await tx.query('INSERT INTO reviews30(cid,anchor,author,journal,handling,designated_peer) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING anchor',[cid,anchor,u.name,JSON.stringify(journal),handling,peer])
    if(!r.rows.length)return false
    await log(tx,'submitted '+anchor,0)
   }else{
    if(typeof reason!=='string'||!reason.trim()||reason.length>2000)return false
    const r=(await tx.query('SELECT * FROM reviews30 WHERE cid=$1 AND anchor=$2 AND reviewer IS NULL FOR UPDATE',[cid,anchor])).rows[0]
    if(!r||u.name===r.author||r.handling==='restricted'&&r.designated_peer!==u.name)return false
    if(initial!==undefined){
     if(!['open','closed','conflict','insufficient'].includes(initial)||verdict!==undefined)return false
     const ins=await tx.query('INSERT INTO first40(cid,anchor,actor,judgment,rationale) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING actor',[cid,anchor,u.name,initial,reason])
     if(!ins.rows.length)return false
     await log(tx,'first judgment '+anchor,0)
     return true
    }
    if(!['approve','dissent'].includes(verdict))return false
    const first=(await tx.query('SELECT judgment FROM first40 WHERE cid=$1 AND anchor=$2 AND actor=$3',[cid,anchor,u.name])).rows[0]
    if(!first)return false
    if(verdict==='approve'&&check(JSON.parse(r.journal),anchor)==='Abstain')return false
    await tx.query('UPDATE reviews30 SET reviewer=$3,verdict=$4,reason=$5,decided=now() WHERE cid=$1 AND anchor=$2',[cid,anchor,u.name,verdict,reason])
    await log(tx,verdict+' '+anchor,0)
   }
   return true
  })
  return send(ok?200:409,{anchor,ok})
 }catch{return send(400,{error:'Invalid, changed or expired assessment'})}
}
