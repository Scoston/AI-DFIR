'use strict'
function policy(data,days,saved,now){
 const settings=(data.events||[]).map(e=>e.project).filter(Boolean)
 if(settings.some(v=>v.hold))return 'hold'
 const due=new Date(saved).getTime()+days*86400000
 const dates=settings.map(v=>v.retain).filter(Boolean)
 const expires=Math.min(due,...dates.map(d=>Date.parse(d+'T00:00:00Z')))
 return now>=expires?'expire':'keep'
}
async function sweep(db,days,now=Date.now()){
 if(!Number.isInteger(days)||days<1||days>3650)throw Error('Use 1–3650 retention days.')
 return db.transaction(async tx=>{
  const records=(await tx.query('SELECT id,version,data,saved_at FROM workspace ')).rows
  let removed=0
  for(const r of records){
   const reviews=(await tx.query('SELECT anchor,submitted FROM reviews30 WHERE cid=$1',[r.id])).rows
   for(const v of reviews)if(policy(r.data,days,v.submitted,now)==='expire'||r.saved_at&&policy(r.data,days,r.saved_at,now)==='expire'){
    await tx.query('DELETE FROM reviews30 WHERE cid=$1 AND anchor=$2',[r.id,v.anchor])
    await tx.query("INSERT INTO audit(actor,action,revision,case_id) VALUES('system','review expired',$1,$2)",[r.version,r.id])
   }
   if(!r.saved_at||policy(r.data,days,r.saved_at,now)!=='expire')continue
   const u=await tx.query("UPDATE workspace SET version=version+1,data='{\"events\":[],\"mode\":\"Expired case\"}',saved_by=NULL,approved_by=NULL,saved_at=NULL WHERE id=$1 AND version=$2 RETURNING version",[r.id,r.version])
   if(!u.rows.length)continue
   await tx.query('DELETE FROM points WHERE case_id=$1',[r.id])
   await tx.query("INSERT INTO audit(actor,action,revision,case_id) VALUES('system','retention expired',$1,$2)",[r.version+1,r.id])
   removed++
  }
  return removed
 })
}
module.exports={policy,sweep}
