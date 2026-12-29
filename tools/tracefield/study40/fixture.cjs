const base=require('../study30/fixtures.cjs')
const cal=base.cal.map((r,i)=>({...r,eventId:'event-'+i}))
function fixture(i=0){
 const {rows,f}=base.fixture(i)
 rows.forEach((r,j)=>Object.assign(r,{text:f.target+(j?' status ':' ')+f.expected,independenceStatus:'verified',
  collected:'2026-11-30T12:00:00Z',ingested:'2026-11-30T12:01:00Z'}))
 f.handling='case'
 return {rows,f}
}
module.exports={fixture,cal,now:base.now}
