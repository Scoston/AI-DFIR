// SPDX-License-Identifier: Apache-2.0
let recent=new Map(),budget=[]
export async function flights(request,fetcher=fetch){
 const u=new URL(request.url),p=u.searchParams
 const err=(status,message)=>Response.json({message},{status,headers:{'Cache-Control':'no-store'}})
 if(request.method!=='GET')return err(405,'Use GET')
 if(request.headers.get('sec-fetch-site')==='cross-site')return err(403,'Same site only')
 const values=['lat','lon','radius'].map(k=>p.get(k))
 if(p.size!==3||values.some(v=>!v||!(/^-?\d{1,3}(\.\d{1,2})?$/).test(v)))return err(400,'Invalid area')
 const [lat,lon,r]=values.map(Number)
 if(Math.abs(lat)>90||Math.abs(lon)>180||![10,25,50].includes(r))return err(400,'Invalid bounds')
 const key='https://api.adsb.lol/v2/lat/'+lat+'/lon/'+lon+'/dist/'+r
 const now=Date.now()
 for(const [k,v] of recent)if(v.until<=now)recent.delete(k)
 if(recent.has(key))return Response.json(recent.get(key).data,{headers:{'Cache-Control':'no-store'}})
 budget=budget.filter(t=>t>now-60000)
 if(budget.length>=12)return err(429,'Wait a minute')
 budget.push(now)
 try{
  const res=await fetcher(key,{redirect:'error',headers:{Accept:'application/json'},signal:AbortSignal.timeout(13000)})
  if(!res.ok)return err(res.status===429?429:502,'Feed unavailable')
  const data=await res.json()
  if(!Array.isArray(data.ac)||data.ac.length>10000||!Number.isFinite(data.now))throw Error()
  const out={now:data.now,ac:data.ac.map(({flight,lat,lon,seen_pos,alt_baro,gs})=>({flight,lat,lon,seen_pos,alt_baro,gs}))}
  recent.set(key,{until:now+45000,data:out})
  return Response.json(out,{headers:{'Cache-Control':'no-store'}})
 }catch{return err(502,'No position data available')}
}
