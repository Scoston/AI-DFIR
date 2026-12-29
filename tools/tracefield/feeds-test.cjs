const a=require('node:assert/strict'),Air=require('./dist/flights'),Marine=require('./dist/maritime')
;(async()=>{
 const {flights}=await import('./flight-service.mjs')
 const now=Date.now(),d={now,ac:[{flight:' Test ',seen_pos:2,lat:1,lon:2,hex:'hidden'},{seen_pos:121,lat:2,lon:2},{lat:999,lon:1,seen_pos:1}]}
 const x=Air.unpack(d)
 a.equal(x.events.length,1);a.equal(x.skipped,2);a.equal(x.events[0].time,new Date(now-2000).toISOString());a.throws(()=>Air.unpack({now:now+999999,ac:[]}))
 a.throws(()=>Air.url(NaN,2,10));a.throws(()=>Air.url(1,1,100))
 const req=(q='lat=29.18&lon=-81.06&radius=25')=>new Request('https://example.org/api/flights?'+q)
 let n=0
 const fake=async url=>{n++;a.equal(url,Air.url(29.18,-81.06,25));return Response.json(d)}
 for(let i=0;i<2;i++){const res=await flights(req(),fake);a.equal(res.status,200);a.equal((await res.json()).ac[0].hex,undefined)}
 a.equal(n,1)
 for(const q of ['lat=0&lon=1&radius=51','lat=91&lon=0&radius=25','lat=0&lon=0&url=example','lat=&lon=1&radius=25'])a.equal((await flights(req(q),fake)).status,400)
 a.equal((await flights(req('lat=1&lon=1&radius=10'),async()=>new Response(null,{status:429}))).status,429)
 const hub=[{ERROR:false,FORMAT:1},[{MMSI:123456789,TIME:'2026-12-20 00:00:00 GMT',LATITUDE:25,LONGITUDE:10}]]
 a.equal(Marine.parse(hub).vessels.get('123456789')[0].time,'2026-12-20T00:00:00.000Z')
 hub[0].FORMAT=0;a.throws(()=>Marine.parse(hub))
 console.log('Flight validation, cache, access and AISHub fixture passed')
})()
