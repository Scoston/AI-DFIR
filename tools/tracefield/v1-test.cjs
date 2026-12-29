'use strict'
const a=require('node:assert/strict'),M=require('./dist/maritime.js'),sub=require('./ais-live.cjs'),fs=require('node:fs')
const row='123456789,2026-01-01T00:00:00,0,179,"Training, East",102.3,360'
const csv=M.csv('MMSI,BaseDateTime,LAT,LON,VesselName,SOG,COG\n'+row+'\n'+row)
const p=M.parse([{...csv[0],LON:-179,BaseDateTime:'2026-01-01T02:00:00Z'},...csv,{},null])
a.equal(p.skipped,3)
const [x,y]=M.track(p.vessels.get('123456789'))
a.equal(x.name,'Training, East');a.equal(x.sog,null);a.equal(x.cog,null)
a.equal(y.gaps,1);a.equal(y.x,2);a(Math.abs(y.nm-120.08)<.01)
a.equal(M.track([x,x])[1].conflicts,1)
a.throws(()=>M.parse([{...csv[0],LAT:91}]))
a.throws(()=>M.csv('"'))
a.equal(M.point({MetaData:{MMSI:123456789,time_utc:'2026-01-01 00:00:00 +0000 UTC'},Message:{PositionReport:{Latitude:0,Longitude:179}}}).time,x.time)
a.throws(()=>sub('k',[0,2,3,1]));a.throws(()=>sub('',[1,2,3,4]))
a.deepEqual(sub('k',[1,2,3,4]).BoundingBoxes,[[[1,2],[3,4]]])
const social=require('./dist/social.js')
let items=[]
for(let i=0;i<21;i++)items=social.merge(items,[{link:'x',text:String(i),collected:new Date(i).toISOString()}]).items
a.equal(items[0].history.length,19);a.equal(items[0].truncated,true)
for(const f of ['maritime','release'])new Function(fs.readFileSync('dist/'+f+'.js','utf8'))
console.log('AIS, retention and release checks passed')
