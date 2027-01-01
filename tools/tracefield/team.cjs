'use strict'
const http=require('node:http'),fs=require('node:fs'),crypto=require('node:crypto')
const {PGlite}=require('@electric-sql/pglite')
const {postgis}=require('@electric-sql/pglite-postgis')
const digest=v=>crypto.createHash('sha256').update(v).digest()
async function start(users,dir,port,authenticate,options={}){
 const {origin,days}=options
 if(origin&&(!authenticate||new URL(origin).origin!==origin||!origin.startsWith('https://')))throw Error('Gateway mode requires HTTPS origin and token verification.')
 if(!users.length&&!authenticate||users.some(u=>!Number.isInteger(u.caseId??1)||(u.caseId??1)<1||(u.caseId??1)>2147483647||!u.name||!['reader','editor','auditor'].includes(u.role)||!/^\w{32,128}$/.test(u.token))||new Set(users.map(u=>u.token)).size!==users.length)throw Error('Configure unique user tokens and roles.')
 const db=new PGlite(dir,{extensions:{postgis}})
 await db.exec(`
 CREATE EXTENSION IF NOT EXISTS postgis;
 CREATE TABLE IF NOT EXISTS workspace (id int PRIMARY KEY, version int, data jsonb);
 INSERT INTO workspace VALUES (1,0,'{"events":[],"mode":"Team case"}') ON CONFLICT DO NOTHING;
 ALTER TABLE workspace ADD COLUMN IF NOT EXISTS saved_at timestamptz;
 ALTER TABLE workspace ADD COLUMN IF NOT EXISTS saved_by text;
 ALTER TABLE workspace ADD COLUMN IF NOT EXISTS approved_by text;
 CREATE TABLE IF NOT EXISTS points (idx int primary key, point geography(Point,4326));
 CREATE INDEX IF NOT EXISTS nearby ON points USING gist(point);
 CREATE TABLE IF NOT EXISTS audit (id bigserial primary key, at timestamptz default now(), actor text, action text, revision int);
 ALTER TABLE audit ADD COLUMN IF NOT EXISTS case_id int NOT NULL DEFAULT 1;
 ALTER TABLE points ADD COLUMN IF NOT EXISTS case_id int NOT NULL DEFAULT 1;
 ALTER TABLE points DROP CONSTRAINT IF EXISTS points_pkey;
 ALTER TABLE points ADD PRIMARY KEY (case_id,idx);
 `)
 await db.exec(require('./decisions.cjs').schema)
 const sweep=()=>require('./retention.cjs').sweep(db,days)
 if(days)await sweep()
 const app=http.createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('Content-Type','application/json')
  function send(status,obj={}){res.writeHead(status);res.end(JSON.stringify(obj))}
  try{
   let current=app.address().port
   if(!['localhost:'+current,'127.0.0.1:'+current].includes(req.headers.host))return send(403)
   if(origin){
    if(req.headers.origin&&req.headers.origin!==origin||req.method!=='GET'&&req.headers.origin!==origin)return send(403)
   }else if(req.headers.origin&&req.headers.origin!=='http://'+req.headers.host)return send(403)
   const url=new URL(req.url,'http://localhost'),p=url.pathname
   if(p==='/api/flights'&&req.method==='GET'){
    const service=await import('./flight-service.mjs')
    const result=await service.flights(new Request(url,{headers:{'sec-fetch-site':req.headers['sec-fetch-site']||''}}))
    return send(result.status,await result.json())
   }
   if(origin&&p==='/team-workspace'&&req.method==='GET'){res.setHeader('Content-Type','text/html; charset=utf-8');return res.end(fs.readFileSync(__dirname+'/dist/index.html'))}
   if(req.method==='GET'&&['/','/index.html','/core.js','/flights.js','/feeds.html','/orbit.js','/workbench.js','/hypotheses.js','/network.js','/exifr.js','/training.js','/verify-media.js','/investigate.js','/globe.js','/atlas.js','/spatial.js','/forensics.js','/desk.js','/studio.js','/links.js','/analysis.js','/review.js','/radio.js','/sample.js','/observations.js','/monitor.js','/social.js','/setup.js','/sources.js','/research.js','/maritime.js','/release.js','/ledger.js','/register.js','/watch.js','/intel.js','/evidence.js','/reliability40.js','/insights40.js','/review40.js','/portal40.js','/assurance.js','/assurance.html','/studies40.json','/decision30.js','/science.js','/lab30.js','/trial.html','/research/index.html','/research/packet.html','/research/scores.json','/mission.js'].includes(p)){
    res.setHeader('Content-Type',p.endsWith('.js')?'application/javascript':p.endsWith('.json')?'application/json':'text/html; charset=utf-8')
    return res.end(fs.readFileSync(__dirname+'/dist'+(p==='/'?'/index.html':p)))
   }
   if(req.method==='GET'&&/^\/face\/(face-api\.js|LICENSE\.txt|[a-z0-9_]+(\.bin|-weights_manifest\.json))$/.test(p)){
    const file=__dirname+'/dist'+p
    if(!fs.existsSync(file))return send(404)
    res.setHeader('Content-Type',p.endsWith('.js')?'application/javascript':p.endsWith('.json')?'application/json':'application/octet-stream')
    return res.end(fs.readFileSync(file))
   }
   if(p==='/team/info')return send(200,{service:'TraceField',gateway:!!origin})
   let u=authenticate?await authenticate(origin?'Bearer '+(req.headers['x-forwarded-access-token']||''):req.headers.authorization):users.find(user=>crypto.timingSafeEqual(digest('Bearer '+user.token),digest(req.headers.authorization||'')))
   if(!u)return send(401)
   if(origin&&req.headers['x-tracefield']!=='workspace')return send(403)
   const cid=u.caseId??1
   await db.query(`INSERT INTO workspace VALUES ($1,0,'{"events":[],"mode":"Team case"}') ON CONFLICT DO NOTHING`,[cid])
   const log=(tx,act,rev)=>tx.query('INSERT INTO audit(actor,action,revision,case_id) VALUES($1,$2,$3,$4)',[u.name,act,rev,cid])
   if(p==='/team/decisions')return await require('./decisions.cjs').route({req,db,u,cid,log,send,url})
   if(p==='/team/log'&&req.method==='GET'){
    if(u.role!=='auditor')return send(403)
    await log(db,'log',null)
    return send(200,(await db.query('SELECT * FROM audit WHERE case_id=$1 ORDER BY id DESC LIMIT 500',[cid])).rows)
   }
   if(u.role==='auditor')return send(403)
   if(p==='/team/near'&&req.method==='GET'){
    let [lat,lon,km]=['lat','lon','km'].map(k=>Number(url.searchParams.get(k)??NaN))
    if(![lat,lon,km].every(Number.isFinite)||Math.abs(lat)>90||Math.abs(lon)>180||km<0||km>20100)return send(400)
    await log(db,'spatial search',null)
    return send(200,(await db.query('SELECT idx FROM points WHERE case_id=$4 AND ST_DWithin(point, ST_SetSRID(ST_MakePoint($1,$2),4326)::geography,$3) ORDER BY idx',[lon,lat,km*1000,cid])).rows)
   }
   if(p==='/team/approve'&&req.method==='PUT'){
    if(u.role!=='editor')return send(403)
    const rev=Number(url.searchParams.get('revision'))
    if(!Number.isSafeInteger(rev)||rev<1)return send(400)
    const approved=await db.transaction(async tx=>{
     const result=await tx.query('UPDATE workspace SET approved_by=$1 WHERE id=$2 AND version=$3 AND saved_by<>$1 AND approved_by IS NULL RETURNING version',[u.name,cid,rev])
     if(!result.rows.length)return false
     await log(tx,'peer sign-off',rev)
     return true
    })
    return send(approved?200:409,{version:rev,approvedBy:approved?u.name:null})
   }
   if(p==='/team/summary'&&req.method==='GET'){
    const row=(await db.query('SELECT * FROM workspace WHERE id=$1',[cid])).rows[0]
    if(!row.approved_by||row.version!==Number(url.searchParams.get('revision')))return send(409)
    let counts
    try{
     const records=row.data.events.map(e=>({...e,links:e.links||[]}))
     counts=require('./dist/studio.js').release(records,records.find(e=>e.project)?.project,new Date().toISOString().slice(0,10))
    }catch{return send(403)}
    await log(db,'cleared counts',row.version)
    return send(200,counts)
   }
   if(p!=='/team/case')return send(404)
   if(req.method==='GET'){
    let r=(await db.query('SELECT * FROM workspace WHERE id=$1',[cid])).rows[0]
    await log(db,'read',r.version)
    return send(200,{...r.data,version:r.version,savedBy:r.saved_by,approvedBy:r.approved_by})
   }
   if(req.method!=='PUT'||u.role!=='editor')return send(403)
   let body='',size=0;req.setEncoding('utf8')
   for await(const part of req){size+=Buffer.byteLength(part);if(size>5000000)return send(413);body+=part}
   let {version,events,trail,mode}=JSON.parse(body)
   if(!Number.isInteger(version)||!Array.isArray(events)||events.length>2000||events.some(e=>![e.lat,e.lon].every(Number.isFinite)||Math.abs(e.lat)>90||Math.abs(e.lon)>180||![e.title,e.layer,e.source].every(s=>typeof s==='string'&&s.trim())||!Number.isFinite(Date.parse(e.time))))return send(400)
   try{
    const N=require('./dist/network.js')
    const checked=N.validate(events.map(N.normalize))
    events.forEach((e,i)=>{if(e.project)e.project=checked[i].project})
   }catch{return send(400)}
   let updated=await db.transaction(async tx=>{
    if(days){const existing=(await tx.query("SELECT data FROM workspace WHERE id=$1",[cid])).rows[0];if(existing.data.events.some(e=>e.project?.hold))return false}
    let r=await tx.query('UPDATE workspace SET saved_at=now(),version=version+1,data=$1,saved_by=$4,approved_by=NULL WHERE id=$3 AND version=$2 RETURNING version',[JSON.stringify({events,mode,trail}),version,cid,u.name])
    if(!r.rows.length)return false
    await tx.query('DELETE FROM points WHERE case_id=$1',[cid])
    await tx.query("INSERT INTO points(idx,point,case_id) SELECT ord-1,ST_SetSRID(ST_MakePoint((v->>'lon')::float8,(v->>'lat')::float8),4326)::geography,$2 FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY t(v,ord)",[JSON.stringify(events),cid])
    await log(tx,'save',version+1);return true
   })
   return send(updated?200:409,{version:version+1})
  }catch(err){send(err instanceof SyntaxError?400:500)}
 })
 await new Promise((resolve,reject)=>app.once('error',reject).listen(port,'127.0.0.1',resolve))
 if(days){
  const timer=setInterval(()=>sweep().catch(()=>console.error('Retention sweep failed. Inspect database.')),3600000)
  timer.unref();app.once('close',()=>clearInterval(timer))
 }
 return {app,db}
}
module.exports=start
if(require.main===module)start(JSON.parse(process.env.TRACE_USERS||'[]'),process.env.TRACE_DB||require('node:os').homedir()+'/.tracefield-db',8080,process.env.TRACE_OIDC?require('./identity.cjs')(JSON.parse(process.env.TRACE_OIDC)):null,{origin:process.env.TRACE_GATEWAY_ORIGIN,days:Number(process.env.TRACE_RETENTION_DAYS||0)}).then(()=>console.log('http://127.0.0.1:8080'))
