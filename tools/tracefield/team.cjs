'use strict'
const http=require('node:http'),fs=require('node:fs'),crypto=require('node:crypto')
const {PGlite}=require('@electric-sql/pglite')
const {postgis}=require('@electric-sql/pglite-postgis')
const digest=v=>crypto.createHash('sha256').update(v).digest()
async function start(users,dir,port){
 if(!users.length||users.some(u=>!u.name||!['reader','editor','auditor'].includes(u.role)||!/^\w{32,128}$/.test(u.token))||new Set(users.map(u=>u.token)).size!==users.length)throw Error('Configure unique user tokens and roles.')
 const db=new PGlite(dir,{extensions:{postgis}})
 await db.exec(`
 CREATE EXTENSION IF NOT EXISTS postgis;
 CREATE TABLE IF NOT EXISTS workspace (id int PRIMARY KEY, version int, data jsonb);
 INSERT INTO workspace VALUES (1,0,'{"events":[],"mode":"Team case"}') ON CONFLICT DO NOTHING;
 CREATE TABLE IF NOT EXISTS points (idx int primary key, point geography(Point,4326));
 CREATE INDEX IF NOT EXISTS nearby ON points USING gist(point);
 CREATE TABLE IF NOT EXISTS audit (id bigserial primary key, at timestamptz default now(), actor text, action text, revision int);
 `)
 const app=http.createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('Content-Type','application/json')
  function send(status,obj={}){res.writeHead(status);res.end(JSON.stringify(obj))}
  try{
   let current=app.address().port
   if(!['localhost:'+current,'127.0.0.1:'+current].includes(req.headers.host))return send(403)
   if(req.headers.origin&&req.headers.origin!=='http://'+req.headers.host)return send(403)
   const url=new URL(req.url,'http://localhost'),p=url.pathname
   if(req.method==='GET'&&['/','/index.html','/core.js','/orbit.js','/workbench.js','/radio.js','/sample.js'].includes(p)){
    res.setHeader('Content-Type',p.endsWith('.js')?'application/javascript':'text/html; charset=utf-8')
    return res.end(fs.readFileSync(__dirname+'/dist'+(p==='/'?'/index.html':p)))
   }
   if(p==='/team/info')return send(200,{service:'TraceField'})
   let u=users.find(user=>crypto.timingSafeEqual(digest('Bearer '+user.token),digest(req.headers.authorization||'')))
   if(!u)return send(401)
   const log=(tx,act,rev)=>tx.query('INSERT INTO audit(actor,action,revision) VALUES($1,$2,$3)',[u.name,act,rev])
   if(p==='/team/log'&&req.method==='GET'){
    if(u.role!=='auditor')return send(403)
    await log(db,'log',null)
    return send(200,(await db.query('SELECT * FROM audit ORDER BY id DESC LIMIT 500')).rows)
   }
   if(u.role==='auditor')return send(403)
   if(p==='/team/near'&&req.method==='GET'){
    let [lat,lon,km]=['lat','lon','km'].map(k=>Number(url.searchParams.get(k)??NaN))
    if(![lat,lon,km].every(Number.isFinite)||Math.abs(lat)>90||Math.abs(lon)>180||km<0||km>20100)return send(400)
    await log(db,'spatial search',null)
    return send(200,(await db.query('SELECT idx FROM points WHERE ST_DWithin(point, ST_SetSRID(ST_MakePoint($1,$2),4326)::geography,$3) ORDER BY idx',[lon,lat,km*1000])).rows)
   }
   if(p!=='/team/case')return send(404)
   if(req.method==='GET'){
    let r=(await db.query('SELECT * FROM workspace WHERE id=1')).rows[0]
    await log(db,'read',r.version)
    return send(200,{...r.data,version:r.version})
   }
   if(req.method!=='PUT'||u.role!=='editor')return send(403)
   let body='',size=0;req.setEncoding('utf8')
   for await(const part of req){size+=Buffer.byteLength(part);if(size>5000000)return send(413);body+=part}
   let {version,events,trail,mode}=JSON.parse(body)
   if(!Number.isInteger(version)||!Array.isArray(events)||events.length>2000||events.some(e=>![e.lat,e.lon].every(Number.isFinite)||Math.abs(e.lat)>90||Math.abs(e.lon)>180||![e.title,e.layer,e.source].every(s=>typeof s==='string'&&s.trim())||!Number.isFinite(Date.parse(e.time))))return send(400)
   let updated=await db.transaction(async tx=>{
    let r=await tx.query('UPDATE workspace SET version=version+1,data=$1 WHERE id=1 AND version=$2 RETURNING version',[JSON.stringify({events,mode,trail}),version])
    if(!r.rows.length)return false
    await tx.exec('DELETE FROM points')
    await tx.query("INSERT INTO points SELECT ord-1,ST_SetSRID(ST_MakePoint((v->>'lon')::float8,(v->>'lat')::float8),4326)::geography FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY t(v,ord)",[JSON.stringify(events)])
    await log(tx,'save',version+1);return true
   })
   return send(updated?200:409,{version:version+1})
  }catch(err){send(err instanceof SyntaxError?400:500)}
 })
 await new Promise((resolve,reject)=>app.once('error',reject).listen(port,'127.0.0.1',resolve))
 return {app,db}
}
module.exports=start
if(require.main===module)start(JSON.parse(process.env.TRACE_USERS||'[]'),process.env.TRACE_DB||require('node:os').homedir()+'/.tracefield-db',8080).then(()=>console.log('http://127.0.0.1:8080'))
