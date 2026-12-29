// Package only the public static assets. All case processing remains in the browser.
import fs from 'node:fs'
import assert from 'node:assert/strict'
import {gzipSync} from 'node:zlib'
const assets=Object.create(null)
const types={js:'application/javascript',html:'text/html',txt:'text/plain',json:'application/json',bin:'application/octet-stream',zip:'application/zip'}
for(const f of fs.readdirSync('dist',{recursive:true})){
 if(/^(server|client|\.openai)(\/|$)/.test(f)||!fs.statSync('dist/'+f).isFile())continue
 const type=types[f.split('.').pop()];assert(type,f)
 assets['/'+f]=[type,gzipSync(fs.readFileSync('dist/'+f)).toString('base64')]
}
const ops=(await (await import('esbuild')).build({entryPoints:['ops/service.mjs'],bundle:true,platform:'browser',format:'iife',globalName:'Monitor',write:false,minify:true})).outputFiles[0].text
const entry=ops+'\n'+fs.readFileSync('flight-service.mjs','utf8')+'\nconst files='+JSON.stringify(assets)+`
export default {async fetch(request,env){
 let p=new URL(request.url).pathname
 if(p==='/api/health'||p==='/api/collect')return Monitor.serveMonitor(request,env)
 if(p==='/api/flights')return flights(request)
 if(!['GET','HEAD'].includes(request.method))return new Response(null,{status:405})
 if(p==='/research')return Response.redirect(new URL('/research/',request.url),302)
 if(p.endsWith('/'))p+='index.html'
 if(!Object.hasOwn(files,p))return new Response('Not found',{status:404})
 const [type,b64]=files[p]
 const body=request.method==='HEAD'?null:new Blob([Uint8Array.from(atob(b64),c=>c.charCodeAt(0))]).stream().pipeThrough(new DecompressionStream('gzip'))
 return new Response(body,{headers:{'Content-Type':type+(type.startsWith('text/')?'; charset=utf-8':''),'X-Content-Type-Options':'nosniff','Cache-Control':'no-cache'}})
}}
`
fs.mkdirSync('dist/server',{recursive:true});fs.mkdirSync('dist/.openai',{recursive:true})
fs.cpSync('drizzle','dist/.openai/drizzle',{recursive:true})
fs.copyFileSync('.openai/hosting.json','dist/.openai/hosting.json')
fs.writeFileSync('dist/server/index.js',entry)
const worker=(await import('./dist/server/index.js')).default
for(const f of Object.keys(assets)){
 const r=await worker.fetch(new Request('https://example.org'+f))
 assert.equal(r.status,200)
 assert.deepEqual(Buffer.from(await r.arrayBuffer()),fs.readFileSync('dist'+f))
}
console.log(Object.keys(assets).length,'assets verified byte for byte')
