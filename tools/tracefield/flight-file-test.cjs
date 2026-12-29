// Replay an operator-supplied file through the same handlers as the browser.
const fs=require('node:fs'),vm=require('node:vm'),a=require('node:assert/strict')
const els={},get=id=>els[id]??={replaceChildren(){},valueAsNumber:1}
get('airRadius').valueAsNumber=25
let added,rendered=0
const document={addEventListener(){},createElement(){return {style:{},insertRow(){rendered++;return {insertCell(){return {}}}}}}}
const context={document,window:{},location:{hash:''},$:get,setInterval(){},clearInterval(){},normalize:x=>x,addRows:r=>added=r}
vm.runInNewContext(fs.readFileSync(__dirname+'/dist/flights.js','utf8'),context)
const raw=process.argv[2]?fs.readFileSync(process.argv[2],'utf8'):JSON.stringify({ac:[{lat:20,lon:10,flight:'TEST',seen_pos:5}],now:Date.now()})
;(async()=>{
 const file={size:raw.length,text:async()=>raw}
 await get('airFile').onchange({target:{files:[file]}})
 a.equal(get('airAdd').disabled,false)
 get('airAdd').onclick()
 a.equal(added.length,rendered-1);a.ok(added.length>0&&added.every(r=>r.layer==='Aviation'&&Number.isFinite(Date.parse(r.time))))
 console.log(added.length,'flight observations loaded and passed to Explorer')
 get('airClear').onclick();a.equal(get('airAdd').disabled,true)
})()
