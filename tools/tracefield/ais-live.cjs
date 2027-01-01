'use strict'
const fs=require('node:fs'),{point}=require('./dist/maritime.js')
function subscription(key,b){
 if(!key||b.length!==4||!b.every(Number.isFinite)||b[0]>=b[2]||b[1]>=b[3]||b[0]<-90||b[2]>90||b[1]<-180||b[3]>180)throw Error('Set TRACE_AIS_KEY and enter south west north east coordinates.')
 return {APIKey:key,BoundingBoxes:[[[b[0],b[1]],[b[2],b[3]]]],FilterMessageTypes:['PositionReport','StandardClassBPositionReport']}
}
if(require.main===module){
 const [file,...coords]=process.argv.slice(2)
 if(!file?.endsWith('.jsonl'))throw Error('Use a new .jsonl output file')
 const sub=subscription(process.env.TRACE_AIS_KEY,coords.map(Number))
 const fd=fs.openSync(file,'wx',0o600)
 let total=0,bytes=0,skipped=0
 const socket=new WebSocket('wss://stream.aisstream.io/v0/stream')
 socket.binaryType='arraybuffer'
 socket.onopen=()=>socket.send(JSON.stringify(sub))
 socket.onmessage=e=>{
  let p
  try{
   const raw=JSON.parse(typeof e.data==='string'?e.data:new TextDecoder().decode(e.data))
   if(raw.error||raw.Error){console.error('Provider rejected subscription.');socket.close();process.exitCode=1;return}
   p=point(raw)
  }catch{skipped++;return}
  const row=JSON.stringify({MMSI:p.id,VesselName:p.name,BaseDateTime:p.time,LAT:p.lat,LON:p.lon,SOG:p.sog,COG:p.cog})+'\n'
  if(total>=50000||bytes+Buffer.byteLength(row)>9500000){socket.close();return}
  fs.writeSync(fd,row);bytes+=Buffer.byteLength(row);total++
  if(total%100===0)console.log(total+' positions')
 }
 socket.onerror=()=>{console.error('Feed unavailable.');process.exitCode=1}
 socket.onclose=()=>{fs.closeSync(fd);console.log({total,skipped})}
 process.on('SIGINT',()=>socket.close())
}
module.exports=subscription
