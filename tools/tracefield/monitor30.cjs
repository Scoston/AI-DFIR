'use strict'
const fs=require('node:fs'),{drift}=require('./dist/lab30'),{digest}=require('./verify20.cjs')
const file=process.argv[2]
let last
function measure(){
 try{
  if(fs.statSync(file).size>50000000)throw Error('Size')
  const rows=JSON.parse(fs.readFileSync(file)),id=digest(rows)
  if(!Array.isArray(rows)||!rows.length)throw Error('No measurements')
  if(id!==last)console.log(JSON.stringify({at:new Date().toISOString(),id,groups:drift(rows)}))
  last=id
 }catch{last=null;console.error('No measurement. Check data and file.');if(process.argv.includes('--once'))process.exitCode=1}
}
measure()
if(!process.argv.includes('--once'))fs.watchFile(file,{interval:5000},measure)
