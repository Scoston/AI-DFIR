'use strict'
const {merge}=require('./dist/social.js'),{asOf,review}=require('./dist/sources.js')
const {pairs}=JSON.parse(require('fs').readFileSync(0,'utf8'))
const replay=[]
for(let id=0;id<75;id++){
 let items=[],input=[]
 for(let j=0;j<=id%25;j++){
  const collected=new Date(Date.UTC(2026,1,1,id,j)).toISOString()
  const text=['open','closed','uncertain'][(id+j)%3]+' '+j
  input.push([collected,text])
  items=merge(items,[{text,collected,link:'https://example.org/'+id,author:'fixture',type:'Training',time:input[0][0]}]).items
 }
 const answers=input.map(([time])=>asOf(items,Date.parse(time)+1000)[0]?.text??null)
 replay.push({input,answers,truncated:!!items[0].truncated})
}
const flags=pairs.map(pair=>Number(review(pair.map((text,i)=>({text,link:'https://example.org/'+i}))).shared.length>0))
console.log(JSON.stringify({replay,flags}))
