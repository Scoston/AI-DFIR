// SPDX-License-Identifier: Apache-2.0
const assert=require('node:assert/strict'),crypto=require('node:crypto')
const {context}=require('../dist/assurance.js'),{classify}=require('../dist/review40.js')
const assess=require('../dist/review60.js')
const examples={
 en:['The port is open.','The port is closed.','The port may be closed.','The port is not open.'],
 ru:['Порт открыт.','Порт закрыт.','Порт может быть закрыт.','Порт не открыт.'],
 'zh-Hans':['港口开放。','港口关闭。','港口可能关闭。','港口未开放。'],
 'zh-Hant':['港口開放。','港口關閉。','港口可能關閉。','港口未開放。'],
 es:['El puerto está abierto.','El puerto está cerrado.','El puerto podría estar cerrado.','El puerto no está abierto.'],
 fr:['Le port est ouvert.','Le port est fermé.','Le port pourrait être fermé.','Le port ne semble pas ouvert.'],
 ar:['الميناء مفتوح','الميناء مغلق','قد يكون الميناء مغلقًا','الميناء ليس مفتوحًا'],
 de:['Der Hafen ist offen.','Der Hafen ist geschlossen.','Der Hafen könnte geschlossen sein.','Der Hafen ist nicht offen.']
}
const language=Object.entries(examples).flatMap(([lang,phrases])=>phrases.map((text,i)=>{
 const expected=['open','closed','uncertain','uncertain'][i],observed=context(text,classify)
 return {lang,text,expected,observed,match:expected===observed}
}))
const time=Date.UTC(2026,11,30),at=n=>new Date(time+n*60000).toISOString()
const report=(origin,document)=>({id:origin,origin,document,quote:document,language:'en',source:origin,stance:'supports',method:'log',custody:'fixture',rights:'synthetic',reviewer:'B',observed:at(-2),acquired:at(-1),expires:at(20),entity:'Pier 7',entityVerified:true,independent:true})
const cases=['Pier 7 is open.','Pier 7 is closed.','Pier 8 is open.','Pier 7 may be open.','Pier 7 was open.','Pier 7 is not open.']
const quotes=cases.map((quote,i)=>{
 const d={question:'Is Pier 7 open now?',hypothesis:'open',alternative:'closed',entity:'Pier 7',owner:'A',consequence:'Delay',deadline:at(10),reversal:'Closure',dissent:'none',missing:'none',reports:[report('A','Traffic is moving through berth seven.'),report('B',quote)]}
 const original=assess(d,time),supported=i===0
 // Restrict this diagnostic to exact English claims about this one named location.
 const narrow=/^Pier 7 is open[.]$/i.test(quote)
 return {quote,supported,review:original.status,strictFixtureMatch:narrow}
})
// Enumerate two binary reports. With probability rho both copy the same measurement.
const fusion=[]
for(const rho of [0,.25,.5,.75,1]){
 const wrong=rho*.2+(1-rho)*.2**2,right=rho*.8+(1-rho)*.8**2
 fusion.push({sharedProbability:rho,coverage:wrong+right,errorAmongAgreements:wrong/(right+wrong)})
}
assert(Math.abs(fusion[4].errorAmongAgreements-.2)<1e-9)
const payload=JSON.stringify({language,quotes,fusion})
const sha=s=>crypto.createHash('sha256').update(s).digest('hex')
const original=sha(payload)
let detected=0
for(let i=0;i<100;i++){
 const bytes=Buffer.from(payload);bytes[Math.floor(i*bytes.length/100)]^=1
 if(sha(bytes)!==original)detected++
}
assert.equal(detected,100)
assert(language.every(x=>x.match))
assert.deepEqual(quotes.map(x=>x.review),['Peer review only',...Array(5).fill('Hold')])
console.log(JSON.stringify({language,quotes,fusion,integrity:{sha256:original,detected,mutations:100}},null,2))
