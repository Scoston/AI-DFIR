// SPDX-License-Identifier: Apache-2.0
const assert=require('node:assert/strict'),fs=require('node:fs')
const {auditFamilies}=require('../dist/context60.js')
const now=Date.UTC(2026,11,30),stamp=n=>new Date(now+n*60000).toISOString()
const labels=['en','ru','zh-Hans','zh-Hant','es','fr','ar','de']
const domains=['weather','aviation','maritime','filing','imagery','quake']
const result={scope:'Deterministic metadata fixtures only. Language and domain tags do not test comprehension. No live models or human subjects.',cases:0,labels,domains,counts:{}}
for(const language of labels)for(const domain of domains)for(let i=0;i<50;i++){
 const kind=['separate','translation','syndication','digest','hidden'][i%5]
 const reports=['A','B','C'].map((origin,k)=>({origin,id:origin,language,document:domain+i+origin,stance:k===2?'challenges':'supports',observed:stamp(-5),acquired:stamp(-2),expires:stamp(5)}))
 const [a,b,c]=reports
 if(kind==='translation')b.translatedFrom=a.id
 if(kind==='syndication')a.syndicatedFrom=b.id
 if(kind==='digest')a.digest=b.digest='a'.repeat(64)
 // In hidden trials the simulated common origin is withheld from the input.
 const audit=auditFamilies(reports,now)
 const detected=audit.groups.length===2
 assert.equal(detected,!['separate','hidden'].includes(kind))
 assert.equal(audit.removal[0].support,detected?0:1)
 assert.equal(audit.removal[0].challenge,1)
 assert.equal(auditFamilies([...reports].reverse(),now).groups.length,audit.groups.length)
 const row=result.counts[kind]??={n:0,linked:0}
 row.n++;row.linked+=Number(detected);result.cases++
 c.citedFrom='B';b.translatedFrom='A'
 assert.equal(auditFamilies(reports,now).groups.length,1)
 a.feed={usable:true,ok:now-900000,due:now-120000}
 const held=()=>auditFamilies(reports,now).issues.some(x=>x.includes('unusable'))
 assert(!held());a.feed.due--;assert(held())
 a.feed.due=now;a.feed.usable=false;assert(held())
}
const json=JSON.stringify(result,null,2)+'\n'
if(process.argv.includes('--verify'))assert.equal(json,fs.readFileSync('dist/validation61.json','utf8'))
else process.stdout.write(json)
