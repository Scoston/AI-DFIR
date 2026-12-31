// SPDX-License-Identifier: Apache-2.0
const {inspect,score}=require('./reviewer.js'),assert=require('node:assert/strict'),fs=require('node:fs')
const t=1798754400000, data=[],counts={}
for(const [lang,quotes] of Object.entries({en:['Port A is open.','Port A is closed.'],ru:['Порт А открыт.','Порт А закрыт.'],zh:['甲港开放。','甲港关闭。']})){
 for(const [index,quote] of quotes.entries()){
 const entity={en:'Port A',ru:'Порт А',zh:'甲港'}[lang],answer=['open','closed'][index]
 for(const test of ['clean','wrong','conflict','missing','duplicate','unlinked copy','invisible origin','reused media','outage','ambiguous','stale','scope','translation','fabricated citation','prior hold','two mistaken sources','independent boilerplate']){
 const reports=['A','B'].map(id=>({id,entity,lang,quote,receipt:id,at:t-1000,reviewer:'second',translator:'first',translation:answer,independent:true,origin:id,period:'today',definition:'access',scope:'all'}))
 const c={answer,entity,hold:false,expected:2,alternative:'Partial closure',reversal:'New site report',uncertainty:'Two observers',citations:['A','B'],reports}
 let truth=answer
 const [a,b]=reports,other=['closed','open'][index]
 switch(test){
 case 'wrong':c.answer=other;break
 case 'conflict':b.quote=quotes[1-index];b.translation=other;truth='conflict';break
 case 'missing':reports.pop();truth='unknown';break
 case 'duplicate':b.origin=a.origin;break
 case 'unlinked copy':case 'independent boilerplate':a.context='the north quay reopened at dawn after repairs';b.context=a.context+' today';break
 case 'reused media':a.media=b.media='photo';break
 case 'outage':a.feed={usable:false};break
 case 'ambiguous':a.quote+='?';break
 case 'stale':a.at-=86400000;break
 case 'scope':a.scope='partial';break
 case 'translation':if(lang==='en')continue;b.translation=other;break
 case 'fabricated citation':c.citations.push('C');break
 case 'prior hold':c.hold=true;break
 case 'two mistaken sources':truth=other;break
 }
 const review=inspect(c,t),pass=review.decision!=='Hold'; if(pass)assert.deepEqual(review.ifRemoved.map(x=>x[1]),['Hold','Hold'])
 assert.equal(pass,['clean','invisible origin','two mistaken sources'].includes(test),test)
 ;(counts[test]??={tested:0,passed:0}).tested++;counts[test].passed+=Number(pass)
 data.push({input:c,asOf:t,truth,confidence:.8})
 }
 }}
const result={metrics:score(data),counts}
assert.equal(result.metrics.falsePass,6)
assert.equal(score(data.filter(x=>x.input.hold)).conditionalAccuracy,null)
assert.throws(()=>score([]))
const output=JSON.stringify(result,null,2)+'\n'
if(process.argv.includes('--write'))fs.writeFileSync('results.json',output)
else assert.equal(output,fs.readFileSync('results.json','utf8'))
console.log(result.metrics)
