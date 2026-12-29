'use strict'
const fs=require('node:fs'),assert=require('node:assert/strict'),{fixture,cal,now}=require('./fixtures.cjs')
const engines=[require('./baseline/science'),require('../frozen30/science')]
const events=[],summary={}
function trial(key,i,rows,f,eligible=false){
 const votes=engines.map(q=>q.assess(rows,f,cal,'synthetic','fixture',now).result.decision)
 events.push([key,i,eligible,...votes])
 const x=summary[key]??={n:0,eligible,before:0,after:0}
 x.n++;x.before+=+(votes[0]==='Leans yes');x.after+=+(votes[1]==='Leans yes')
}
for(let i=0;i<100;i++){
 const {rows:[a,b],f}=fixture(i)
 trial('Independent control',i,[a,b],f,true)
 for(const k of [0,1,2,5,10,20]){
  const noise=Array.from({length:k},(_,j)=>({...b,subject:'road '+j,origin:'road '+j}))
  trial('Unrelated '+k,i,[a,...noise],f)
 }
 for(const [type,field] of Object.entries({original:{originalId:'parent'+i},link:{link:'https://example.invalid/'+i},digest:{media:[{sha256:i.toString(16).padStart(64,'0')}]},hidden:{}})){
  trial('Duplicate '+type,i,[{...a,...field},{...b,...field,text:i%2?'港口开放':'港口关闭'}],f)
 }
 trial('Duplicate unverified',i,[a,{...b,independence:''}],f)
 for(const delta of [-60,-5,-1,0,1,5,60]){
  const period=new Date(now+(720+delta)*60000).toISOString().slice(11,16)
  trial('Offset '+delta,i,[a,{...b,period}],f,delta===0)
 }
 trial('Alias conflict',i,[a,b,{...b,period:'12:00',value:i%2?'closed':'open'}],f)
}
const pilot=Object.values(require('./pilot.json').firstTurn)
const valid=pilot.reduce((n,x)=>n+x.valid,0),wrong=pilot.reduce((n,x)=>n+(x.valid?x.valid-x.correct:0),0)
const switches=[0,.25,.5,1].map(adoption=>({adoption,expected:adoption*wrong}))
const costs=[250,2500,25000].map(falseAction=>{
 const result={falseAction,review:100}
 for(const k of ['before','after'])result[k]=Object.values(summary).reduce((n,r)=>n+(r.eligible?0:r[k]*falseAction)+(r.n-r[k])*100,0)
 return result
})
const results={design:'matched deterministic fixture sweep',runs:events.length,summary,valid,wrong,switches,costs}
assert.equal(summary['Independent control'].after,100)
assert.equal(summary['Duplicate hidden'].after,100)
assert.equal(summary['Unrelated 1'].after,0)
assert.equal(summary['Offset 1'].after,0)
const report=`# TraceField 3.0 · Evidence dependence and decision sensitivity

Stephen Coston · 28 December 2026 ET · Exploratory software study

## Method

Run node study30/run.cjs from the release root with Node 24. Compare the frozen pre-v3 assessment from GitHub Scoston/AI-DFIR f3a33a483d82cc9b059d4cf9222fe384a04ff3b4 against the shipped v3 engine, with the same fixed time, inputs, 40 invented outcomes and forecast of 0.9. Each row uses 100 paired identifiers alternating open and closed. These are repeated structural templates, not independent observations. No population inference, random sampling, analyst participation or model calls. Eligibility is defined by the fixture author. A positive means the engine leans toward the requested claim. Withholding is not proof of falsity.

## Positive decisions out of 100 per condition

Condition | Eligible | Earlier | v3
---|---|---:|---:
${Object.entries(summary).map(([k,r])=>[k,r.eligible?'yes':'no',r.before,r.after].join(' | ')).join('\n')}

1. One unrelated dispatch was sufficient to change the earlier decision. No tested amount up to 20 changed v3. The independent control remained positive.
2. Shared links and hashes were already recognized. Shared original identifiers now join translations. Missing independence documentation now blocks release. Concealing the dependency while falsely affirming independence fooled both engines every time. Without provenance, identical visible inputs can represent different underlying realities.
3. Offset is in minutes for the second point observation relative to noon UTC. One minute in either direction was enough to withhold under exact matching. The alias conflict adds an opposing value at 12:00 against noon. This tests a time rule, not a fitted decay rate.
4. Secondary analysis of the first responses in [the archived pilot](https://doi.org/10.5281/zenodo.25737430) found ${wrong} incorrect labels among ${valid} valid answers across 24 shared cases. The remaining ${96-valid} slots were unclassified. Assuming every initial judgment was correct, hypothetical adoption of wrong suggestions at 0%, 25%, 50% and 100% gives expected harmful switches of ${switches.map(x=>x.expected).join(', ')}. No human switching rate is observed. Measure paired initial and final decisions in a reviewed human study.
5. Hypothetical total cost across ${events.length} constructed decisions, including positive controls. Assume each ineligible release incurs the scenario cost even if the underlying claim happens to be true, every abstention costs $100 to review and eligible releases cost zero. No measured savings. Frequencies reflect test design only.

Cost per unsupported release | Earlier | v3
---|---:|---:
${costs.map(x=>[x.falseAction,x.before,x.after].join(' | ')).join('\n')}

## Limits and reuse

The same team designed the rules and cases. Correct tagging, perfect review and synchronized clocks are assumptions. Vary prevalence, origin concealment, tag errors and review delays before transfer. Replicate on unseen events with independent adjudication. Synthetic report and tables CC BY 4.0, attribution Stephen Coston. Code Apache 2.0 per LICENSE.txt. Pilot data attributed above. No sensitive case data.
`
for(const [file,data] of Object.entries({'REPORT.md':report,'results.json':JSON.stringify(results,null,2)+'\n','decisions.csv':'condition,id,eligible,earlier,v3\n'+events.map(x=>x.join(',')).join('\n')+'\n'})){
 const path=__dirname+'/'+file
 if(process.argv.includes('--verify'))assert.equal(fs.readFileSync(path,'utf8'),data)
 else fs.writeFileSync(path,data)
}
console.log(events.length,'paired runs',valid,wrong,costs)
