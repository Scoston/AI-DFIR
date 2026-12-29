'use strict'
const now=Date.UTC(2026,11,1),cal=Array.from({length:40},(_,i)=>({study:'synthetic',domain:'ports',model:'rule',id:i.toString(16).padStart(32,'0'),resolved:new Date(now-86400000*(40-i)).toISOString(),p:.9,y:+(i%10!==0)}))
function fixture(i=0){
 const target='port '+i,expected=i%2?'open':'closed'
 const f={decision:'Schedule ferry?',question:target+' '+expected+'?',owner:'A',deadline:'2031-01-01T00:00',requires:'notice,dispatch',assumptions:'Entire port',alternative:'Partial',trigger:'New notice',model:'rule',prob:'.9',reviewer:'B',challenge:'Scope?',response:'Reviewed',target,expected,window:'12:00',domain:'ports',comparable:'Exercise',confidence:'high',confidenceBasis:'Scenario assumption'}
 const rows=['notice','dispatch'].map((category,j)=>({subject:target,value:expected,text:(j?'Status ':'Port ')+expected,period:'noon',basis:'Exercise',independence:'Simulated independent contact '+j,origin:'desk '+j,category}))
 return {rows,f}
}
module.exports={now,cal,fixture}
