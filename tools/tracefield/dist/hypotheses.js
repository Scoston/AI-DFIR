'use strict'
// Tiny nearest-prototype classifier. No external models or network requests.
const alternatives=[
 ['closure closed open reopening repair bridge highway airport runway port delayed inspections diversion traffic shipping',
  'An operational change occurred. Compare the effective time with the original notice.',
  'An old notice circulated again. Check the issue date, revision and cancellation record.'],
 ['quake earthquake seismic magnitude tremor epicenter aftershock motion ground',
  'Multiple events occurred. Compare origin times and station measurements.',
  'One event was revised. Check whether catalog identifiers and update histories match.'],
 ['heat hot thermal fire wildfire smoke hotspot flames burning satellite anomaly',
  'A new fire or heat source appeared. Seek a second sensor and a dated local report.',
  'A persistent industrial source or an imaging artifact explains the signal. Compare earlier passes.'],
 ['scanner dispatch correction radio call transcript recording audio speech translation',
  'The speaker issued a correction. Compare the original audio and the later statement.',
  'The transcript or channel association is wrong. Ask a second listener to review the recording blind.'],
 ['weather storm wind rain water flood advisory swell hurricane tornado',
  'A weather change affected operations. Compare observations with the affected area and interval.',
  'A forecast was mistaken for an observed impact. Inspect the bulletin type and effective period.']
]
function inferAlternatives(record){
 const bag=s=>new Set(s.toLowerCase().match(/[a-z]+/g)||[])
 const a=bag(record.title+' '+record.layer+' '+record.note.slice(0,500))
 let result=null,best=0
 for(const [words,one,two] of alternatives){
 const b=bag(words),matches=[...a].filter(w=>b.has(w)),score=matches.length/Math.sqrt(a.size*b.size||1)
 if(score>best){best=score;result={matches,one,two}}
 }
 return result
}
if(typeof module!=='undefined')module.exports=inferAlternatives
// Two-class multinomial Naive Bayes with Laplace smoothing, trained on synthetic phrases.
// Ranks which candidate to examine first. Scores are not truth probabilities.
function rankHypotheses(record,related){
 const train=[
 ['independent confirmed observation original measurement verified sensor','new observation first report original recorded evidence','updated condition reopened open closed actual change'],
 ['copied delayed unconfirmed statement repeated repost disputed correction','syndicated source repeated report duplicate alert translated transcript','shared upstream repeated correction old notice delayed broadcast']
 ]
 const tokens=s=>s.toLowerCase().match(/[a-z]+/g)||[]
 const corpora=train.map(group=>tokens(group.join(' ')))
 const vocab=new Set(corpora.flat())
 const words=tokens(record.title+' '+record.note.slice(0,400)+' '+record.review+(related.shared?' shared duplicate evidence':'')+(related.count>1?' repeated source':'')).filter(w=>vocab.has(w))
 const scores=corpora.map(c=>words.reduce((sum,w)=>sum+Math.log((1+c.filter(v=>v===w).length)/(c.length+vocab.size)),0))
 const pair=inferAlternatives(record)||{one:'The report describes a new observation. Check the first-party record.',two:'A prior observation was repeated or delayed. Compare capture and publication times.'}
 let drafts=[pair.one,pair.two]
 if(scores[1]>scores[0])drafts.reverse()
 return {drafts,signals:[...new Set(words)],ranked:scores[0]!==scores[1]}
}
if(typeof module!=='undefined')module.exports.rank=rankHypotheses
