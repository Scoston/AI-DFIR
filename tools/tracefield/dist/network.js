'use strict'
const Net=(()=>{
 const S=typeof module!=='undefined'?require('./studio.js'):Studio
 const types=['Person','Organization','Place','Asset','Account','Document','Other']
 const states=['Proposed','Supported','Disputed','Withdrawn']
 const id=v=>typeof v==='string'&&/^[a-zA-Z0-9_-]{1,80}$/.test(v)
 function str(s,n,optional=false){
  if(typeof s!=='string'||s.length>n||(!optional&&!s.trim())||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(s))throw Error('Invalid graph field or length.')
  return s.trim()
 }
 function endpoint(e){
  if(!e||!id(e.id))throw Error('Invalid entity identifier.')
  if(e.type==='Event')return {id:e.id,type:e.type}
  if(!types.includes(e.type))throw Error('Invalid entity type.')
  return {id:e.id,type:e.type,label:str(e.label,100),alias:str(e.alias??'',120,true)}
 }
 function claim(x){
  if(!id(x.id)||!states.includes(x.state))throw Error('Invalid link ID or status.')
  const from=endpoint(x.from),to=endpoint(x.to)
  if(from.id===to.id&&from.type===to.type)throw Error('Select two different nodes.')
  return {...S.detail(x),id:x.id,from,to,verb:str(x.verb,60),basis:str(x.basis,500),state:x.state}
 }
 function normalize(r){
  if(r.links!=null&&(!Array.isArray(r.links)||r.links.length>100))throw Error('Maximum 100 relationships per event.')
  if(r.uid!=null&&!id(r.uid))throw Error('Invalid event ID.')
  return {...(r.project?{project:r.project}:{}),uid:r.uid||crypto.randomUUID(),links:(r.links||[]).map(claim)}
 }
 function validate(rows){
  let ids=new Set(),links=new Set(),identities=new Map()
  for(const r of rows){
   if(ids.has(r.uid))throw Error('Duplicate event ID. Use Import to replace, or remove repeat records.')
   ids.add(r.uid)
   for(const e of r.links){
    if(links.has(e.id)||links.size>=10000)throw Error('Duplicate relationship or more than 10,000 links.')
    links.add(e.id)
    for(const n of [e.from,e.to])if(n.type!=='Event'){
     const signature=JSON.stringify([n.type,n.label,n.alias])
     if(identities.has(n.id)&&identities.get(n.id)!==signature)throw Error('Entity ID conflict. Check names and aliases.')
     identities.set(n.id,signature)
    }
   }
  }
  for(const r of rows)for(const e of r.links)for(const n of [e.from,e.to])if(n.type==='Event'&&!ids.has(n.id))throw Error('Relationship refers to an event outside the case.')
  const projects=rows.filter(r=>r.project)
  if(projects.length>1)throw Error('Import managed cases separately.')
  if(projects.length)projects[0].project=S.settings(projects[0].project,rows)
  return rows
 }
 const norm=v=>v.normalize('NFKC').toLowerCase().trim().replace(/\s+/g,' ')
 const key=n=>(n.type==='Event'?'e:':'n:')+n.id
 function build(rows,{origins=true,files=true,policy='working',omit='',date='',strict=false,aliases=S.aliases(rows,rows.find(r=>r.project)?.project)}={}){
  const nodes=new Map(),edges=[],adj=new Map()
  const add=(k,type,label,extra={})=>{if(!nodes.has(k)){nodes.set(k,{k,type,label,...extra});adj.set(k,new Map())}return k}
  const join=(a,b,verb,r,state,basis,id)=>{
   let edge={a,b,verb,r,state,basis,id}
   edges.push(edge)
   for(let [v,w] of [[a,b],[b,a]]){
    let m=adj.get(v)
    if(!m.has(w))m.set(w,[])
    m.get(w).push(edge)
   }
  }
  const visible=rows.filter(r=>!omit||norm(r.origin)!==omit)
  for(const r of visible)add('e:'+r.uid,'Event',r.title,{r})
  for(const r of visible){
   let ev='e:'+r.uid
   if(origins){
    const o=add('o:'+norm(r.origin),'Origin',r.origin)
    let s=o
    if(norm(r.source)!==norm(r.origin)){s=add('s:'+norm(r.source),'Source',r.source);join(o,s,'cited by',r,'Recorded','Reported origin label')}
    join(norm(r.source)===norm(r.origin)?o:s,ev,'reports',r,'Recorded','Case source label')
   }
   if(files)for(const f of r.media)if(/^[a-f0-9]{64}$/i.test(f.sha256))join(ev,add('h:'+f.sha256.toLowerCase(),'File',f.name||'File',{hash:f.sha256}),'contains',r,'Recorded',f.sha256)
   for(const x of r.links){
    if(!S.active(x,date,strict))continue
    if(x.state==='Withdrawn'||(policy==='supported'&&x.state!=='Supported')||(policy==='working'&&x.state==='Disputed'))continue
    const pair=[x.from,x.to].map(n=>n.type==='Event'?n:aliases.get(n.id)||n)
    if(key(pair[0])===key(pair[1]))continue
    if(pair.some(n=>n.type==='Event'&&!nodes.has(key(n))))continue
    for(const n of pair)if(n.type!=='Event')add(key(n),n.type,n.label,{entity:n})
    join(key(pair[0]),key(pair[1]),x.verb,r,x.state,x.basis,x.id)
    Object.assign(edges.at(-1),S.detail(x))
   }
  }
  const components=[],seen=new Set()
  for(const k of nodes.keys())if(!seen.has(k)){
   let q=[k];seen.add(k)
   for(let v of q)for(let w of adj.get(v).keys())if(!seen.has(w)){seen.add(w);q.push(w)}
   components.push(q)
  }
  components.sort((a,b)=>b.length-a.length)
  return {nodes,edges,adj,components}
 }
 function walk(g,root,directed=false){
  const parent=new Map(),level=new Map(),order=[]
  if(g.nodes.has(root)){order.push(root);level.set(root,0)}
  for(const v of order)for(const [w,es] of g.adj.get(v)){
   if(level.has(w))continue
   const edge=es.find(e=>!directed||e.a===v)
   if(!edge)continue
   level.set(w,level.get(v)+1);parent.set(w,{v,edge});order.push(w)
  }
  return {order,level,parent}
 }
 function path(g,a,b,directed=false){
  const {parent,level}=walk(g,a,directed)
  if(!level.has(b))return null
  let steps=[]
  while(b!==a){const {v,edge}=parent.get(b);steps.push({from:v,to:b,edge});b=v}
  return steps.reverse()
 }
 // Count the components remaining within this node's group when it is removed.
 function split(g,k){
  let pending=new Set(g.adj.get(k).keys()),visited=new Set([k]),count=0
  while(pending.size){
   let start=pending.values().next().value,q=[start];visited.add(start);count++
   for(const v of q){pending.delete(v);for(const w of g.adj.get(v).keys())if(!visited.has(w)){visited.add(w);q.push(w)}}
  }
  return count
 }
 function demo(rows){
  const [a,b,c]=rows
  const entity=(type,label,alias='')=>({type,label,alias,id:crypto.randomUUID()})
  const person=entity('Person','Mira Vale','M. Vale'),org=entity('Organization','Blue Quay Transit'),other=entity('Person','Mira Vale','Weather observer'),port=entity('Place','Quay 7'),asset=entity('Asset','Ferry 12'),agency=entity('Organization','Bay Weather Office'),doc=entity('Document','Bulletin 14')
  const ref=r=>({type:'Event',id:r.uid})
  function link(r,from,verb,to,basis,state='Supported'){r.links.push({id:crypto.randomUUID(),from,verb,to,basis:'Fictional exercise · '+basis,state})}
  link(a,person,'signed',doc,'The signature block lists M. Vale. Identity requires confirmation.','Proposed')
  link(a,doc,'announces',ref(a),'Bulletin 14 states that Quay 7 is closed.')
  link(a,ref(a),'affects',port,'Closure applies to Quay 7.')
  link(c,org,'operates',asset,'Service notice names the operator and ferry.')
  link(c,asset,'affected by',ref(c),'Notice lists Ferry 12.')
  link(c,ref(c),'cites',doc,'The service desk quotes Bulletin 14.')
  link(b,other,'works for',agency,'Observer roster. The name alone does not identify the signer.')
  link(b,agency,'issued',ref(b),'Advisory names the weather office.')
  link(b,ref(b),'covers',port,'Area of the swell advisory.')
  link(b,ref(b),'caused',ref(a),'No cause stated in the closure bulletin.','Disputed')
  a.note='Bulletin 14 announces a harbor closure at Quay 7 on June 14 and 15. Signed M. Vale.'
  b.note='Bay Weather Office issued a swell advisory covering Quay 7. Observer roster lists Mira Vale.'
  c.note='Blue Quay Transit operates Ferry 12. The June 14 ferry suspension notice cites Bulletin 14.'
  Object.assign(a.links[2],{start:'2026-06-14',end:'2026-06-15',locator:'Bulletin 14 · page 1, paragraph 2'})
  Object.assign(c.links[1],{start:'2026-06-14',end:'2026-06-14',locator:'Ferry notice · page 1'})
  Object.assign(c.links[0],{start:'2026-01-01',end:'2026-12-31',locator:'Fleet register · row 12'})
  return rows
 }
 return {types,states,normalize,validate,claim,build,path,walk,split,norm,key,demo}
})()
if(typeof module!=='undefined')module.exports=Net
