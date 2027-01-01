'use strict'
;(()=>{
const palette={Event:'#60e7cf',Person:'#ffbf72',Organization:'#b298ff',Place:'#85c9ff',Account:'#f28ead',Origin:'#9caec2',Source:'#d1dae6',File:'#ffe66a',Asset:'#78d18e',Document:'#f1988f',Other:'#d1e1fa'}
let g,focus,route=null,scale=1,pool=new Map(),positions=new Map(),scope=[],registered=[],names=new Map()
const $n=k=>g.nodes.get(k),idx=k=>registered.indexOf(k)
const caption=n=>n.type+' · '+n.label+(n.entity?.alias?' ('+n.entity.alias+')':'')+' · '+n.k.slice(-6)
const options=(el,items,pref)=>{
 let list=document.createDocumentFragment()
 for(let [value,label] of items)list.append(new Option(label,value))
 el.replaceChildren(list)
 if(pref!=null&&items.some(a=>a[0]===pref))el.value=pref
}
const short=(s,n=18)=>s.length>n?s.slice(0,n-1)+'…':s
const eventButton=r=>'<button data-event="'+r.uid+'">'+esc(r.title)+' ↗</button>'
const nodeButton=k=>'<button data-focus="'+idx(k)+'">'+esc($n(k).label)+'</button>'
function filterNames(){
 const q=Net.norm($('findNode').value)
 const matches=registered.filter(k=>Net.norm(caption($n(k))+' '+k).includes(q))
 options($('focusNode'),[['',matches.length+' nodes · choose one'],...matches.map(k=>[k,caption($n(k))])],focus)
}
function rebuild(clear=false){
 if(clear)focus=null
 let oldA=$('pathStart').value,oldB=$('pathEnd').value
 const origins=[...new Map(shown.map(r=>[Net.norm(r.origin),r.origin])).entries()]
 options($('omit'),[['','Use all origins'],...origins],$('omit').value)
 g=Net.build(shown,{policy:$('policy').value,origins:$('showOrigins').checked,files:$('showFiles').checked,omit:$('omit').value,date:$('asOf').value,strict:$('bounded').checked,aliases:Studio.aliases(rows,rows.find(r=>r.project)?.project)})
 registered=[...g.nodes.keys()];scope=shown
 names=new Map()
 for(let [k,n] of g.nodes)if(n.entity)for(let v of [n.label,n.entity.alias].filter(Boolean)){
  let name=Net.norm(v);if(!names.has(name))names.set(name,new Set());names.get(name).add(k)
 }
 const choices=registered.map(k=>[k,caption($n(k))])
 let main=g.components[0]||[]
 if(clear||!g.nodes.has(focus))focus=g.nodes.has('e:'+selected?.uid)?'e:'+selected.uid:main[0]
 let a=registered.find(k=>$n(k).type==='Person')||focus,b=Net.walk(g,a).order.find(k=>$n(k).type==='Organization')||main.at(-1)
 options($('pathStart'),choices,g.nodes.has(oldA)?oldA:a)
 options($('pathEnd'),choices,g.nodes.has(oldB)?oldB:b)
 $('newLink').disabled=!shown.length;$('traceRoute').disabled=!registered.length
 $('netStats').textContent=registered.length+' nodes · '+g.edges.length+' links · '+g.components.length+' groups'
 $('netLegend').innerHTML=[...new Set([...g.nodes.values()].map(n=>n.type))].map(t=>'<span><i style="background:'+palette[t]+'"></i>'+t+'</span>').join('')
 filterNames();ledger();drawRoute(false);paint()
}
function linkCard(edge,k){
 const other=edge.a===k?edge.b:edge.a
 return '<div class=netcard><small>'+esc(edge.state)+' · '+stamp(edge.r)+' UTC</small><p>'+ (edge.a===k?esc(edge.verb)+' → ':'← '+esc(edge.verb)+' ')+nodeButton(other)+'</p><p>'+esc(edge.basis+' · '+(edge.locator||'No pinpoint citation')+' · '+(edge.start||'?')+' to '+(edge.end||'?'))+'</p>'+eventButton(edge.r)+'<p>Origin · '+esc(edge.r.origin)+'</p></div>'
}
function inspect(){
 if(!focus){$('inspectNode').textContent='No nodes in this view.';$('netEdges').replaceChildren();return}
 let n=$n(focus),adj=g.adj.get(focus),parts=Net.split(g,focus)
 const same=new Set([n.label,n.entity?.alias].filter(Boolean).flatMap(s=>[...(names.get(Net.norm(s))||[])]));same.delete(focus)
 $('inspectNode').innerHTML='<span class=tag style="color:'+palette[n.type]+'">'+n.type+'</span><h2>'+esc(n.label)+'</h2>'+
 (n.entity?.alias?'<p>Alias · '+esc(n.entity.alias)+'</p>':'')+
 (n.hash?'<code>'+esc(n.hash)+'</code>':'')+
 '<p>'+adj.size+' direct neighbors'+(parts>1?' · Removing this node splits its group into '+parts+' parts.':'')+'</p>'+
 (same.size?'<p style="color:#ffc57c">Name or alias overlap · separate IDs</p>'+[...same].map(nodeButton).join(' '):'')+
 (n.r?eventButton(n.r):'')+'<div class=row><button data-endpoint="pathStart">Set start</button><button data-endpoint="pathEnd">Set end</button></div>'
 const edges=[...adj.values()].flat()
 $('netEdges').innerHTML=edges.slice(0,100).map(e=>linkCard(e,focus)).join('')+(edges.length>100?'First 100 links shown. Narrow the event filters.':'')
}
function drawRoute(move=true){
 route=null
 const box=$('routeText');box.replaceChildren()
 if(!move)return
 let a=$('pathStart').value,b=$('pathEnd').value
 if(!a||!b)return
 route=Net.path(g,a,b,$('arrowOnly').checked)
 if(route===null)box.textContent='No route under these filters. Check excluded origins, directions and claim status.'
 else if(!route.length)box.textContent='Select different endpoints.'
 else{
  let origins=new Set(route.map(x=>Net.norm(x.edge.r.origin)))
  box.innerHTML='<p>'+Studio.interval(route.map(s=>s.edge))+'</p><p>'+route.length+' hops · '+origins.size+(origins.size===1?' origin label':' distinct origin labels')+'. Paths use the fewest links, regardless of evidentiary strength.</p>'+route.map(({edge:e,from},i)=>'<div class=netcard>'+(i+1)+'. '+nodeButton(e.a)+' '+esc(e.verb)+' → '+nodeButton(e.b)+(from!==e.a?' (traversed backward)':'')+' · '+esc(e.state)+' · '+eventButton(e.r)+'<br><small>'+esc(e.basis)+' · '+esc(e.locator||'No pinpoint citation')+' · '+esc(e.r.origin)+'</small></div>').join('')
 }
 focus=a;filterNames();paint()
}
const svg=$('networkSvg')
function paint(){
 inspect();positions.clear();scale=1
 if(!focus){svg.replaceChildren();$('netHint').textContent='Try resetting filters.';return}
 const {order,level}=Net.walk(g,focus)
 const pathSet=new Set(route?.flatMap(s=>[s.from,s.to])||[])
 if(!order.some(k=>pathSet.has(k)))pathSet.clear()
 const visible=[...new Set([focus,...pathSet,...order])].slice(0,42)
 let cols=new Map()
 for(let v of visible){let l=level.get(v);if(!cols.has(l))cols.set(l,[]);cols.get(l).push(v)}
 const width=220*cols.size,height=Math.max(360,108*Math.max(...[...cols.values()].map(a=>a.length)))
 const coords=new Map()
 for(let [i,arr] of cols)arr.forEach((v,j)=>coords.set(v,[110+i*220,height*(j+.5)/arr.length]))
 const anchor=new Set(route?.map(s=>s.edge)||[])
 let edges='',nodes='',counts=new Map()
 for(let e of g.edges){
  if(!coords.has(e.a)||!coords.has(e.b))continue
  let [x,y]=coords.get(e.a),[u,v]=coords.get(e.b),key=[e.a,e.b].sort().join('|'),num=counts.get(key)||0
  counts.set(key,num+1)
  const hi=anchor.has(e),color=hi?'#fff499':e.state==='Disputed'?'#ff8276':e.state==='Proposed'?'#ffbc74':'#59839d'
  const angle=Math.atan2(v-y,u-x),dx=Math.cos(angle),dy=Math.sin(angle)
  const ax=x+dx*23,ay=y+dy*23,bx=u-dx*28,by=v-dy*28
  let mx=(ax+bx)/2,my=(ay+by)/2,offset=num?24*num:0
  edges+='<path d="M'+ax+' '+ay+' Q'+(mx-dy*offset)+' '+(my+dx*offset)+' '+bx+' '+by+'" fill="none" stroke="'+color+'" stroke-width="'+(hi?3:1.7)+'" '+(e.state==='Proposed'?'stroke-dasharray="5 4"':'')+' marker-end="url(#arr)"><title>'+esc(e.verb+' · '+e.state)+'</title></path>'
  if(visible.length<18||hi)edges+='<text x="'+(mx-dy*offset/2)+'" y="'+(my+dx*offset/2-5)+'" fill="'+(hi?'#fff499':'#bed0df')+'" font-size="12" stroke="#0c1825" stroke-width="4" paint-order="stroke">'+esc(short(e.verb,16))+'</text>'
 }
 const glyph={Event:'E',Person:'P',Organization:'O',Document:'D',Place:'L',Asset:'A',Source:'S',Origin:'R',File:'F',Account:'@',Other:'+'}
 for(let [k,[x,y]] of coords){
  let n=$n(k),c=palette[n.type],hi=k===focus||pathSet.has(k),label=short(n.label,22)
  positions.set(k,[x,y])
  nodes+='<g transform="translate('+x+','+y+')" tabindex="0" role="button" aria-label="'+esc(caption(n))+'" data-focus="'+idx(k)+'"><title>'+esc(caption(n))+'</title>'+
  (hi?'<circle r="27" stroke="'+(pathSet.has(k)?'#fff499':c)+'" fill="none" stroke-width="2"/>':'')+
  '<rect x="-21" y="-21" width="42" height="42" rx="'+(n.type==='Person'?21:n.type==='Event'?8:14)+'" fill="#142a3b" stroke="'+c+'" stroke-width="2"/>'+
  '<text y="6" fill="'+c+'" font-size="18" font-weight="700">'+glyph[n.type]+'</text><text y="45" fill="#f1f6fa" font-size="14" stroke="#0c1825" stroke-width="5" paint-order="stroke">'+esc(label)+'</text></g>'
 }
 svg.setAttribute('viewBox','0 0 '+width+' '+height)
 svg.innerHTML='<defs><marker id=arr markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#9cbed4"/></marker></defs><g text-anchor="middle">'+edges+nodes+'</g>'
 $('netHint').textContent='Showing '+visible.length+' of '+order.length+' nodes in this group. Select a node to recenter. Dashed amber = proposed. Red = disputed. Yellow = selected path.'
 zoom(1)
}
function zoom(factor){
 scale=Math.max(.3,Math.min(4,scale*factor))
 const view=svg.viewBox.baseVal,board=$('networkBoard')
 let unit=Math.min(board.clientWidth/view.width,board.clientHeight/view.height)
 unit=Math.max(.72,unit)*scale
 svg.style.width=view.width*unit+'px';svg.style.height=view.height*unit+'px'
 board.scrollLeft=0;board.scrollTop=Math.max(0,(board.scrollHeight-board.clientHeight)/2)
}
function ledger(){
 let list=shown.flatMap(r=>r.links.map(x=>({r,x})))
 $('claimSummary').textContent='Review relationships · '+list.length+' claims in filtered events, including inactive links'
 const title=e=>e.type==='Event'?rows.find(r=>r.uid===e.id)?.title:caption({...e,k:Net.key(e)})
 $('claimsTable').innerHTML=list.map(({r,x})=>'<div class=netcard>'+esc(title(x.from)+' — '+x.verb+' → '+title(x.to))+' · '+eventButton(r)+'<p>'+esc(x.basis)+'</p><select aria-label="Relationship status" data-claim="'+x.id+'">'+Net.states.map(s=>'<option '+(s===x.state?'selected':'')+'>'+s+'</option>').join('')+'</select></div>').join('')||'Use + Relationship to begin.'
}
$('claimsTable').onchange=e=>{
 let id=e.target.dataset.claim
 for(let r of shown){let x=r.links.find(z=>z.id===id);if(!x)continue
 let prev=x.state;x.state=e.target.value;record('Link '+id+' · '+prev+' → '+x.state+' · '+r.title);dirty=true;revision++;rebuild();break}
}
$('graph').addEventListener('click',e=>{
 let b=e.target.closest('[data-focus],[data-event],[data-endpoint]');if(!b)return
 if(b.dataset.event){switchPanel('map');choose(shown.find(r=>r.uid===b.dataset.event))}
 else if(b.dataset.endpoint){$(b.dataset.endpoint).value=focus;drawRoute(false);paint()}
 else {focus=registered[+b.dataset.focus];$('findNode').value='';filterNames();paint()}
})
svg.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();e.target.dispatchEvent(new MouseEvent('click',{bubbles:true}))}}
$('focusNode').onchange=e=>{if(e.target.value){focus=e.target.value;drawRoute(false);paint()}}
$('findNode').oninput=filterNames
$('traceRoute').onclick=()=>drawRoute()
for(const id of ['pathStart','pathEnd','arrowOnly'])$(id).onchange=()=>{drawRoute(false);paint()}
for(const id of ['showOrigins','showFiles','policy','omit','asOf','bounded'])$(id).onchange=()=>{let traced=route!==null,a=$('pathStart').value,b=$('pathEnd').value;rebuild();if(traced){
 if(g.nodes.has(a)&&g.nodes.has(b))drawRoute()
 else $('routeText').textContent='A previous endpoint is absent under this filter. Select new endpoints to run a new search.'
 }}
$('lessScale').onclick=()=>zoom(.8);$('moreScale').onclick=()=>zoom(1.25)
$('fitNet').onclick=()=>{svg.style.width='100%';svg.style.height='100%'}
window.clearNetwork=()=>{$('asOf').value='';$('bounded').checked=false;focus=null;scope=[];route=null;$('findNode').value='';$('policy').value='working';$('omit').replaceChildren();$('showOrigins').checked=$('showFiles').checked=true;$('arrowOnly').checked=false;for(const id of ['pathStart','pathEnd','inspectNode','netEdges','routeText','networkSvg','claimsTable','nodes','focusNode'])$(id).replaceChildren()}
$('restoreNet').onclick=()=>{clearNetwork();showNetwork()}
window.showNetwork=()=>rebuild(scope!==shown)
const form=$('linkForm')
$('newLink').onclick=()=>{
 form.reset();$('linkWarning').textContent=''
 pool=new Map()
 for(let r of shown){
  pool.set('e:'+r.uid,{type:'Event',id:r.uid,label:r.title})
  for(let x of r.links)for(let n of [x.from,x.to])if(n.type!=='Event')pool.set(Net.key(n),n)
 }
 options($('anchorEvent'),shown.map(r=>[r.uid,r.title+' · '+stamp(r)]),selected?.uid)
 $('endpoints').replaceChildren()
 for(const id of ['from','to']){
  let el=document.createElement('fieldset');el.style.minWidth='0'
  el.innerHTML='<legend>'+id.toUpperCase()+'</legend><select aria-label="'+id+' node" id="'+id+'Node"></select><div id="'+id+'Fields"><label>Type<select id="'+id+'Type">'+Net.types.map(t=>'<option>'+t+'</option>').join('')+'</select></label><label>Display name<input id="'+id+'Label" maxlength=100></label><label>Alias or distinguishing detail<input id="'+id+'Alias" maxlength=120></label></div>'
  $('endpoints').append(el)
  const selector=$(id+'Node')
  options(selector,[['','Create a separate entity'],...[...pool].map(([k,v])=>[k,caption({...v,k})])],id==='from'?'':'e:'+selected?.uid)
  selector.onchange=()=>{$(id+'Fields').hidden=!!selector.value;$(id+'Label').required=!selector.value}
  selector.onchange()
 }
 $('linkWarning').textContent='Reuse an existing ID only when the evidence supports it. Matching names stay separate.'
 $('linkEditor').showModal()
}
$('cancelLink').onclick=()=>$('linkEditor').close()
form.onsubmit=e=>{
 e.preventDefault()
 try{
 let r=shown.find(r=>r.uid===$('anchorEvent').value)
 function endpoint(id){
  let choice=$(id+'Node').value
  return choice?pool.get(choice):{type:$(id+'Type').value,label:$(id+'Label').value,alias:$(id+'Alias').value,id:crypto.randomUUID()}
 }
 let x=Net.claim({id:crypto.randomUUID(),from:endpoint('from'),to:endpoint('to'),locator:$('newLocator').value,start:$('newStart').value,end:$('newEnd').value,verb:$('verb').value,basis:$('basis').value,state:$('confidence').value})
 if(r.links.length>=100)throw Error('100 relationships per record maximum.')
 Net.validate(rows.map(a=>a===r?{...a,links:[...a.links,x]}:a))
 r.links.push(x);record('Added '+x.state+' relationship '+x.id+' · '+r.title);dirty=true;revision++
 $('linkEditor').close();$('omit').value='';$('policy').value='all';$('findNode').value='';focus=Net.key(x.from);rebuild()
 }catch(err){$('linkWarning').textContent=err.message}
}
$('pathFile').onclick=()=>{
 if(!route?.length)return alert('Find a path first.')
 saveJSON('TraceField-path.json',{asOf:$('asOf').value,bounded:$('bounded').checked,policy:$('policy').value,omit:$('omit').value,files:$('showFiles').checked,sources:$('showOrigins').checked,directed:$('arrowOnly').checked,scope:shown.map(r=>r.uid),merges:rows.find(r=>r.project)?.project.merges||[],steps:route.map(({from,to,edge:e})=>({from,to,a:e.a,b:e.b,verb:e.verb,state:e.state,start:e.start,end:e.end,claim:e.id,evidence:e.r.uid,origin:e.r.origin,locator:e.locator,basis:e.basis}))})
}
$('networkExport').onclick=()=>{
 const xml=s=>esc(String(s).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,''))
 const fields=['label','type','alias','relation','state','source','time','evidence','basis','identity','claimId','reportedBy','start','end','locator']
 const data=(key,v)=>'<data key="'+key+'">'+xml(v)+'</data>'
 let ids=new Map(registered.map((v,i)=>[v,'n'+i]))
 let s='<?xml version="1.0" encoding="UTF-8"?><graphml xmlns="http://graphml.graphdrawing.org/xmlns">'+fields.map(f=>'<key id="'+f+'" for="all" attr.name="'+f+'" attr.type="string"/>').join('')+'<graph edgedefault="directed">'
 for(let [k,n] of g.nodes)s+='<node id="'+ids.get(k)+'">'+data('label',n.label)+data('type',n.type)+data('identity',k)+data('alias',n.entity?.alias||'')+'</node>'
 for(let e of g.edges)s+='<edge source="'+ids.get(e.a)+'" target="'+ids.get(e.b)+'">'+data('relation',e.verb)+data('state',e.state)+data('time',e.r.time)+data('evidence',e.r.uid)+data('source',e.r.origin)+data('basis',e.basis)+data('claimId',e.id||'')+data('reportedBy',e.r.source)+data('start',e.start||'')+data('end',e.end||'')+data('locator',e.locator||'')+'</edge>'
 downloadBlob(new Blob([s+'</graph></graphml>'],{type:'application/graphml+xml'}),'TraceField.graphml')
}
})()
