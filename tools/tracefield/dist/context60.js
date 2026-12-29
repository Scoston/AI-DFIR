// SPDX-License-Identifier: Apache-2.0
function alternatives(d){
 const prompts=[]
 if(new Set(d.reports.map(r=>r.origin?.trim().toLowerCase())).size<d.reports.length)
  prompts.push('One observer may account for several reports. Trace each acquisition back to its first source.')
 if(d.reports.some(r=>r.stance==='challenges'))
  prompts.push('Conditions may have changed between observations. Compare original times and seek a later independent observation.')
 if(d.reports.some(r=>r.location))
  prompts.push('Nearby locations may have been confused. Check whether the uncertainty areas include another plausible site.')
 if(d.reports.some(r=>r.language!=='en'))
  prompts.push('A translated qualifier may change the claim. Request an independent reading of the original.')
 if(!prompts.length)prompts.push('The reports may describe a narrow exception. Check another time window and a separate source.')
 return prompts
}
function validArea(l){
 return !!l&&Number.isFinite(l.lat)&&Math.abs(l.lat)<=90&&Number.isFinite(l.lon)&&Math.abs(l.lon)<=180&&Number.isFinite(l.radiusKm)&&l.radiusKm>0&&l.radiusKm<=20015
}
function plotAreas(canvas,reports){
 const c=canvas.getContext('2d'),w=canvas.width,h=canvas.height
 c.clearRect(0,0,w,h)
 c.strokeStyle='#446175'
 for(let x=0;x<=w;x+=w/12){c.beginPath();c.moveTo(x,0);c.lineTo(x,h);c.stroke()}
 for(let y=0;y<=h;y+=h/6){c.beginPath();c.moveTo(0,y);c.lineTo(w,y);c.stroke()}
 c.fillStyle='#e6f2f7';c.font='16px sans-serif'
 c.fillText('90° N',5,18);c.fillText('0°',w/2+5,h/2-5);c.fillText('180° E',w-62,h-5)
 const rad=Math.PI/180
 reports.forEach(({location:l},i)=>{
  if(!validArea(l))return
  const a=l.lat*rad,r=l.radiusKm/6371
  c.strokeStyle=c.fillStyle=['#82e5d2','#ffb679','#b0bfff'][i%3]
  c.beginPath();let prev
  for(let j=0;j<=360;j++){
   const b=j*rad,p=Math.asin(Math.min(1,Math.max(-1,Math.sin(a)*Math.cos(r)+Math.cos(a)*Math.sin(r)*Math.cos(b))))
   const delta=Math.atan2(Math.sin(b)*Math.sin(r)*Math.cos(a),Math.cos(r)-Math.sin(a)*Math.sin(p))
   const x=((l.lon+delta/rad+540)%360)*w/360,y=(90-p/rad)*h/180
   if(j===0||Math.abs(x-prev)>w/2)c.moveTo(x,y);else c.lineTo(x,y)
   prev=x
  }
  c.stroke()
  const x=(l.lon+180)*w/360,y=(90-l.lat)*h/180
  c.fillRect(x-2,y-2,4,4);c.fillText(String(i+1),Math.min(w-40,x+5),Math.max(16,y-4))
 })
}
if(typeof module!=='undefined')module.exports={alternatives,validArea,plotAreas}
