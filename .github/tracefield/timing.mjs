// SPDX-License-Identifier: Apache-2.0
const minute=60000
export function timing(m,last,now){
 if(!m?.first||!last)return m
 const age=Math.max(0,now-last),liveGapMinutes=Math.floor(age/minute)
 const previous=m.completedMax??m.maxGapMinutes??0
 const gaps=m.completedOverHour??m.missedHours??0
 // UTC quarter-hour schedule from minute 07. Only count slots after first observation.
 const slot=t=>Math.floor((t-7*minute)/(15*minute))
 return {...m,completedMax:previous,completedOverHour:gaps,liveGapMinutes,
 maxGapMinutes:Math.max(previous,Math.ceil(age/minute)),
 missedHours:gaps+Number(age>60*minute),expectedSlots:Math.max(0,slot(now)-slot(m.first)),
 actualAfterFirst:Math.max(0,m.checks-1),observedDays:Math.max(0,now-m.first)/86400000}
}
export function usable(state,f){
 return state.heartbeat==='current'&&state.mirror!=='delayed'&&f.state==='ok'&&Number.isSafeInteger(f.ok)&&f.ok>0&&f.ok<=state.now&&Number.isSafeInteger(f.due)&&f.due>=f.ok&&state.now<=f.due+120000
}
