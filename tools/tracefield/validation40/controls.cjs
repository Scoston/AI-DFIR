// Authored challenge cases, separate from external aligned text
const {classify}=require('../dist/review40'),fs=require('node:fs')
const cases={
 en:['The port is open','The port has reopened','The port is closed','The port is shut','Is the port open?','The port is not closed','The port might open','The port was closed'],
 ru:['Порт открыт','Порт возобновил работу','Порт закрыт','Движение прекращено','Порт открыт?','Порт не закрыт','Порт может открыться','Порт был закрыт'],
 zh:['港口开放','港口恢复通行','港口关闭','港口暂停运营','港口开放吗？','港口没有关闭','港口可能开放','港口曾经关闭'],
 de:['Der Hafen ist geöffnet','Der Hafen ist wieder offen','Der Hafen ist geschlossen','Der Hafen ist außer Betrieb','Ist der Hafen geöffnet?','Der Hafen ist nicht geschlossen','Der Hafen könnte öffnen','Der Hafen war geschlossen'],
 fr:['Le port est ouvert','Le port a rouvert','Le port est fermé','Le port est hors service','Le port est ouvert ?','Le port n’est pas fermé','Le port pourrait ouvrir','Le port était fermé'],
 es:['El puerto está abierto','El puerto ha reabierto','El puerto está cerrado','El puerto está fuera de servicio','¿Está abierto el puerto?','El puerto no está cerrado','El puerto podría abrir','El puerto estaba cerrado'],
 ar:['الميناء مفتوح','الميناء يعمل الآن','الميناء مغلق','الميناء خارج الخدمة','هل الميناء مفتوح؟','الميناء غير مغلق','قد يفتح الميناء','كان الميناء مغلقا']}
const rows=Object.entries(cases).flatMap(([lang,list])=>list.map((text,i)=>({lang,text,expected:i<2?'open':i<4?'closed':'uncertain',actual:classify(text).label})))
console.log(rows.filter(x=>x.expected!==x.actual).map(x=>x.text+'='+x.actual))
fs.writeFileSync(process.argv[2],JSON.stringify(rows,null,1)+'\n')

require('node:assert/strict').equal(rows.filter(x=>x.expected!==x.actual).length,0)
