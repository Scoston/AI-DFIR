'use strict'
// Run one collector per provider with bounded retries and private health files.
const fs=require('node:fs'),path=require('node:path'),{spawn}=require('node:child_process')
function schedule(c){
 if(!['Telegram','TikTok','Instagram','Facebook','Bluesky','Mastodon','X'].includes(c.provider)||!c.query?.trim()||!Number.isInteger(c.seconds)||c.seconds<90||c.seconds>86400)throw Error('Check provider, query and interval in seconds.')
 if(['TikTok','X'].includes(c.provider)&&c.approved!==true)throw Error('Check query cost, provider terms and quota before enabling polling.')
 return ['Telegram','TikTok','Instagram','Facebook'].includes(c.provider)?'channels.cjs':'collector.cjs'
}
function save(f,data){
 fs.writeFileSync(f+'.tmp',JSON.stringify(data)+'\n',{mode:0o600,flush:true})
 fs.renameSync(f+'.tmp',f)
}
async function monitor(c,dir){
 const script=schedule(c),name=c.provider
 const status=path.join(dir,name+'.health.json')
 const previous=fs.existsSync(status)?JSON.parse(fs.readFileSync(status)):null
 let last=previous?.lastSuccess||null,errors=0
 for(;;){
  const day=new Date().toISOString().slice(0,10)
  const log=path.join(dir,name+'-'+day+'.jsonl')
  const child=spawn(process.execPath,[path.join(__dirname,script),name,c.query,log,'0',c.keyword||''],{
   env:{PATH:process.env.PATH,TRACE_GRAPH_VERSION:process.env.TRACE_GRAPH_VERSION,TRACE_TERM:c.keyword||'',['TRACE_'+name.toUpperCase()+'_TOKEN']:process.env['TRACE_'+name.toUpperCase()+'_TOKEN'],TRACE_CURSOR:path.join(dir,name+'.cursor')},stdio:['ignore','pipe','ignore']})
  let output=''
  child.stdout.on('data',b=>{output+=b})
  const rc=await new Promise(resolve=>{child.on('error',()=>resolve(1));child.on('close',resolve)})
  const now=Date.now()
  let result
  try{if(rc===0)result=JSON.parse(output)}catch{}
  const gap=last?Math.round((now-Date.parse(last))/1000):null
  if(result){last=new Date(now).toISOString();errors=0}else errors++
  const delay=Math.min(86400,c.seconds*2**Math.min(errors,6))
  const state={provider:name,checked:new Date(now).toISOString(),lastSuccess:last,errors,delay,possibleGap:gap!==null&&gap>c.seconds*2,added:result?.added,hits:result?.hits,head:result?.head}
  save(status,state)
  console.log(JSON.stringify(state))
  if(errors>=5)throw Error('Collector paused after five failures. Review provider permissions, quota and file size.')
  await new Promise(done=>setTimeout(done,delay*1000))
 }
}
if(require.main===module){
 const [config,dir]=process.argv.slice(2)
 const c=JSON.parse(fs.readFileSync(config,'utf8'))
 fs.mkdirSync(dir,{recursive:true,mode:0o700})
 monitor(c,dir).catch(e=>{console.error(e.message);process.exitCode=1})
}
module.exports=schedule
