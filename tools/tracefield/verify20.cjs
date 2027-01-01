'use strict'
const crypto=require('node:crypto'),fs=require('node:fs')
const digest=data=>crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex')
function verify({history},anchor){
 if(!Array.isArray(history)||!history.length||!anchor)throw Error('Nonempty journal and independently retained final digest required.')
 let previous=null
 for(const item of history){
  const {digest:stored,...data}=item
  if(data.previous!==previous||stored!==digest(data))throw Error('Journal mismatch.')
  previous=stored
 }
 if(previous!==anchor)throw Error('Anchor mismatch.')
 return history.length
}
if(require.main===module)console.log(verify(JSON.parse(fs.readFileSync(process.argv[2],'utf8')),process.argv[3]),'revisions verified')
module.exports={verify,digest}
