'use strict'
// Offline detached receipt. Pin the public key and journal anchor outside the workspace.
const fs=require('node:fs'),c=require('node:crypto'),{verify}=require('./verify20.cjs')
function receipt(journal,anchor){
 const revisions=verify(journal,anchor)
 return Buffer.from(JSON.stringify({purpose:'TraceField/3/journal',anchor,revisions}))
}
function seal(journal,anchor,key){
 if(key.asymmetricKeyType!=='ed25519')throw Error('Use an Ed25519 key')
 return c.sign(null,receipt(journal,anchor),key).toString('base64')
}
function check(journal,anchor,key,sig){
 if(key.asymmetricKeyType!=='ed25519'||!c.verify(null,receipt(journal,anchor),key,Buffer.from(sig,'base64')))throw Error('Receipt mismatch')
 return true
}
if(require.main===module){
 const [mode,file,anchor,pem,out]=process.argv.slice(2),journal=JSON.parse(fs.readFileSync(file)),k=fs.readFileSync(pem)
 if(mode==='seal')fs.writeFileSync(out,seal(journal,anchor,c.createPrivateKey(k)),{flag:'wx',mode:0o600})
 else if(mode==='check')console.log(check(journal,anchor,c.createPublicKey(k),fs.readFileSync(out,'utf8')))
 else throw Error('Use seal or check')
}
module.exports={seal,check}
