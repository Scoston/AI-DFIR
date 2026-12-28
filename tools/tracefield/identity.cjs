const {jwtVerify,createRemoteJWKSet}=require('jose')
module.exports=function enterprise({issuer,audience,jwks},resolver){
 if(!issuer?.startsWith('https://')||!audience||!jwks?.startsWith('https://'))throw Error('Set HTTPS issuer, JWKS endpoint and API audience')
 const keys=resolver||createRemoteJWKSet(new URL(jwks))
 return async header=>{
 if(!header?.startsWith('Bearer '))return null
 try{
 const {payload:p}=await jwtVerify(header.slice(7),keys,{issuer,audience,algorithms:['RS256'],requiredClaims:['iat','sub','exp'],maxTokenAge:'1h'})
 if(typeof p.sub!=='string'||!p.sub||!Number.isSafeInteger(p.trace_case)||p.trace_case<1||p.trace_case>2147483647||!['editor','reader','auditor'].includes(p.trace_role))return null
 return {name:p.sub,role:p.trace_role,caseId:p.trace_case}
 }catch{return null}
 }
}
