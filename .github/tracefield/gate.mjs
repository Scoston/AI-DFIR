import {inspectSnapshot} from './checkpoint.mjs'
// SPDX-License-Identifier: Apache-2.0
// A five-minute scheduler opportunity is not a new observation. Do not poll or write
// again if a fresh checkpoint exists. Manual dispatch and operator reruns are exempt.
import {readFileSync,appendFileSync} from 'node:fs'
import {pathToFileURL} from 'node:url'
export function collectionDue(last,now,event,attempt){
 if(!Number.isSafeInteger(last)||last<=0||last>now+300000)throw Error('Invalid checkpoint timestamp')
 return event!=='schedule'||Number(attempt)>1||now-last>=13*60000
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
 const data=JSON.parse(readFileSync('previous.json','utf8'))
 inspectSnapshot(data,Date.now())
 const due=collectionDue(data.state.last,Date.now(),process.env.TF_EVENT,process.env.TF_ATTEMPT)
 appendFileSync(process.env.GITHUB_OUTPUT,'due='+due+'\n')
 console.log(due?'Collection due':'Recent checkpoint; no collection or publication needed')
}
