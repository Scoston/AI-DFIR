import {inspectSnapshot} from './checkpoint.mjs'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {gunzipSync} from 'node:zlib'
import {cycle} from './job.mjs'
const data=JSON.parse(readFileSync('snapshot.json'))
inspectSnapshot(data,Date.now())
const decode=x=>JSON.parse(gunzipSync(Buffer.from(x.archive,'base64')))
const restored=await cycle(data,data.state.now,{},()=>{throw Error('unexpected fetch')})
assert.deepEqual(decode(restored),decode(data))
assert.equal(restored.state.last,data.state.last)
assert.equal(restored.updated,0)
console.log('All checkpoint rows restored and compared')
