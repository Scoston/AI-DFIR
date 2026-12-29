import assert from 'node:assert/strict'
import {sources} from './sources.mjs'
const email='operator@example.org'
const rows=sources(Date.now(),{TRACE_SEC_CONTACT:email})
assert.equal(rows.filter(f=>f.headers?.['User-Agent']?.includes(email)).length,6)
for(const f of rows)if(JSON.stringify(f).includes(email))assert.equal(new URL(f.url).hostname,'data.sec.gov')
assert.throws(()=>sources(Date.now(),{TRACE_SEC_CONTACT:'a@b.org\nX:bad'}))
console.log('SEC contact restricted to EDGAR')
