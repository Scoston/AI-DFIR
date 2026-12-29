// SPDX-License-Identifier: Apache-2.0
// Post-publication stress test. Does not write to the archived study.
'use strict'
const assert = require('node:assert/strict')
const {fixture, now, cal} = require('./study30/fixtures.cjs')
const {assess} = require('./frozen30/science')
const output = []
for (const prevalence of [0, 10, 50, 100]) {
  for (const hidden of [0, 50, 100]) {
    for (const affirmed of [0, 50, 100]) {
      for (const delay of [0, 60, 61]) {
        let unsupported = 0, supported = 0
        for (let i = 0; i < 1000; i++) {
          const {rows, f} = fixture(i)
          const duplicate = i < prevalence * 10
          // Balanced blocks of four cross visibility and erroneous affirmation.
          if (duplicate && (i % 2) * 50 >= hidden) {
            for (const row of rows) row.originalId = 'shared-' + i
          }
          if (duplicate && (Math.floor(i / 2) % 2) * 50 >= affirmed) {
            rows[1].independence = ''
          }
          f.deadline = new Date(now + 3600000).toISOString().slice(0,16)
          const decision = assess(rows, f, cal, 'synthetic', 'fixture', now + delay * 60000).result.decision
          if (decision === 'Leans yes') {
            if (duplicate) unsupported++
            else supported++
          } else assert.equal(decision, 'Abstain')
        }
        assert.equal(unsupported, delay ? 0 : prevalence * 10 * hidden * affirmed / 10000)
        assert.equal(supported, delay ? 0 : 1000 - prevalence * 10)
        output.push({prevalence, hidden, affirmed, delay, unsupported, supported})
      }
    }
  }
}
console.log(Object.keys(output[0]).join(','))
for (const row of output) console.log(Object.values(row).join(','))
