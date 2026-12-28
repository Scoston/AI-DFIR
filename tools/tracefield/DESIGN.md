# TraceField 0.6 | Investigation review design

## Reproduce the temporal test

Use the fictional harbor case. In Link analysis run the default shortest path, then set June 14 and June 15, 2026 in turn. The four steps between the proposed signer and the operator depend on one recorded origin. The suspension of Ferry 12 applies on June 14 only. Its removal on June 15 breaks this route. Other steps lack complete dates, so even the June 14 match is provisional. In Case desk → Networks, requiring both bounds leaves two supported claims active on both dates. One ends and five have incomplete bounds. An expired notice alone cannot establish that service resumed.

## Design decisions

1. **Effective time.** Each claim can have inclusive calendar dates independent of the report timestamp. Reject impossible intervals. Empty bounds are unknown. Strict mode excludes incomplete claims on a chosen date. Source and file relationships represent recorded provenance and are outside the effective-date test. A shortest path with incompatible periods is flagged. Search by a specific date to find a contemporaneous alternative.
2. **Identity.** A same-type merge requires a rationale and two different typed reviewer names. A reversible display mapping preserves original endpoints and suppresses resulting self-edges. Overlapping merges are rejected. The ledger retains originals. Local names are self-reported.
3. **Citations.** Record page, paragraph, media timecode or file reference in the locator field. These analyst-entered strings appear on graph cards, GraphML, path JSON and full reports. Verify them against the original material. Keep the matching full case and independent seal with path exports.
4. **Blind review.** Random IDs and order separate an evidence packet from its provisional answer key. Decisions and rationales are withheld from the review packet. Notes and citations may give away answers. Inspect before sharing. Missing, duplicate and mismatched answers fail scoring. This is a workflow for independent testing. No outside panel has validated it.
5. **Graph comparison.** Compare effective membership of supported links at two dates using the current Explorer scope and current status. The comparison does not recover an earlier database revision.
6. **Competing hypotheses.** Rate each event against two explanations. Review contradictions and mixed evidence by origin label. Several reports from one normalized label count once per category. Changing the hypotheses clears ratings after confirmation. No probability is inferred.
7. **Communities.** Asynchronous label propagation on an undirected simple graph of supported claims uses stable ID order, retains the current label on ties and stops at convergence or 30 passes. Results depend on IDs and graph coverage. Singletons, source links and file links are omitted. Clusters imply no affiliation.
8. **Explainable assistance.** Local binary term frequency with smoothed inverse document frequency ranks five nearest reports by cosine similarity. Only the first 4,000 characters of title and notes enter the model. Shared terms explain the ranking. Analyst acceptance creates a proposed wording overlap. It never establishes identity. No remote model receives case data.
9. **Case management.** Owners, reviewers, stages, due dates and tasks travel in the project field of one event so older case envelopes, team revisions and seals still work. Import managed cases separately. On the private server a second authenticated editor signs off a saved revision. The author cannot self-approve and later saves invalidate approval. Audit records include actor and revision. Deployment and operational identity testing are separate from this local pilot.
10. **Disclosure and retention.** Cleared counts include only record and supported-link totals. Closure, peer names, task completion, clearance, retention review date and absence of hold are checked. The private summary endpoint also requires revision sign-off. A hold blocks these releases and the scheduled local cleanup action. Local workflow flags cannot enforce preservation across browser close, new case, full exports, backups or server replacement. There is no automatic destruction. Masked briefs screen known person labels and aliases. Review partial names, rare details and every free-text field manually. Other exports can contain unmasked data.

## Independent study protocol

Use unseen synthetic cases with separately adjudicated positive and negative relationships, matched names, conflicting effective dates and syndicated sources. Freeze the key and source material before enrollment. Have a coordinator inspect for answer leakage. Randomize reviewers to the original evidence table or graph-assisted review, counterbalance case order, and never show the same reviewer the same case twice. Keep the key and completed responses separate. Submit decisions, reasons and elapsed time before unblinding. Preserve the response files. Use two independent adjudicators for disputes.

Report false associations per adjudicated negative, misses per adjudicated positive, abstentions, origin-count accuracy and median time by arm. Include uncertainty by case and reviewer. Agreement with a coordinator’s provisional labels is a different measure. Predefine the sample size and decision threshold after a separate pilot. No human performance results are available yet.

## References and verification

- [OpenCTI time-aware relationships](https://filigran.io/docs/opencti/use/explore/threats/)
- [W3C Web Annotation selectors](https://www.w3.org/TR/annotation-model/#selectors)
- [Psychology of Intelligence Analysis, chapter 8](https://www.cia.gov/resources/csi/static/9a5f1162fd0932c29bfed1c030edf4ae/Psychology-of-Intelligence-Analysis.pdf#page=125)
- [NetworkX label propagation](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.community.label_propagation.asyn_lpa_communities.html)
- [Cosine similarity](https://scikit-learn.org/stable/modules/metrics.html#cosine-similarity)
- [ICO storage limitation guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-protection-principles/a-guide-to-the-data-protection-principles/storage-limitation/)

Run npm ci, npm test and python -B -m unittest test_benchmark test_media. Use disposable credentials and synthetic records in the private pilot. Tests check software behavior and simulated identities. They cannot establish forensic accuracy, regulatory compliance or production readiness.
