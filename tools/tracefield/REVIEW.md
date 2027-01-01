# TraceField 0.5 critical review

Historical review of v0.5. The [v0.6 design](DESIGN.md) records implemented changes and outstanding validation.

The highest risk in the previous source table was confusing repeated reporting with corroboration. A label could group reports, but a reviewer could not retrace the reasoning behind an association. Adding a network creates another risk. A visually short connection can conceal a weak identity claim or reverse the direction of a statement.

## Decisions and tests

| Question | Behavior | Remaining risk |
| --- | --- | --- |
| Is this the same person? | IDs distinguish people with identical names. Selecting one reveals exact normalized name and alias overlaps. | A reviewer can reuse the wrong ID. Check the underlying record. |
| What supports this link? | A claim carries an event, direction, description, rationale and review status. Withdrawn claims stay in the ledger. | Status reflects reviewer judgment. A recorded file digest or source label can be incorrect. |
| Does the path depend on a single report? | Exclude an origin, restrict claims, or disable shared files and sources. Replay and Explorer filters set event scope. | Origin labels are analyst input. Different labels can describe the same publisher. |
| Which connections matter structurally? | Inspect neighbors and how many groups remain after removing the selected node. Search by fewest edges, optionally following arrows. | A bridge may be a common publisher. Paths imply neither causality nor affiliation. Ties return one route. |
| Can another reviewer reproduce it? | Full case JSON preserves claims. GraphML includes IDs, evidence references and rationale for the active graph. Masked reports omit structured relationships. | Preserve originals, filter settings and an independent integrity reference. Review free text manually. GraphML and full reports can disclose identities. |

The canvas displays up to 42 nodes in one connected group. The search and GraphML export use the complete filtered graph. Claims are limited to 100 per event and 10,000 per case. The graph uses case data. There is no automated person lookup or external enrichment service.

Run `npm ci`, `npm test` and `python -B -m unittest test_benchmark test_media`. The browser exercise is in the README. The graph tests cover directional paths, repeated labels, filtered endpoints, identical file digests, conflicts, malformed IDs, case import, masked output and changed claim detection. Synthetic tests establish software behavior only.

## Next priorities

1. Record effective start and end dates independently from publication time. Reject a proposed historical association when its periods cannot overlap, and preserve unknown dates explicitly.
2. Add reversible identity merges with a second reviewer, a reason and a record of which claims moved. Test same-name people, transliteration and reused accounts.
3. Preserve document page or media time offsets and exact filter settings alongside exported paths. Require a disclosure review for shared extracts.
4. Run a blinded comparison against the source table on independently labeled cases. Measure false associations, missed links, correct origin counts and review time before expanding automation.
5. Stress-test dense imports and accessibility on mobile and assistive technology. Validate the separate team pilot with production identity and access controls before sensitive use.

## Research references

- [Maltego Graph Community Edition](https://docs.maltego.com/en/support/solutions/articles/15000018947/thumbs_up) informed entity navigation.
- [OpenCTI deduplication](https://filigran.io/docs/opencti/concepts/deduplication/) documents alias and identifier tradeoffs. This implementation keeps overlapping names separate.
- [NetworkX articulation points](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.components.articulation_points.html) defines the removal test applied to the undirected neighborhood.
- [Berkeley Protocol on Digital Open Source Investigations](https://www.ohchr.org/en/publications/policy-and-methodological-publications/berkeley-protocol-digital-open-source) provides a reference for evidence handling. No certification is claimed.
