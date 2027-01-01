# TraceField 4.0 supplement | Reliability and independent review

[Follow-up validation — live models, seven languages, three hosts and C2PA](../validation40/README.md)

29 December 2026 · Stephen Coston

The [Zenodo publication](https://doi.org/10.5281/zenodo.25760468) preserves [the v4 study snapshot](https://github.com/Scoston/AI-DFIR/tree/63da9e4ad12af6ad6b45e2c5b43669b5c21f5cd3/tools/tracefield). All extensions on this page are subsequent software work. They are outside that DOI. Code Apache 2.0. Report and synthetic results CC BY 4.0.

The downloaded archive matched the original byte for byte. SHA-256 is 4382ea85ccbcfcc868045a50707740eb0a1b573d839df4791c0e722cdb6bbc42. To reproduce the ZIP, run the supplement's archive40.py with an unused output path from tools/tracefield in a clean checkout of the linked study commit. The script verifies an extracted copy separately. Rebuilding from a later working tree can produce different bytes.

## Nine follow-up items

Use the [Reliability panel](https://tracefield.stephencoston27.chatgpt.site). Load the port exercise, edit the scenario, then evaluate. Programmatic interfaces are in [review40.js](../dist/review40.js). No language suggestion or probabilistic estimate authorizes a release.

| ID | Implemented and tested | Limit |
|---|---|---|
|04|Normalize entity names and aliases, keep all candidates, filter by region and require a unique target in registry-enabled decisions. Duplicate aliases and mixed subjects fail closed.|Analysts supply the registry. No open-world identification.|
|09|Seven-language phrase bank plus character 2–4 gram centroids propose open, closed or uncertain for review. Qualifiers suppress suggestions.|Six of seven additional authored phrases matched. The German phrase “jetzt in Betrieb” yielded uncertain. The examples were used during development. No independent language accuracy claim.|
|14|Check the back-door criterion in the supplied directed acyclic graph using ancestral moralization, reject descendants and cycles, withhold an effect if paths remain, then standardize binary outcomes by stratum with conditional standard error.|The synthetic confounding example changes from +0.20 crude to −0.25 adjusted. Assumes no omitted confounding, consistency, overlap, independent observations and fixed stratum weights.|
|16|Compare matched entity IDs and normalized period strings, expose agreement, contradiction, unresolved cases and language transitions. Preserve original reports.|Literal period equality and suggested labels do not establish semantic equivalence.|
|21|Track multiple linked questions with owners, categories, deadlines, dependencies, gap lists and review readiness. Detect cyclic dependencies.|Coverage records analyst assignments. It does not prove evidence validity or assign real-world collection tasks.|
|25|Sign and verify acquisition manifests, media digests, timestamps and derived file relationships with independent public keys. Optional local C2PA inspection.|Two generated images had no embedded credential. A changed file, wrong key and missing parent were rejected. A signer can misstate capture circumstances.|
|27|Restricted review journals require an assigned peer account. The server excludes other editors from lists, direct reads and votes. Existing reviewer independence, case boundaries and retention still apply.|Applies to the review endpoint. Local exports, copied files and institutional identity deployment need separate controls.|
|28|Independent mapping jobs plus deterministic global family reduction across partitions. Four workers processed 100,000 documents, recovering 25,000 expected families in forward and reverse shard order. Duplicate record rejection tested.|One host, about 1.47 seconds including the reverse check and duplicate test. Peak process RSS 186,336 KiB. The global reducer holds the index in memory. No cluster throughput claim.|
|29|Transport rehearsal through four loopback HTTP servers. All 19,200 requests attempted, 19,008 valid fixture responses and 192 deliberate HTTP errors retained in denominators. Existing versioned collector preserves requests, responses and errors.|No GPT, Claude, Gemini or Llama inference. Pinned services, sampling records and authorized usage are required to measure provider behavior.|

## Scenario examples

The port exercise uses entities, targetId and requirements at the top level. Report requirements are arrays of IDs. Direct Science.assess callers should place entities and targetId in the inputs object. A missing registry leaves the stricter original name check in force. Store region on reports to disambiguate. Test a negative case by assigning the same alias to another entity. The causalGraph field accepts the following object. Replace its observations with adjudicated data for your application.

```json
{"edges":[["z","x"],["z","y"],["x","y"]],"treatment":"x","outcome":"y","adjust":["z"],"observations":[{"z":0,"x":0,"y":0},{"z":0,"x":0,"y":1},{"z":0,"x":1,"y":1},{"z":0,"x":1,"y":0},{"z":1,"x":0,"y":0},{"z":1,"x":0,"y":1},{"z":1,"x":1,"y":0},{"z":1,"x":1,"y":1}]}
```

## Reproduction

Run from tools/tracefield with the existing Node 24 environment and Python dependencies. C2PA testing used c2pa-python 0.39.2, Pillow and cryptography. The HTTP harness starts only temporary loopback fixtures. No credentials or provider charges are involved.

```sh
npm test
node extension40/scale.cjs
python -B -m unittest test_v3 study40.test_exchange extension40.test_custody
python -B -m extension40.transport
node drill.cjs
node study30/run.cjs --verify
node study40/run.cjs --verify
```

For separate mapping hosts, run `node extension40/partitions.cjs map in.ndjson shard.ndjson` once per disjoint input. Supply stable string uid, origin, originalId, source, link and media as available. Transfer all shards through authorized private storage and run `node extension40/partitions.cjs reduce a.ndjson b.ndjson`. Output is sorted record-to-family assignments. Shards contain linkable IDs and derived identifiers. Reconcile counts with the source inventory. Missing shards cannot be inferred.

For local media, prepare a JSON array with unique id, relative path, origin, locator, acquired UTC timestamp ending in Z, operator and kind. Derived records also need parent ID and transformation. Place parents first. Use a separately managed Ed25519 key and private directory. The local CLI accepts an unencrypted PEM key file. Restrict access and keep the public key independently. Never commit keys or case records.

```sh
python custody40.py seal /private/assets /private/rows.json /private/key.pem --c2pa > /private/manifest.json
python custody40.py verify /private/assets /private/manifest.json /trusted/public.pem
```

For private reviews, specify restricted and the assigned peer's exact authenticated ID before the first restricted submission. Retain that assignment in later revisions. Earlier restricted journals without a designated peer are visible to their author only. Back up the private database before migration. Actual enterprise sign-off, externally corroborated acquisitions and independent replication remain open.
