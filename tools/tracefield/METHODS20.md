# TraceField 2.0 | Methods and interpretation

These references guide implementation and evaluation. They do not certify TraceField. The release tests establish which checks actually ran. The recommendations below also cover work requiring independent data or human judgment.

## Evidence, time and competing explanations

- **Source lineage.** Map documents, translations and summaries to distinct entities. Record what activity produced each version, which agent performed it, and which original evidence it used. Three translations of one bulletin still trace to one underlying document. A shared citation warrants review, as independent witnesses can cite the same background source. [W3C PROV-O](https://www.w3.org/TR/prov-o/)
- **Replay.** Distinguish when an observation applied from when it became available to the investigator. A correction learned today must not silently change yesterday’s assessment. Preserve competing versions when dates tie. Mark missing time information explicitly. Repeat with reordered input and compare the conclusions.
- **Structured challenge.** Start with the decision, deadline and unanswered questions. Document assumptions, evidence against the leading explanation, a plausible alternative and a specific observation that would change the judgment. Preserve a challenger’s reasons, the analyst’s response and outstanding dissent in the brief. Count covered requirements separately from confidence in the answer. [ODNI ICD 203, pp. 5–6](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf#page=5)
- **Multilingual review.** Treat semantic similarity as a way to retrieve candidates. Match the entities, action, negation, quantities and times against the original. Distinguish independent testimony from paraphrases and translations. Evaluate language pairs separately with bilingual reviewers. [Feng et al., ACL 2022](https://aclanthology.org/2022.acl-long.62/)

## Forecasts, uncertainty and model changes

Lock the proposition, probability, resolution rule and deadline before revealing outcomes. For resolved binary forecasts use the single-event Brier score, the mean of (p − y)², with p between zero and one and y equal to zero or one. Lower is better. A 70% forecast scores 0.09 if the event occurs and 0.49 otherwise. Compare against a base rate estimated before the test period on the same eligible population.

A Brier score alone does not establish calibration. For each prespecified probability band show sample count, mean forecast and observed frequency. Keep abstentions, unresolved outcomes and late forecasts visible outside the scored denominator. Report coverage. Compare model versions on the same cases and examine shifts in language, source mix and class prevalence before attributing a change to the model. Use held-out incidents and cluster uncertainty estimates by incident when observations share a source.

[Brier, 1950](https://journals.ametsoc.org/view/journals/mwre/78/1/1520-0493_1950_078_0001_vofeit_2_0_co_2.xml) · [Calibration and scoring](https://scikit-learn.org/stable/modules/model_evaluation.html#brier-score-loss) · [NIST AI RMF 1.0](https://doi.org/10.6028/NIST.AI.100-1)

## Market event studies

Choose the first public disclosure and align after-hours announcements to the next trading session. Preserve separate dates for the incident, discovery, disclosure and amendments. Align issuer and benchmark dates and use consistent corporate-action adjustments. Flag missing sessions, benchmark changes and contemporaneous earnings or other material news.

For a market model, fit daily issuer returns to an intercept and benchmark returns by ordinary least squares over a prespecified, nonoverlapping pre-event window. Expected return equals the fitted intercept plus the slope times that day’s benchmark return. Subtract expected from observed return for each event session, then sum these abnormal returns over the event window. If benchmark variance is zero or history is inadequate, withhold the estimate. A simple issuer-minus-index series assumes zero intercept and unit slope. Label it market-adjusted. A monthly price comparison is descriptive. None of these measures alone establishes causation.

[MacKinlay, Event Studies in Economics and Finance, §§4–5](https://www.bu.edu/econ/files/2011/01/MacKinlay-1996-Event-Studies-in-Economics-and-Finance.pdf) · [SEC cybersecurity disclosure rule](https://www.sec.gov/files/rules/final/2023/33-11216.pdf)

## Defensive telemetry and change analysis

- **Bot identity.** Separate an agent’s self-description from a trusted gateway’s verification signal. Record operator, verification method, source system and observation time. Google documents published network ranges and matching reverse and forward DNS. Cloudflare’s verified-bot field describes its classification. An imported flag remains an assertion unless the source and export are trusted. Operator verification does not establish intent, AI use or responsibility for an incident. [Google guidance](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) · [Cloudflare fields](https://developers.cloudflare.com/bots/reference/bot-management-variables/)
- **Geospatial change.** Hold observation area, duration and collection coverage constant. Record positional uncertainty. Check seasonality, clouds, image alignment and sensor changes where applicable. A drop in reports can reflect a missing feed. [USGS change monitoring](https://www.usgs.gov/data/land-change-monitoring-assessment-and-projection-science-products)
- **Dependencies.** Confirm service dependencies with owners and record dates, alternatives and recovery arrangements. A reachable node denotes possible exposure. Validate actual downstream disruption separately. [NIST SP 800-34 Rev. 1](https://doi.org/10.6028/NIST.SP.800-34r1)

## Collaborative release and independent replication

Exclude direct identifiers, raw text, exact coordinates and rare combinations from shared summaries. Check whether totals or successive releases reveal suppressed cells by subtraction. Apply complementary suppression or withhold the release if needed. Thresholds alone do not guarantee anonymity or differential privacy. [NIST SP 800-188](https://doi.org/10.6028/NIST.SP.800-188) · [ONS disclosure controls](https://www.ons.gov.uk/methodology/methodologytopicsandstatisticalconcepts/disclosurecontrol/policyonprotectingconfidentialityintablesofbirthanddeathstatistics)

For external replication, freeze inputs, software versions, model identifiers, thresholds and scoring rules. Supply blinded cases separately from answer keys. Lock responses before comparison. Report omissions, errors, agreement and time separately. Agreement can include shared errors. An internal rerun demonstrates repeatability under the tested conditions. Independent replication requires a separate team’s results. [NIST forensic methods validation](https://www.nist.gov/programs-projects/validation-assessment-tool-forensic-methods)
