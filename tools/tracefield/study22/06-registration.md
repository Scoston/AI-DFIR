# 06 · Registration and independent case review

**Draft 1.1 · Not registered.** Attach TRIAL.md as the analysis plan. Record the actual registry link, dates, institution, code commit, bank commitment and reviewer receipt privately before recruitment. Keep field seeds, answers and assignments private.

## Registration summary

Target 30 adult volunteers across two sites. Allocate triples within site by experience, one participant per arm. Compare unaided, fixed 11-neighbor suggestion and TraceField replay. The unit is the analyst. Null hypotheses are equal mean final accuracy for each of three pairwise contrasts. Use two-sided within-triple label swaps and Holm correction at .05. Freeze the primary outcome, handling of incomplete responses, timing, secondary outcomes and stopping plan in TRIAL.md. Report feasibility and uncertainty. No interim performance looks. No language-model substitution, model selection from the new benchmark or case replacement after enrollment. Register amendments and dates prospectively.

## Technical review

After permission for the applicable review activities, the coordinator generates the field bank once. Keep the directory on approved private storage. Run these commands from tools/tracefield.

~~~sh
node trial.cjs prepare "$HOME/tf-field" 30
node adjudicate.cjs export "$HOME/tf-field"
~~~

Give only review.json and the written decision rules to each qualified reviewer. Each reviews all 24 cases privately and records evidence IDs and reasons in a separate protected log. No access to predictions, other reviewers or answer key. Use the following JSON shape with every case ID once. Replace example values.

~~~json
{"packDigest":"copy from review.json","reviewer":"R1","answers":{"Site 101":"conflict","Site 102":"open"}}
~~~

~~~sh
node adjudicate.cjs compare "$HOME/tf-field" R1.json R2.json
~~~

The coordinator records agreement, Cohen’s kappa when defined, discrepancies and rationale. If the initial reviewers disagree, have a third independent reviewer rate all items before seeing the disagreements. Repeat the command with R3.json as an additional argument. The third rating resolves only disputed cases. If any final answer differs from the programmed key, halt and investigate. A mismatch cannot silently change the key. Regenerate and re-review any revised bank before enrollment. Archive the successful private receipt and sign off manually. Codes and file digests do not verify identity or independence. No field workflow can be authorized solely by software.

## Sign-off

Institutional record [reference] · Neutral coordinator [role] · Key custodian [role] · Independent scorer [role] · Site permissions [dates] · Approved invitation and consent [versions] · Bank review [date] · Registry [ID] · Decision to open [signature and date].
