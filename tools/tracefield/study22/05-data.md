# 05 · Data management and monitoring

**Draft 1.1 · Proposed schedule subject to institutional approval.**

## Separation of duties

| Record | Access | Proposed disposition |
| --- | --- | --- |
| Contact, screening and consent | Neutral coordinator, authorized oversight | Delete ineligible contact details within 7 days unless retention is required. Keep consent under institutional policy. |
| Roster and linkage | Coordinator only | Destroy 90 days after closeout and after the published withdrawal cutoff. |
| Bank seed and arm map | Key custodian | Restrict through signed analysis. Preserve nonidentifying method records separately. |
| Response JSON and incident log | Coordinator and data manager | Hold encrypted for 12 months after closeout, then securely delete subject to approved holds. |
| Coded analysis and aggregate tables | Masked scorer | Restrict row-level output. Release reviewed summaries only. |

Use [approved encrypted system], MFA, separate role permissions and logged access. Prohibit personal email, public repositories, public AI services and unmanaged sync. Keep linkage off the workstation. Verify file and independent digest before deleting the workstation copy. Include backups in the approved destruction plan. No direct identifiers in packet names, notes, model prompts or analysis. Suppress subgroup counts below five and complementary cells that allow reconstruction. Report only pooled results if necessary.

## Monitoring

The coordinator records counts for invited, screened, eligible, randomized, returned, excluded and withdrawn by coded arm where possible. Record any unexpected pressure, distress, confidentiality concern, loss of blinding, invalid key or technical error. Stop the affected session, secure records, notify [PI, privacy officer, oversight office] under [required deadlines], support the participant and document permission to restart. Do not release partial arm results. Use the incomplete-return bounds in TRIAL.md after closure. No imputation or substitution.

## Private log templates

- Screening and enrollment — code, eligibility, consent version and date, site code, experience band, prior demo, roster position, packet digest.
- Transfer — code, receipt UTC, file digest, custodian, storage location, verification and local deletion.
- Deviation — event code, UTC, affected packet code, category, action, notification deadline, owner, resolution and restart authority.
- Withdrawal — code, request date, scope, disposition, backup handling, notification to participant and close date.
- Analysis lock — commitment digest, masked receipt, scorer guess and rationale, deviations, signed analysis date, unmasking date and independent witness.

Complete templates only inside approved private storage. The online practice exercise is separate from the study. Hosting providers may process routine web requests. Field work runs offline.
