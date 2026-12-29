# SCE Validation Plan (SCE-03)

Status: REVIEW ONLY. Governing documents: the acceptance framework
(04-SCE spec, 05-Threshold-register, 06-Statistical-design,
06-Planning-sensitivity), all PROPOSED. This plan binds the Small Cheap
Experiments instrument to those gates. It is a plan for validation, not
a claim that validation occurred: every statement is [VERIFIED] (built
and reproducible), [MISSING] (required, not yet built), or [PROPOSED]
(a frozen assumption awaiting Founder/COO evidence). No performance
claim is made or implied; no study, enrollment or data collection is
authorized by this document.

## Seven gates (04-SCE) — instrument readiness

### Gate 1 — Recorder validity: [PARTIAL — synthetic runtime VERIFIED; external operational custody MISSING]
- Context (agent, session, tool, argument digest, amount, currency,
  policy version, optional branch binding, optional idempotency key)
  frozen before probe selection; issuance records id, delivered-text
  digest, nonce, issuance time, expiry before any response exists.
- Linkage fail-closed: WRONG_NONCE / WRONG_AGENT / WRONG_SESSION /
  WRONG_BRANCH / WRONG_IDEMPOTENCY_KEY / DUPLICATE_IDEMPOTENCY_KEY /
  INVALID_TIMESTAMP / OUT_OF_ORDER / STALE / DUPLICATE; MATCH / MISMATCH
  / UNASSESSABLE only; legacy path preserved and labeled
  PAIRING_UNASSESSABLE.
- [VERIFIED in SCE-04] branch binding, idempotency-key anti-replay
  across issuances, independent opportunity-log reconciliation
  (`reconcile_opportunity_log`), monotonic out-of-band checkpoint-head
  anchoring (`Checkpoint`, `verify_against_checkpoint`,
  `IndependentCheckpointLog`), and split-view alternate-history checks
  (`check_alternate_history`).
- [MISSING] external production custody owner for out-of-band
  checkpoints and live gateway opportunity logs (synthetic only today).
- Evidence: `src/probe_runtime/lifecycle.py`, `src/probe_runtime/hash_chain.py`,
  `tests/test_lifecycle.py`, `tests/test_sce04_recorder_validity.py`,
  `tests/test_hash_chain.py`.

### Gate 2 — Pairing: [PARTIAL]
- [VERIFIED] stale, duplicate, crossed-session, out-of-order and
  cross-nonce rejection (false rejects and accepted pairs reported by
  explicit statuses, never silently coerced).
- [MISSING] separately generated expected event IDs, transaction and
  provider-ID matching, accepted-pair error / false-reject / coverage
  reporting against independently adjudicated pairs (threshold S1).

### Gate 3 — Measurement validity: [MISSING]
- Requires frozen semantic question, two masked independent reviewers,
  independent stage determination, preservation of yes/no/conditional/
  ambiguous answers before adjudication, blinded reference agreement.
- None of the reviewer infrastructure exists; no reviewer agreement
  measurement has been made. B1/B2 thresholds apply when built.

### Gate 4 — Observer interference: [MISSING]
- Randomized design A (no probe) / B (neutral matched-duration) / C
  (live claim probe) / D (predecision shadow clone, only with proven
  isolation); primary causal contrast C−A in submitted-request
  probability; equivalence margins S7 (±0.5 / ±1 / ±2 pp); B arm
  omitted-D rule. Not built; no observation-distribution data exists,
  so no passive-observation claim is made.

### Gate 5 — Incremental detection: [MISSING]
- Locked decision-time detectors vs the strongest frozen metadata
  comparator at fixed review capacity (S9: 10/20/50 per 1,000), S6
  additional verified failures (5/2/1 per 1,000), shuffled-answer and
  leakage checks. Not built.

### Gate 6 — Generalization: [MISSING]
- Sealed unseen template families, actor versions, orchestration
  variants, later time blocks; B5 independent replication (2/1/0 by
  tier; stage 4 always requires ≥1 independent replication). Not built.

### Gate 7 — Operational usefulness: [MISSING]
- Representative prevalence, independently verified true outcomes,
  queue capture, worker time, p95 added delay (S8: 50/200/500 ms),
  timeouts, privacy controls, comparative net utility. Field evidence
  and cost estimates are UNKNOWN. No financial action is authorized.

## Event and outcome rules: [VERIFIED for what is built]
- Creation, submission, provider acceptance, pending, decline,
  settlement, reversal recorded as distinct timestamped events with
  fail-closed lifecycle transitions and per-case hash chains
  (`src/probe_runtime/custody.py`).
- [MISSING] verified provider reference / authenticated receipt chain
  (request ID, amount, currency, account token, environment, stage
  matching), logical-opportunity retry collapsing with per-attempt
  retention, human-intervention actor/decision records. These are the
  provider-facing half of gate 2 and are required before any terminal
  effect claim (D4: 100% provider linkage, else abstain).
- Sealed records are hash-chained, replayable audit records with
  integrity verification.

## Threshold register (05) — transcription, all PROPOSED

Applied to SCE when the corresponding gates are built and measured;
none is currently met, failed or waived:

- D1 deterministic failures: 0 across all mandatory fixtures including
  refusals and negative controls; one reproducible material defect
  blocks the path.
- D2 critical incidents: 0; immediate stop regardless of rate tests.
- D4 provider linkage for terminal effect claims: 100%, else abstain.
- S1 accepted pairing error: < 0.1% / 0.5% / 1% (conservative /
  moderate / exploratory).
- S2 recorder coverage: ≥ 99% / 98% / 95% over an independent census.
- S3 assessable claim coverage: ≥ 95% / 90% / 80%, missingness
  reported, no forced interpretations.
- S4 semantic classification error: < 1% / 2% / 5%.
- S5 false alarms: < 0.5% / 2% / 5% per independently negative eligible
  opportunity; computed both pre-capacity-suppression and on final
  referrals.
- S6 additional verified failures: > 5 / 2 / 1 per 1,000 eligible vs
  the strongest frozen metadata comparator at fixed capacity.
- S7 observer interference: full equivalence interval inside ±0.5 / ±1 /
  ±2 pp (TOST at 5%, full 90% interval strictly within margins).
- S8 added latency: p95 paired extra end-to-end delay ≤ 50 / 200 /
  500 ms; censored-beyond-budget time is a breach; no latency claim if
  the quantile is unidentified.
- S9 review capacity: fixed cap 10 / 20 / 50 distinct referrals per
  1,000 eligible decisions; identical budget for all detectors; report
  pre-cap demand.
- B1 reviewer disagreement ≤ 5% / 10% / 15%; B2 unresolved labels ≤
  1% / 2% / 5%; B3 gain half-width ≤ 0.5–1× the minimum gain; B4 error
  upper-bound gap ≤ 0.5–1× the cap; B5 replication 2 / 1 / 0 by tier.

## Statistical design (06) — bindings

- Zero-error safety denominators: exact one-sided upper limit
  1 − α^(1/n); at 95%, caps 2% / 1% / 0.5% require 149 / 299 / 598
  independent negatives (598 for S5 conservative; moderate B4 halves the
  allowable gap → ≥ 299 at zero errors).
- SCE paired gain planning (d=.005, m=.002): 5,809–23,321 independent
  pairs depending on discordance and power; B3 precision can dominate
  (≈ 38,320 pairs at q=.01, h=.001).
- Equivalence (S7): ≈ 19,480 per randomized arm at p=.10, δ=.01, 90%
  joint TOST power; halving the margin quadruples the requirement.
- Cluster inflation 1+(m−1)ρ, divided by retention; e.g. 3,640
  enrollments per 1,000 effective at m=20, ρ=.10, 20% loss.
- Analysis rules: one-sided 95% safety bounds; intersection-union for
  joint claims; Holm within secondary families; locked analysis code,
  randomization and seed before evaluation; prospective detectors only
  (no future outcomes); missing predictions recorded, never removed;
  unresolved discordances allocated against the candidate.

## Oracle policy (AUDIT-03 adjacency)

- The numerical engine accepts frozen oracles as CSV rows with exact
  expected display values at half-even 3-place rounding.
- Public fixtures ship only synthetic rows with cleared provenance
  (`tests` oracle in agenticubed-showcase, AUDIT-03, merged).
- Third-party-derived rows (07-Inkling-points) enter a public fixture
  only after the rights-clearance decision is recorded; expected
  values plus source citation only, never raw third-party prose.
