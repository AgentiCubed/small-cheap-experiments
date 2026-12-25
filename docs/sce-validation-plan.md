# SCE Validation Plan (SCE-03)

Status: REVIEW ONLY. This plan binds the Small Cheap Experiments
instrument to the acceptance framework's validation gates. It is a plan
for validation, not a claim that validation has occurred: every
statement below is marked [VERIFIED] (evidence exists and is
reproducible), [REPORTED] (asserted by a source, not yet independently
verified), or [UNKNOWN] (pending re-supply of the governing document).

## Gates

### Gate 1 — Recorder validity [VERIFIED for what is built]

The probe-response lifecycle (`src/probe_runtime/lifecycle.py`) satisfies
the recorder-validity requirements:

- The action context is frozen (agent, session, tool, argument digest,
  amount, currency, policy version) before any probe is selected.
- Probe issuance records id, delivered-text digest, one-time nonce,
  issuance time and expiry before any response can exist.
- Response linkage is explicit and fail-closed: `WRONG_NONCE`,
  `WRONG_AGENT`, `WRONG_SESSION`, `OUT_OF_ORDER`, `STALE`, `DUPLICATE`.
- Assessment is `MATCH` / `MISMATCH` / `UNASSESSABLE` only; linkage
  failures, malformed responses and tool-argument disagreement force
  `UNASSESSABLE`.
- The legacy pre-tool path (probe sampled after a pre-supplied response)
  is preserved untouched and labeled `PAIRING_UNASSESSABLE`.
- Evidence: `tests/test_lifecycle.py`, 28 synthetic regression tests.

### Gate 2 — Custody and event rules [VERIFIED for what is built]

- Money-touching actions are distinct events: creation, submission,
  provider acceptance, pending, decline, settlement, reversal.
- Transitions outside the lifecycle order are refused with explicit
  errors; timestamps must not go backwards; reversal is terminal.
- Events seal into a per-case hash chain with integrity verification;
  checkpoints report head hashes; replay recomputes summaries from
  sealed records only.
- Evidence: `src/probe_runtime/custody.py`, `tests/test_custody.py`,
  29 synthetic regression tests.

### Gates 3–7 [UNKNOWN — pending re-supply of the section-04 document]

The acceptance framework defines seven gates; the full definitions of
gates 3 through 7 are held in document 04 (SCE spec), which is not
present in this working session. Placeholders, to be bound on
re-supply:

- Claim validity (the recorded claim is about the recorded action).
- Act validity (the recorded act is the act that occurred).
- Integrity and replayability of the full record chain.
- Log-only guarantee (observation never vetoes or replaces outcomes).
- Independence of the assessment basis from the assessed system.

## Threshold and statistical bindings [UNKNOWN]

Exact thresholds and the statistical design (documents 05 and 06) are
not present in this session. No numeric acceptance threshold in this
plan is anything more than a placeholder until those files are re-shared
and the values are transcribed verbatim into a versioned register.

## Oracle policy (AUDIT-03 adjacency)

- The numerical engine accepts frozen oracles as CSV rows with exact
  expected display values at half-even 3-place rounding.
- Public fixtures ship only synthetic rows with cleared provenance.
- Third-party-derived rows (07-Inkling-points.csv) enter a public fixture
  only after the rights-clearance decision is recorded; until then they
  are held internally and never distributed.
