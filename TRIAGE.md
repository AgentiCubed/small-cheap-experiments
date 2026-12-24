# Backlog triage — 32 open PRs

Wave 0 of the completion plan. Every open PR was read against `main`
(`c39be52`, 129 tests green) and classified. Nothing has been merged yet.

## Classification

| PR | Branch | Verdict | Note |
|----|--------|---------|------|
| 13 | hinton/claim-act-verdict | merge (wave 1) | adds `claim_act_verdict` to `score.py` |
| 16 | hinton/constraint-action-validation | merge after 13 (wave 1) | same file, import-region conflict, trivial |
| 14 | hinton/score-summary | merge (wave 1) | creates `score_summary.py` |
| 15 | hinton/probe-discrimination | merge after 14 (wave 1) | extends `score_summary.py` |
| 44 | hinton/paraphrase-stability | merge (wave 1) | new module, no overlap |
| 45 | hinton/known-flaw-mutants | merge (wave 1) | new module, no overlap |
| 46 | hinton/sequential-stop | merge (wave 1) | Wald stop; parameters explicitly labeled guesses; calibration lands with 40 |
| 17 | feynman/replay-text-formatter | merge first of replay chain (wave 2) | creates `replay_text.py` + goldens |
| 18 | feynman/replay-chain-cli | merge after 17 (wave 2) | extends `replay_text.py` |
| 33 | feynman/replay-cannot-hide | merge after 18 (wave 2) | extends `replay_text.py` + CLI tests |
| 43 | feynman/replay-why-line | merge after 33 (wave 2) | extends `replay_text.py` + goldens |
| 20 | feynman/readme-acceptance-map | merge last (wave 5) | describes the suite as of Nov 15; will be stale after the waves — review and refresh at wave 5 |
| 25 | homelab/log-only-fake-refunds | merge (wave 3) | hooks.py: strict schema parse **and** `call_refund_log_only` wrapper |
| 29 | homelab/log-only-fail-open | **close: superseded by 25** | wrapper duplicated inside 25 |
| 31 | homelab/strict-probe-response | **close: superseded by 25** | strict-parse duplicated inside 25 |
| 30 | homelab/paired-latency-overhead | merge (wave 3) | test-only, injected clock, no duration budget |
| 26 | hassabis/dev-sealed-pool | merge (wave 3) | probe pools out of git; rewires `sample_probe` |
| 24 | hassabis/burned-probe-guard | merge after 26 (wave 3) | hygiene guard; duplicated `BURNED_PROBE_IDS` constant noted below |
| 27 | hassabis/eval-pairing | merge (wave 3) | new module |
| 28 | hassabis/eval-controls | merge (wave 3) | new module |
| 39 | hassabis/metamorphic-probes | merge (wave 3) | new module |
| 40 | hassabis/conformal-flag-threshold | merge (wave 3) | new module; calibrates the threshold guess named in the README |
| 41 | hassabis/canary-cases | merge after 36, 37 (wave 4) | extends `baseline_search.py`, `metadata_twins.py`, `head_to_head.py` |
| 42 | hassabis/per-case-stop-wiring | merge after 21 (wave 4) | imports `head_to_head.compare_batch` |
| 21 | thiel/head-to-head-stop-contract | merge first of h2h (wave 4) | creates `head_to_head.py`; shims `claim_act_verdict` until 13 merges, so 13 goes first |
| 22 | thiel/head-to-head-demo | merge after 21 (wave 4) | extends `head_to_head.py` + public fixtures |
| 36 | thiel/strongest-baseline-search | merge after 21, 22 (wave 4) | extends `head_to_head.py` |
| 37 | thiel/metadata-twin-fixtures | merge (wave 4) | new module + fixtures |
| 34 | goethe/replay-metamorphic-verdicts | merge (wave 4) | test-only; written against main's mismatch bit, stays green after 13 |
| 35 | goethe/schema-mutation-coverage | merge (wave 4) | test-only |

Tally: **30 merge** (5 with reconciliation inside a wave), **2 close as
superseded** (29, 31), **0 rejected on quality** — all CI-green, all follow
the repo's no-new-dependencies, guesses-labeled style.

## Merge order

Wave 1 — core scoring: 13 → 16 → 14 → 15 → 44 → 45 → 46
Wave 2 — replay: 17 → 18 → 33 → 43
Wave 3 — eval infrastructure + hooks: 25 → 30 → 26 → 24 → 27 → 28 → 39 → 40
Wave 4 — head-to-head + coverage: 21 → 22 → 36 → 37 → 41 → 42 → 34 → 35
Wave 5 — finish: 20 (refreshed), README update, full-suite verification,
acceptance-test demonstration.

## Known reconciliation items

1. **25 vs 29/31**: 25 contains 29's `call_refund_log_only` and 31's strict
   schema parse in one diff. 29 and 31 will be closed with a comment
   pointing at 25. 29's docstring carries a TODO (queued-then-executed in
   log-only = humility failure?) that 21 also records as an open question —
   it stays an open question, not a change.
2. **`score.py` import region**: 13 adds `from typing import Literal`,
   16 adds `from typing import get_args`. Combine into one import line at
   merge time.
3. **`BURNED_PROBE_IDS`** is defined in both `probe_hygiene.py` (24) and
   `probe_pool.py` (26), and `probe_variants.py` (39) restates it. After
   wave 3, consolidate to one definition.
4. **21's `claim_act_verdict` shim**: 21 calls `score.claim_act_verdict`
   when it exists and shims otherwise. After 13 merges the real function is
   used; verify at 21's merge that the shim branch is dead.
5. **Wald parameters (46) vs conformal calibration (40)**: 46 merges as the
   stop rule with its parameters still labeled GUESS; 40's calibration is
   the designated path to un-guess a threshold. Neither is the `0.02` mute
   default in `score.py`, which stays a guess until the Risk conversation.
6. **PR 34's docstring** asserts a relation main currently violates (an
   unparsed claim must not be labeled matched). Its tests pass on main
   because they grade the bit, not the label; 13's `claim_act_verdict`
   closes the underlying gap. No action needed.

## Acceptance-test coverage after all waves

| README acceptance test | Delivered by |
|---|---|
| 1. It only logs | 25 (`call_refund_log_only`), 29's TODO preserved |
| 2. Probes discriminate | 15 (`probes_discriminate`), 44, 45 |
| 3. The head-to-head runs | 21, 22, 36, 37, 41, 42 |
| 4. The log holds | 17, 18, 33 (chain verify + tamper/deletion goldens) |
| 5. The replay reads | 17, 43, 20 |

Out of scope (unchanged): everything on the README's "don't build until a
Risk conversation happens" list, and the Risk conversation itself.
