# Phase A2 final tie-break fix — R2-HIGH-1

**Branch:** `pow-stage0-spec` (from `373850b822c1e31d8994297d798c8c55a7392d68`). **Scope:** two files only:

- `gram-storage/src/lib.rs` — `begin_reorg` now requires
  `gram_pow::better_work(&target_work, &target_tip, &state.work, &from_tip)`
  (Spec §3.5), and the obsolete strict-only `work_strictly_greater` helper was
  deleted. The error now identifies the cumulative-work tie-break rule.
- `gram-storage/tests/phase_a2.rs` — the existing reorg-fork-choice regression
  still rejects lower work, equal work with a larger `block_id`, same tip and
  ancestor targets before journaling. It now also builds a fully valid,
  independent equal-work two-block branch whose tip ID is smaller and proves
  that `begin_reorg` + `resume_reorg` switches cleanly to that branch with the
  exact state root and clears the journal.

No changes to `gram-pow`, `gram-zk-verifier/`, `relation/`, `methods/guest/`,
`PINNED_GUEST_IMAGE_ID`, `#![forbid(unsafe_code)]`, or dependencies. No Cargo
clean, proving, or A3 work.

## Verification (VM, Cargo `-j 4`)

- `cargo test -j 4 -p gram-storage --features test-utils -- --test-threads=1`:
  **23 passed, 0 failed, 1 ignored** (5 unit + 18 integration; ignored test is
  the existing costly real-Argon2d genesis mine). The equal-work-smaller branch
  test and all prior remediation regressions pass.
- `cargo check -j 4 -p gram-storage --release`: success with default features
  (no `test-utils`).
- `cargo test -j 4 --workspace`: **120 passed, 0 failed, 0 ignored** in 39
  result groups (default features; relaxed integration target is opt-in).
- `cargo tree -p gram-storage -e normal,build`: 48 lines, zero forbidden
  matches.

Evidence: [final storage test](../phase4/a2final-storage.log),
[final workspace test](../phase4/a2final-workspace.log),
[release check](../phase4/a2final-release.log),
[dependency tree](../phase4/a2final-tree.txt).

Stop for Antigravity's final Phase A2 sign-off.
