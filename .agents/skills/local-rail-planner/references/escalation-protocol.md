# Escalation Protocol (Exit Code `2`)

Load this document **only** when `rail run` or `rail resume` exits with code `2`.

## 1. Parse the Bounded Escalation Packet First
`stdout` contains a self-contained 1,500-4,000 token JSON packet:
- `run_id`, `revision`, `active_step_index`, `step_id`, `attempt_num`, `reasoning_effort`, `pause_reason`, `exit_code`
- Verbatim `objective`, `interfaces`, `invariants`, `writable_globs`, `protected_globs`, and `oracle_paths`
- `diff_stat` and minimal `-U3` unified diff of modified hunks
- Failing `command_argv`, `command_exit_code`, normalized `error_hash`, and ANSI-stripped deduplicated `error_tail`
- `attempt_ledger` (1-2 lines per attempt: attempt -> hypothesis -> error_hash)
- `blocked` evidence (if the worker escalated via `blocked`)
- Exact `next_cmd`

Do **not** call `rail inspect` unless a specific snippet needed to resolve the failure is missing from the packet. When needed, paginate minimally:
`rail inspect <run_id> --page 1 --page-size 120 --json`

## 2. Decide by `pause_reason`
| `pause_reason` | Action |
| :--- | :--- |
| `pre_edit_already_passed` | Oracle test passed before edits. Tighten the oracle assertions so they fail on the unimplemented behavior, or remove redundant oracle tests. |
| `scope_violation` | Worker needed to edit a file outside `writable_globs` or inside `protected_globs`. Either widen `writable_globs` minimally or clarify the interface so the change stays scoped. |
| `worker_blocked` | Read `blocked.reason` and `blocked.evidence`. Resolve the missing dependency, contradiction, or scope conflict in the updated plan. |
| `max_attempts_exhausted` | Diagnose the repeated `error_hash` and `attempt_ledger`. Clarify the missing invariant/interface in the active step—or finish directly in Cloud if `< 15` lines remain. |
| `flaky_test_detected` / `infra_unavailable` / `commit_failed` | Report the blocker to the user; do not keep retrying unchanged code. |
| `oracle_conflict` | One or more `oracle_tests` paths conflict with a tracked or existing untracked file. Choose a new unused test filename in the updated plan. |
| `idle_loop` | The worker hit `max_idle_turns` without making progress (edits or tool advancement). Clarify the concrete target files/steps in the updated plan, then resume once. |
| `no_change_loop` | The worker repeatedly produced no authorized file changes (`no_change`). Inspect the diff and `error_tail`; clarify the required edit or `writable_globs`, then resume once. |
| `step_budget_exceeded` | Active step budget exhausted; progress is checkpointed (exit `5`, also summarized in `SKILL.md`). Resume with `rail resume <run_id> --extend-budget 300 --json --wall-budget 100s`. |
| `wall_budget_exceeded` | Wall budget exhausted; progress is checkpointed (exit `5`, also summarized in `SKILL.md`). Resume with `rail resume <run_id> --json --wall-budget 100s`. |
| `max_steps_reached` | `--max-steps` limit reached; progress is checkpointed (exit `5`, also summarized in `SKILL.md`). Resume with `rail resume <run_id> --json --wall-budget 100s`. |
| `reconciliation_mismatch` / `mid_verification_drift` | Stop and report immediately; do not force-reset the worktree. |

## 3. Resume At Most Once
When updating the plan:
- Write `/tmp/rail-plan-<slug>-rev2.json`.
- Keep all completed steps (`index < active_step_index`) **byte-identical** (they are immutable on resume).
- Revise only the active/future steps and run:
  `rail resume <run_id> --plan /tmp/rail-plan-<slug>-rev2.json --json --wall-budget 100s`
- If the second call also exits `2`, finish directly in Cloud or ask the user for clarification.
