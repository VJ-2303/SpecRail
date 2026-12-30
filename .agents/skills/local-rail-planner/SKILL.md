---
name: local-rail-planner
description: Delegate multi-file implementation, refactoring, and iterative compile/test loops to the local 30B-35B worker CLI (`rail`) using a compact plan.json contract. Use whenever editing 2+ files, implementing scoped features, or fixing test/type/lint failures—even if the user does not mention `rail`. Do NOT use for trivial 1-file edits (<15 lines), pure Q&A/reviews, or open-ended architecture design.
compatibility: Requires `rail` CLI on PATH (Linux) with ~/.config/rail/config.toml configured.
allowed-tools: "Read Glob Grep Write Bash(rail:*) Bash(git rev-parse:*)"
---

# Local Rail Planner

Delegate high-token implementation and compile/test loops to `rail` so this session stays at 1–2 Cloud turns.

## Step 1: Routing Gate
- **Handle directly in Cloud (skip `rail`)** if ANY apply:
  - Single-file edit under ~15 lines with no expected test iteration.
  - Pure question, code review, or design discussion (no repo edits).
  - High-ambiguity cross-cutting architecture/security/concurrency rewrite where writing contracts costs as much as writing the patch.
- **Delegate to `rail`** for all scoped multi-file features, refactors, mechanical migrations, and test-driven bug fixes with a deterministic verification command.

## Step 2: Cheap Repo Inspection
1. Run `git rev-parse HEAD` for the exact 40-character lowercase `base_commit` SHA.
2. List files via `Glob` and locate target symbols via `Grep`.
3. Read **only** public interfaces, types, and the project's test/build command setup. Do **not** read full implementation bodies unless required to state an invariant.

## Step 3: Write Coarse-Grained `plan.json`
Write `/tmp/rail-plan-<slug>.json` (never inside the tracked repo). Read `references/plan-schema.md` only if you need optional field details or hit exit code `3`.

Minimal valid skeleton (all keys below are required; `interfaces`/`invariants` may be `[]`):
```json
{
  "schema_version": 1,
  "request_id": "req_<slug>",
  "base_commit": "<40-char output of git rev-parse HEAD>",
  "goal": "<1-sentence outcome>",
  "steps": [{
    "id": "<step-slug>",
    "objective": "<what to implement>",
    "interfaces": [],
    "invariants": [],
    "writable_globs": ["path/to/src/**"],
    "verify_cmd": ["<test-bin>", "<targeted-args>"]
  }]
}
```
- Use **1–3 coarse steps**. The 30B–35B local worker handles multi-file implementation and unit tests autonomously.
- Optional per-step fields: `protected_globs` (overrides `writable_globs`), `regression_cmd` (broader suite run after `verify_cmd` passes), `env` (toolchain vars; may reference `$RAIL_CACHE`; never set `PATH`, `HOME`, `TMPDIR`, `LD_*`, `XDG_*`, `RAIL_*`, or secrets), and `oracle_tests` (max 300–800 tokens, 2–5 high-signal assertions **only** when subtle math, concurrency, or security invariants could be reward-hacked).
- Never use `writable_globs: ["**/*"]`, never pass `sh -c` shell strings, never embed secrets, and never put implementation code bodies in `plan.json`.
- Tip: in `oracle_tests`, construct dummy `Bearer` headers dynamically (e.g., `"Bearer " + tok`) so secret scanning never rejects test fixtures.

## Step 4: Run Blocking CLI & Dispatch by Exit Code
Execute:
`rail run /tmp/rail-plan-<slug>.json --json --wall-budget 100s`
(Keep `--wall-budget 100s` when your runner's foreground timeout is `120s`; raise it only if your runner allows longer foreground calls.)

| Exit Code | Meaning | Required Action |
| :--- | :--- | :--- |
| `0` | Succeeded & committed to branch | Read `stdout` JSON summary and report branch `rail/<run_id>` + committed SHAs (your checkout is untouched). **Do not** re-run tests or call `inspect`. |
| `2` | Paused (needs planner input) | Read `references/escalation-protocol.md`. Parse the 1.5K–4K escalation packet in `stdout` first (includes `active_step_index`, `writable_globs`, `protected_globs`, `interfaces`, `oracle_paths`, diff, and error tail). Call `rail inspect <run_id>` only if a needed snippet is missing. Update the plan and run `rail resume <run_id> --plan <updated.json> --json --wall-budget 100s` **at most once**, or finish directly if <15 lines remain. |
| `3` | Invalid plan / preflight error | Fix every reported validation error in `plan.json` and re-run `rail run` once. |
| `4` | Infra / sandbox / dirty checkout | Stop delegation and report the environment blocker to the user. |
| `5` | Hit `--wall-budget` / `--max-steps` / `step_budget_exceeded` | Progress is checkpointed. Run `rail resume <run_id> --json --wall-budget 100s` (or add `--extend-budget 300` when `pause_reason == "step_budget_exceeded"`). |
| `130` | Interrupted (`SIGINT`) | Stop and report checkpoint state cleanly; do not auto-retry. |
