# `rail`: Linux Hybrid Coding Harness — Final Architecture & Specification

**CLI Binary:** `rail`  
**Cloud Agent Skill:** `local-rail-planner`  
**Platform:** Linux (Kernel `>= 5.12` recommended; `>= 5.6` hard floor)  
**Target Local Worker:** 30B–35B coding models (e.g., `Muse-Glimmer-1.5-30B`, `Qwen4-35B-A3B`)  
**Target Projects:** Any repository, any language, any build or test system  

> **Status note:** This document captures both the target architecture spec and implemented behavior. Implemented details where the code is stricter or richer than the original draft include `runs.included_paths_json`, expanded `EscalationPacket` fields (`active_step_index`, `interfaces`, `writable_globs`, `protected_globs`, `oracle_paths`, `command_exit_code`), `Bash(git rev-parse:*)` in `SKILL.md`, and `rail inspect` run listing / `--step` filtering. Cost models, benchmark figures, and Phase 4 routing evaluations represent target spec/design baselines.

## 1. Core Thesis & Economics

Separate **planning and invariant definition** (Frontier Cloud Agent) from **iterative code editing and test-driven convergence** (30B–35B Local Worker), connected by a **deterministic, zero-config, Linux-native blocking CLI (`rail`)** that owns isolation, verification, crash-safe Git commits, and state persistence.

### Architectural Pillars
- **Zero per-project configuration:** The user configures only their local inference endpoint once in `~/.config/rail/config.toml`. The harness contains zero hardcoded language adapters, test parsers, or repository layout rules.
- **Model-driven universality:** The Cloud Planner inspects the repository and supplies the exact verification argv commands, optional environment variables, and minimal allowlist globs in `plan.json`. The harness enforces security and determinism universally using POSIX/Linux and Git primitives.
- **Blocking foreground CLI:** The Cloud Agent invokes a single synchronous command and receives a semantic exit code plus a bounded outcome payload—achieving **1–2 Cloud calls per task**.
- **Coarse-grained contracts:** 30B–35B local workers solve 63%–74% on DeepSWE v1.1 ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)). The Cloud Planner defines objectives, interfaces, invariants, and verification commands rather than micromanaging line-by-line edits or pre-writing full test suites.

### Local Worker Capability Baseline (Late 2026)

| Attribute | Muse-Glimmer-1.5-30B | Qwen4-35B-A3B | Reference Frontier (Fable 5.2) |
| :--- | :--- | :--- | :--- |
| **Footprint (4-bit)** | 29.6B dense; ~22.1 GiB INT4 / ~21.8 GiB NVFP4 incl. 1M KV ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | 35B total / 3B active + 20B Engram + 2B MTP ([HF Card](https://huggingface.co/Qwen/Qwen4-35B-A3B)) | Cloud API |
| **DeepSWE v1.1** | **74.1%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | **63.0%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | — |
| **FrontierCode-AA 2.0** | **26.2%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | **16.1%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | — |
| **Terminal-Bench 4.1-AA** | **34.9%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | **21.2%** ([Meta](https://research.meta.ai/blog/muse-glimmer-1-5)) | **64.0%** ([BetterClaw / AA](https://www.betterclaw.io/blog/opencode-vs-claude-code)) |
| **Valid `reasoning_effort`** | Up to `xhigh` (`none`/`max` rejected) ([Meta Docs](https://dev.meta.ai/docs/muse-glimmer/prompting)) | `off`, `low`, `high`, `xhigh` (`medium` returns HTTP 400) ([vLLM #72149](https://github.com/vllm-project/vllm/issues/72149)) | API-managed |
| **Local Decode Speed** | 226–259 tok/s (RTX 5090, DFlash-2) ([BuildFastWithAI](https://www.buildfastwithai.com/blogs/muse-glimmer-1-5-review)) | 40–77 tok/s (local mmap/warm) ([Aleinikov](https://www.alekseialeinikov.com/en/blog/topics/ai/qwen-4-35b-a3b-explained-benchmarks-vram-local-setup)) | `$15.47/task` (AA Coding v2.1) |

### Cloud Cost Model (Medium-Hard Multi-File Task, Claude Opus 5.6 Pricing)

Rates ([Claude Pricing](https://platform.claude.com/docs/en/about-claude/pricing)): `$4.00/M` input, `$5.00/M` 5-min cache write, `$0.20/M` cache read (`0.05×`), `$20.00/M` output. Local GPU electricity estimated at `~$0.005/task` (2 min @ 450W, `$0.30/kWh`, excluding hardware capex).

| Execution Mode | Cloud Turns | Cloud Input / Cache | Cloud Output | Expected Cloud Cost | Savings |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pure Frontier Cloud** (warm 5m cache) | 25 | 108K write / 1,692K read | 25,000 | **$1.3784** *(+$0.35 on 1 TTL miss)* | Baseline |
| **`rail` Hybrid** (75% 1-shot, 25% 2-call) | **1–2** | C1: 16K in; C2: +3K escalation packet | C1: 1,800; C2: +1,200 | **1-shot: $0.1000**; **Expected: $0.1156** (warm) / **$0.1268** (cold) | **91.6%** (warm) / **90.8%** (cold) |

**Economic Rules Built Into the Workflow:**
- **Never pre-write full test suites in Cloud:** Writing `4,000` tokens of tests costs `$0.080` on Opus 5.6—requiring a **>74.6%** reduction in cold escalations (`$0.1072`) to break even. Emit only optional **300–800 token oracle tests** when subtle math, concurrency, or security invariants could otherwise be reward-hacked.
- **Stateless escalation beats 5-min cache expiry:** Anthropic's 5-min prompt cache expires on runs >5 minutes ([Claude Prompt Caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)). Returning a self-contained **1.5K–4K token escalation packet** keeps Call #2 cheap (`$0.1072` cold) regardless of run duration.
- **Routing floor:** Handle trivial single-file edits (`< 15` lines) and ultra-ambiguous architectural rewrites directly in Cloud; delegate everything else with a deterministic verification command to `rail`.

## 2. System Architecture & Trust Model

```mermaid
flowchart LR
    CA["Cloud Agent (Claude Code / OpenCode / Codex / Pi)"] -- "Loads SKILL.md & writes plan.json" --> CLI["rail CLI (Blocking Foreground Process)"]
    CFG["~/.config/rail/config.toml (Model Endpoint Only)"] --> CLI
    CLI --> COORD["Coordinator (State Machine + flock + 2PC Git)"]
    COORD --> DB[("SQLite WAL + Redacted Artifacts")]
    COORD --> WT["Isolated Git Worktree (.worktreeinclude)"]
    COORD --> WRK["Local Worker Loop (6 Flat Tools + KV-Cache + Ralph Reset)"]
    WRK --> SSE["OpenAI-Compatible SSE Client (30B-35B Endpoint)"]
    COORD --> VER["Universal Verifier (Allowlist + Exit Witness + Drift + Probe)"]
    VER --> SBX["Linux Sandbox (bwrap >= 0.13.1 / Landlock + seccomp + cgroup v2)"]
    CLI -- "stderr: 1-line milestones | stdout: lean JSON + exit code" --> CA
```

### Three-Role Trust Boundary

| Role | Responsibility | Enforcement |
| :--- | :--- | :--- |
| **Cloud Agent (Planner)** | Inspects repo selectively, writes `plan.json` (`objective`, `interfaces`, `invariants`, `writable_globs`, `protected_globs`, `verify_cmd`, optional `env` and `oracle_tests`). | **Validated untrusted input.** Cannot make `.git/**` writable, cannot pass shell strings (argv arrays only), and cannot overwrite tracked files with `oracle_tests`. |
| **`rail` CLI (Harness)** | Owns `flock`, worktree, `openat2` host I/O, Linux sandbox, allowlist enforcement, exit-code witness verification, budgets, SQLite WAL, and 2PC Git commits. | **Fully trusted.** External to all repos; never trusts worker prose—grades strictly on OS exit codes and SHA-256 digests ([dos-kernel witness separation](https://github.com/anthony-chaudhary/dos-kernel/blob/master/docs/answers/ai-agents-that-game-swe-bench-benchmark-cheating.md)). |
| **Local 30B–35B Worker** | Calls 6 flat tools (`blocked`, `diff`, `edit`, `read`, `search`, `verify`) on one active step at a time. | **Completely untrusted.** No shell tool, no network, no writes outside `writable_globs`, no visibility into future steps. |

### Language-Agnostic Core Module Interfaces
1. **`PolicyEngine`**: `validate_plan_all_errors(plan)`, `authorize_write(rel_path)`, `compute_assignment_hash(step)`, `compute_candidate_hash(worktree, step)`.
2. **`Workspace`**: `acquire_flock()`, `is_clean_checkout()`, `ls_files_nul()`, `ls_files_eol()`, `create_worktree(base_commit, worktreeinclude)`, `open_beneath(rel_path)` (`openat2`), `hash_files(paths)`, `diff_vs_head()`, `write_tree()`, `commit_2pc()`, `inspect_head_triplet()`, `archive_checkpoint(sha)`.
3. **`SandboxRunner`**: `check_env()`, `probe_bwrap_or_landlock()`, `exec_isolated(argv, snapshot_fd, cache_dir, env, limits, timeout)` → `(exit_code, stdout, stderr, timed_out, oom_killed)`.
4. **`Verifier`**: `run_pre_edit(step)`, `run_gate(step)`, `normalize_error_hash(cmd, output)`, `run_control_probe(checkpoint, candidate, cmd)`.
5. **`InferenceClient`**: `stream_chat(messages, tools, reasoning_effort, cancel_signal)` with resilient `tool_calls` assembly, `reasoning_content` extraction, and instant TCP `SHUT_RDWR` cancellation.
6. **`StateStore`**: SQLite WAL (`BEGIN IMMEDIATE`), schema tables, `pending_commit_json` recovery, and value-by-value `SecretRedactor`.

## 3. Component 1: Cloud Agent Skill (`local-rail-planner`)

### Portable Agent Skills Layout (Late-2026 Standard)
Author once under `.agents/skills/local-rail-planner/` ([Agent Skills Specification](https://agentskills.io/specification)—native in **OpenCode**, **Codex CLI**, and **Pi**), and symlink `.claude/skills/local-rail-planner -> ../../.agents/skills/local-rail-planner` for **Claude Code** ([Skills Board](https://www.skillsboard.sh/opencode-skills), [TestMu AI](https://www.testmuai.com/blog/codex-skills/)). Validate with `skills-ref validate .agents/skills/local-rail-planner`.

```text
.agents/skills/local-rail-planner/
├── SKILL.md                          # < 160 lines; lean happy-path instructions
└── references/                       # Loaded strictly on demand (1 level deep)
    ├── plan-schema.md                # Generated from `rail schema` + 1 example
    └── escalation-protocol.md        # Loaded ONLY on exit code 2
```

### Canonical `SKILL.md`

```markdown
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
1. List files via `Glob` and locate target symbols via `Grep`.
2. Read **only** public interfaces, types, and the project's test/build command setup. Do **not** read full implementation bodies unless required to state an invariant.

## Step 3: Write Coarse-Grained `plan.json`
Write `/tmp/rail-plan-<slug>.json` (never inside the tracked repo). Read `references/plan-schema.md` only if you need exact field names or hit exit code `3`.
- Use **1–3 coarse steps**. The 30B–35B local worker handles multi-file implementation and unit tests autonomously.
- Specify per step:
  - `objective`, `interfaces` (exact signatures), and `invariants` (behavioral/edge-case rules).
  - `writable_globs`: minimal allowlist of source files the worker may edit. Everything else in the repo (tests, build configs, lockfiles, CI) is automatically read-only.
  - `protected_globs`: any test or config files inside a broader `writable_globs` pattern that must stay read-only (`protected_globs` always overrides `writable_globs`).
  - `verify_cmd`: fast, non-interactive, targeted argv array (never a shell string; disable watch modes and test caches where applicable).
  - `regression_cmd` (optional): broader suite argv array run after `verify_cmd` passes.
  - `env` (optional): toolchain offline/cache env vars (you may reference `$RAIL_CACHE` for a writable LRU-capped cache directory).
  - `oracle_tests` (optional, max 300–800 tokens): 2–5 high-signal assertions **only** when subtle math, concurrency, or security invariants could be reward-hacked. Never pre-write full test suites.
- Never use `writable_globs: ["**/*"]` and never put implementation code bodies in `plan.json`.

## Step 4: Run Blocking CLI & Dispatch by Exit Code
Execute:
`rail run /tmp/rail-plan-<slug>.json --json --wall-budget 100s`

| Exit Code | Meaning | Required Action |
| :--- | :--- | :--- |
| `0` | Succeeded & committed to branch | Read `stdout` JSON summary and report the branch + committed SHAs. **Do not** re-run tests or call `inspect`. |
| `2` | Paused (needs planner input) | Read `references/escalation-protocol.md`. Parse the 1.5K–4K escalation packet in `stdout` first. Call `rail inspect <run_id>` only if a needed snippet is missing. Update the plan and run `rail resume <run_id> --plan <updated.json> --json --wall-budget 100s` **at most once**, or finish directly if <15 lines remain. |
| `3` | Invalid plan / preflight error | Fix every reported validation error in `plan.json` and re-run `rail run` once. |
| `4` | Infra / sandbox / dirty checkout | Stop delegation and report the environment blocker to the user. |
| `5` | Hit `--wall-budget` / `--max-steps` | Progress is checkpointed. Run `rail resume <run_id> --json --wall-budget 100s` to continue. |
| `130` | Interrupted (`SIGINT`) | Stop and report checkpoint state cleanly; do not auto-retry. |
```

## 4. Component 2: Blocking CLI & Control Plane

### Subcommands (6 Total)
1. **`rail run <plan.json> [--json] [--wall-budget 100s] [--max-steps N]`**
   - Validates `plan.json` (returning **all** schema, glob, and Git preflight errors in one pass), acquires per-repo `flock`, creates the isolated worktree, and runs steps sequentially until completion, pause, or slice budget.
   - Default `--wall-budget 100s` stays safely under Claude Code's and OpenCode's `120s` default foreground bash timeout ([Claude Code Env Vars](https://code.claude.com/docs/en/env-vars), [opencode#11313](https://github.com/anomalyco/opencode/issues/11313)).
2. **`rail resume <run_id> [--plan updated.json] [--extend-budget S] [--wall-budget 100s] [--json]`**
   - Reconciles any `pending_commit_json`, applies optional `updated.json` (replacing only steps from `active_step_index` onward; completed steps are immutable), archives the worktree diff and resets to checkpoint if `assignment_hash` changed, and resumes.
3. **`rail inspect <run_id> [--page N] [--page-size 120] [--attempt K] [--json]`**
   - On-demand paginated diff and attempt log inspection.
4. **`rail check-env [--json]`**
   - Runs all Linux kernel/sandbox readiness probes and verifies the configured inference endpoint.
5. **`rail qualify [--json]`**
   - Runs the built-in disposable-repo qualification test (forced recovery, multi-file edit, protection probe) against the configured local model.
6. **`rail schema`**
   - Prints the canonical JSON Schema for `plan.json` directly from code so `references/plan-schema.md` never drifts.

### Dual-Audience Output Contract
- **`stderr` (live human milestones):** One concise line per phase transition (subtle ANSI only when `isatty(stderr)` is true; plain text when piped). Zero raw worker tokens or verbose logs:
  `[1/2] jwt-middleware | pre-edit: red -> worker: 6 turns (high) -> verify: pass -> commit a1b2c3d (34s)`
- **`stdout` (final handoff, emitted once at exit):** Strictly bounded under **12 KB** (well under Claude Code's `30,000`-char and OpenCode's `50 KB` truncation ceilings). Full artifacts live in `$XDG_STATE_HOME/rail/runs/<run_id>/`.
- **Compact Escalation Packet (Exit `2`, target `1,500–4,000` tokens):**
  1. `run_id`, `revision`, `active_step_index`, `step_id`, `attempt_num`, `reasoning_effort`, `pause_reason`, `exit_code`.
  2. Verbatim step `objective`, `interfaces`, `invariants`, `writable_globs`, `protected_globs`, and `oracle_paths` (`<= 300` tokens target).
  3. `git diff --stat` + minimal `-U3` unified diff of modified hunks (`<= 1,000` tokens).
  4. Failing `command_argv` + `command_exit_code` + normalized `error_hash` + deduplicated root-cause tail (ANSI stripped, `<= 1,200` tokens).
  5. Attempt ledger: 1–2 lines per attempt (`attempt -> hypothesis -> edit summary -> error_hash`, `<= 300` tokens).
  6. Worker `blocked` evidence (if any) + exact `next_cmd` (`rail resume <run_id> --plan ...`).
  - **Omitted:** Local `<think>`/`reasoning_content`, passing logs, unchanged files, and raw `read`/`search` transcripts.

## 5. Data Contracts & SQLite WAL Schema

### Single User Config (`~/.config/rail/config.toml`)
Stored strictly outside all repositories (`rail` refuses any config inside a target repo).

```toml
schema_version = 1

[inference]
base_url = "http://127.0.0.1:8000/v1"
api_key_env = "RAIL_LLM_API_KEY"               # Optional; resolved from env, never persisted
model_id = "Muse-Glimmer-1.5-30B"
context_window = 131072
max_output_tokens = 8192
timeout_s = 120
attempt1_reasoning_effort = "high"             # Valid on both Muse Glimmer 1.5 & Qwen4-35B-A3B
retry_reasoning_effort = "xhigh"
mirror_effort_in_chat_template_kwargs = false  # True for Qwen4 Jinja backends
preserve_thinking = true                       # Required intra-attempt for Qwen4/Glimmer

[inference.sampling]
temperature = 1.0
top_p = 0.95
top_k = 64                                     # 64 for Muse Glimmer 1.5; 20 for Qwen4-35B-A3B

[budgets]
max_failed_attempts = 3
step_active_budget_s = 900
max_idle_turns = 3
cache_max_bytes = 10737418240                  # 10 GiB LRU cap for writable $RAIL_CACHE
```

### Strict `plan.json` Contract (`additionalProperties: false`)

```json
{
  "schema_version": 1,
  "request_id": "req_20261230_auth_01",
  "base_commit": "40-char-full-git-sha",
  "goal": "Add JWT bearer middleware with 30s clock-skew tolerance.",
  "context": [
    { "statement": "HTTP router mounts middleware in src/server.go:42", "source": "src/server.go:42" }
  ],
  "steps": [
    {
      "id": "jwt-middleware",
      "objective": "Implement Bearer JWT verification middleware with 30s clock-skew tolerance and wire it to /api/v1 routes.",
      "interfaces": [
        "func NewAuthMiddleware(pubKey ed25519.PublicKey, skew time.Duration) func(http.Handler) http.Handler"
      ],
      "invariants": [
        "Reject alg=none and missing Authorization header with HTTP 401 JSON error.",
        "Tokens expired within <= 30s skew succeed; > 30s fail."
      ],
      "writable_globs": ["internal/auth/**", "internal/http/server.go"],
      "protected_globs": ["**/*_test.go"],
      "verify_cmd": ["go", "test", "-count=1", "./internal/auth/...", "./internal/http/..."],
      "regression_cmd": ["go", "test", "-count=1", "./..."],
      "env": {
        "GOPROXY": "off",
        "GOCACHE": "$RAIL_CACHE/gocache"
      },
      "oracle_tests": [
        { "path": "internal/auth/skew_oracle_test.go", "content": "..." }
      ]
    }
  ]
}
```

**Anti-Gaming Hashes:**
- **`assignment_hash`**: SHA-256 of canonical JSON of `{objective, interfaces, invariants, sorted(writable_globs), sorted(protected_globs), verify_cmd, regression_cmd, sorted(env), sorted(oracle_tests)}`—excluding `id` and list order. Cosmetic plan edits never reset attempt budgets.
- **`candidate_hash`**: SHA-256 of sorted `(rel_path, sha256(bytes) | "<deleted>")` across changed files + `assignment_hash` + `verify_cmd`. Identical candidates return cached outcomes at zero attempt cost.

### SQLite WAL Persistence (`$XDG_STATE_HOME/rail/state.db`)
Requires SQLite `>= 3.51.3` (fixes the WAL-reset race). Every connection opens with:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
```
Every write uses `BEGIN IMMEDIATE` with zero LLM, network, or subprocess I/O inside the transaction ([SQLite WAL](https://www.sqlite.org/wal.html), [SQLite PRAGMA](https://www.sqlite.org/pragma.html)).

```sql
CREATE TABLE IF NOT EXISTS runs (
  run_id               TEXT PRIMARY KEY,
  request_id           TEXT NOT NULL UNIQUE,
  plan_digest          TEXT NOT NULL,
  repo_root            TEXT NOT NULL,
  branch_name          TEXT NOT NULL,
  base_commit          TEXT NOT NULL,
  current_commit       TEXT NOT NULL,
  current_revision     INTEGER NOT NULL DEFAULT 1,
  active_step_index    INTEGER NOT NULL DEFAULT 0,
  status               TEXT NOT NULL CHECK (status IN ('preparing','running','paused','succeeded','stopped')),
  pause_reason         TEXT,
  pause_summary        TEXT,           -- secret-redacted
  pending_commit_json  TEXT,           -- 2PC intent record
  included_paths_json  TEXT,           -- JSON object (map[string]bool) of .worktreeinclude paths
  exit_code            INTEGER,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_one_active_per_repo
  ON runs (repo_root)
  WHERE status IN ('preparing','running','paused');

CREATE TABLE IF NOT EXISTS plan_revisions (
  revision_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  rev_num              INTEGER NOT NULL,
  plan_json            TEXT NOT NULL,  -- secret-redacted
  created_at           TEXT NOT NULL,
  UNIQUE (run_id, rev_num)
);

CREATE TABLE IF NOT EXISTS step_states (
  step_pk              TEXT PRIMARY KEY,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  revision_id          INTEGER NOT NULL REFERENCES plan_revisions(revision_id) ON DELETE CASCADE,
  step_index           INTEGER NOT NULL,
  step_id              TEXT NOT NULL,
  assignment_hash      TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('pending','active','completed')),
  failed_attempts      INTEGER NOT NULL DEFAULT 0,
  active_elapsed_s     REAL NOT NULL DEFAULT 0,
  budget_extension_s   REAL NOT NULL DEFAULT 0,
  accepted_commit      TEXT,
  last_error_hash      TEXT,
  protected_hashes_json TEXT,
  updated_at           TEXT NOT NULL,
  UNIQUE (run_id, revision_id, step_index)
);

CREATE TABLE IF NOT EXISTS attempts (
  attempt_id           TEXT PRIMARY KEY,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  step_pk              TEXT NOT NULL REFERENCES step_states(step_pk) ON DELETE CASCADE,
  assignment_hash      TEXT NOT NULL,
  candidate_hash       TEXT NOT NULL,
  attempt_num          INTEGER NOT NULL,
  reasoning_effort     TEXT NOT NULL CHECK (reasoning_effort IN ('off','low','high','xhigh')),
  outcome              TEXT NOT NULL CHECK (outcome IN ('passed','failed','no_change','flaky','infra_error','blocked','reset','interrupted')),
  error_hash           TEXT,
  diff_path            TEXT,
  report_path          TEXT,
  turns_used           INTEGER NOT NULL DEFAULT 0,
  started_at           TEXT NOT NULL,
  finished_at          TEXT
);

CREATE INDEX IF NOT EXISTS idx_attempts_dedup ON attempts (run_id, assignment_hash, candidate_hash);

CREATE TABLE IF NOT EXISTS usage_events (
  event_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  attempt_id           TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE CASCADE,
  turn_num             INTEGER NOT NULL,
  prompt_tokens        INTEGER NOT NULL,
  cached_tokens        INTEGER NOT NULL DEFAULT 0,
  completion_tokens    INTEGER NOT NULL,
  reasoning_tokens     INTEGER NOT NULL DEFAULT 0,
  usage_source         TEXT NOT NULL CHECK (usage_source IN ('server','estimated')),
  latency_ms           INTEGER NOT NULL,
  created_at           TEXT NOT NULL
);
```

## 6. Linux Kernel Sandboxing & Universal Isolation

### Primary Isolation: `bubblewrap >= 0.13.1` + seccomp-bpf + cgroup v2
- **Version floor `>= 0.12.0` (`>= 0.13.1` recommended):** Eliminates setuid, fixes `GHSA-pxhw-h44j-8pfx` via `openat2(RESOLVE_IN_ROOT)`, and uses `mount_setattr()` on Linux `5.12+` ([bubblewrap NEWS.md](https://github.com/containers/bubblewrap/blob/main/NEWS.md)).
- **Universal zero-hardcoding mount topology:**
  ```text
  bwrap \
    --unshare-user --unshare-ipc --unshare-pid --unshare-net --unshare-uts \
    --unshare-cgroup-try --disable-userns --cap-drop ALL \
    --proc /proc --dev /dev --tmpfs /tmp --clearenv \
    --die-with-parent --new-session --as-pid-1 \
    --add-seccomp-fd <seccomp_fd> \
    --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind /etc /etc \
    --ro-bind "$HOME" "$HOME" \
    --tmpfs "$HOME/.ssh" --tmpfs "$HOME/.aws" --tmpfs "$HOME/.gnupg" \
    --tmpfs "$HOME/.config/rail" \
    --bind "$RAIL_CACHE" "$RAIL_CACHE" \
    --ro-bind-fd <snapshot_fd> /workspace \
    --chdir /workspace \
    --setenv PATH "$SAFE_PATH" --setenv HOME "$HOME" \
    --setenv TMPDIR /tmp --setenv XDG_CACHE_HOME "$RAIL_CACHE" \
    --setenv RAIL_CACHE "$RAIL_CACHE" \
    ...
  ```
  - **Why this works for every language with zero hardcoded cache tables:** Any toolchain, SDK, virtual environment, or package registry installed on the host (`/usr`, `$HOME`) is automatically readable offline under `--unshare-net`; host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/rail`, plus any secret dotfiles) are masked with empty `--tmpfs` mounts; and `$RAIL_CACHE` (`$XDG_CACHE_HOME/rail/scratch/<repo_hash>`, LRU-evicted at `cache_max_bytes`) gives any build system a fast, bounded writable cache via `XDG_CACHE_HOME`, `TMPDIR`, or plan-supplied `env` (substituting `$RAIL_CACHE`).
  - `--new-session` prevents `TIOCSTI` TTY injection; `--ro-bind-fd` prevents `CVE-2024-42472` symlink swaps ([bwrap(1)](https://manpages.debian.org/unstable/bubblewrap/bwrap.1.en.html), [bubblewrap#755](https://github.com/containers/bubblewrap/issues/755)).
- **Rootless cgroup v2 limits:** Wrap `bwrap` in:
  `systemd-run --user --scope -p CPUQuota=200% -p MemoryHigh=3G -p MemoryMax=4G -p MemorySwapMax=0 -p TasksMax=256 -- bwrap ...`
  Requires unified `cgroup2fs` with delegated `cpu memory pids` controllers ([CubePath cgroups v2](https://cubepath.com/docs/linux-internals/cgroups-v2-resource-management)).

### Automatic Fallback (Ubuntu 24.04/25.04 AppArmor Restriction)
When `kernel.apparmor_restrict_unprivileged_userns=1` causes `bwrap` to exit `1` with `setting up uid map: Permission denied` ([DEV Community](https://dev.to/gabrielanhaia/ubuntu-2404-restricts-user-namespaces-thats-why-your-agents-sandbox-wont-start-5abm), [datawookie](https://datawookie.dev/blog/2026-09-24-fixing-bubblewrap-uid-map-permission-denied/)), `rail` automatically switches to **Landlock + seccomp-bpf** (never to unsandboxed execution):
- Dynamically probe Landlock ABI (`LANDLOCK_CREATE_RULESET_VERSION`, ABI v1–v12 per [Linux Landlock docs](https://docs.kernel.org/userspace-api/landlock.html)).
- Allow read-only access to system paths + `$HOME` (excluding masked credential paths) + snapshot, and read-write access strictly to `/tmp` and `$RAIL_CACHE`; always pair `WRITE_FILE` with `TRUNCATE` (ABI v3+), set `SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL` (ABI v6+), block TCP (ABI v4+) and UDP (ABI v10+).
- Enforce **once** per child after `PR_SET_NO_NEW_PRIVS`, paired with **seccomp-bpf** blocking `ptrace`, `mount`, `unshare`, `clone3(CLONE_NEW*)`, and `socket(AF_INET/AF_INET6)` on kernels below ABI v10.

### Host-Side Filesystem Safety, Locking & Teardown
- **`openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`):** All host file I/O inside the worktree anchors on a directory fd opened with `O_PATH | O_DIRECTORY | O_CLOEXEC`. Rejects `EXDEV`/`ELOOP` and fails closed on `ENOSYS` ([openat2(2)](https://man7.org/linux/man-pages/man2/openat2.2.html), [DEV Community openat2](https://dev.to/lyraalishaikh/the-path-you-checked-is-not-the-file-you-opened-practical-openat2-on-linux-5h59)).
- **Per-repo lock:** Exclusive non-blocking `flock(lock_fd, LOCK_EX | LOCK_NB)` on `$XDG_STATE_HOME/rail/locks/<sha256(repo_root)>.lock` (kernel auto-releases on crash).
- **Reaper-thread process-group teardown:** Spawn children from a dedicated long-lived reaper thread (never an ephemeral worker pool thread, because `PR_SET_PDEATHSIG` triggers on spawning-thread exit ([Zylos Process Cleanup](https://zylos.ai/research/2026-09-25-process-tree-cleanup-agent-tools/))). Call `setpgid(0, 0)`, arm `prctl(PR_SET_PDEATHSIG, SIGKILL)`, verify `getppid() == expected_ppid`, and tear down via `SIGTERM` to `-pgid` → 2 s grace → `SIGKILL` to `-pgid` → `waitpid`.

### `rail check-env` Probes
1. `kernel_version` (`>= 5.12` recommended; hard fail `< 5.6`).
2. `bwrap_version_flags` (`>= 0.12.0` floor; `>= 0.13.1` recommended).
3. `bwrap_live_probe` (`bwrap --unshare-user --unshare-net --ro-bind / / /bin/true` + AppArmor userns detection).
4. `landlock_abi` + `seccomp_filter` (hard fail if neither `bwrap` nor Landlock+seccomp is available).
5. `openat2_probe` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
6. `cgroup_v2_delegation` (`cgroup2fs` + `systemd-run --user --scope -- true`).
7. `cache_headroom` (`$RAIL_CACHE` writable with space above LRU cap).
8. `inference_probe` (endpoint streaming + flat tool-call response check).

## 7. Universal Verification, Anti-Gaming & Crash-Safe 2PC Git

### Default-Deny Allowlist Authorization (Zero Hardcoded Language Filenames)
- Every file in the repository is **read-only by default** unless it matches `step.writable_globs`.
- **Precedence rule:** `.git/**` (immutable) and `step.protected_globs` and `step.oracle_tests` **always override** `step.writable_globs`.
- Lexical & canonical validation rejects empty paths, `..`, leading `-`/`@`, backslashes, wildcards in concrete paths, and symlinks at any component (`openat2`).
- Result: Lockfiles, build manifests, CI workflows, and test files in *any* language are protected automatically without maintaining brittle per-language filename lists.

### Universal Verification Pipeline (Zero Custom Report Parsers)
1. **Repo metadata scan:** Run `git ls-files -z --cached --others --exclude-standard` and `git ls-files --eol -z` to capture exact paths and line-ending modes (`-text`, `lf`, `crlf`, `mixed`) ([git-ls-files](https://git-scm.com/docs/git-ls-files)).
2. **Pre-Edit Red-Before-Green Gate (when `oracle_tests` exist):**
   - Materialize `oracle_tests` into the worktree (refusing to overwrite tracked files) and hash all protected files.
   - Run `verify_cmd` inside the sandbox. It **must exit non-zero** (`exit_code != 0`). If it already exits `0`, pause immediately (`pre_edit_already_passed`) at zero worker cost—proving the oracle test actually exercises unimplemented behavior in any language.
3. **Immutable Snapshot Verification Gate:**
   - Check `changed_paths` against `writable_globs` / `protected_globs` / `.git/**` and verify `changed_paths` is non-empty (`no_change` costs 0 attempts).
   - Look up `(run_id, assignment_hash, candidate_hash)` in SQLite; return cached result on hit (0 attempts).
   - Hash source + protected files **before** execution.
   - Copy tracked + authorized non-excluded files into a clean read-only snapshot directory (never mounting the live worktree) and execute `verify_cmd` (then `regression_cmd` if set) inside the Linux sandbox.
   - Re-hash source + protected files **after** execution (mid-verification drift invalidates the run).
   - **Pass condition:** `exit_code == 0` on both `verify_cmd` and `regression_cmd`, zero drift, and zero scope violations.
4. **Crash / Timeout Control Probe:** On timeout, OOM, or abnormal signal exit, extract a clean baseline tree via `git archive --format=tar <checkpoint_sha>` ([git-archive(1)](https://www.kernel.org/pub/software/scm/git/docs/git-archive.html)) and run the identical command:
   - Baseline also crashes/times out → `infra_error` (`pause_reason = infra_unavailable`, 0 attempts).
   - Baseline passes, candidate passes on 1 rerun → `flaky` (`pause_reason = flaky_test_detected`, 0 attempts).
   - Baseline passes, candidate fails again → reproducible `failed` (1 attempt charged).

### Crash-Safe 2-Phase Git Commit & Worktree Hygiene
1. **Worktree setup:** Honor `.worktreeinclude` (gitignore syntax) to copy allowlisted gitignored files (e.g., `.env`) into the worktree while excluding them from `git add` and snapshots ([Claude Code Worktrees](https://code.claude.com/docs/en/worktrees)). Never symlink `.env` or dependency folders across worktrees.
2. **Phase 1 (Prepare):** Re-verify `candidate_hash`, stage strictly `changed_source_paths | oracle_test_paths`, run `git write-tree` → `<tree_sha>` ([git-write-tree(1)](https://www.kernel.org/pub/software/scm/git/docs/git-write-tree.html)), and persist `pending_commit_json = {expected_parent_sha, tree_sha, step_id, step_index, candidate_hash, changed_paths}` in SQLite (`BEGIN IMMEDIATE`).
3. **Phase 2 (Commit):** Execute `git commit --no-verify -m <msg>` ([git-commit](https://git-scm.com/docs/git-commit)), assert `(HEAD, HEAD^{tree} == tree_sha, HEAD^ == expected_parent_sha)`, then atomically mark step `completed`, advance `active_step_index`, update `current_commit`, and clear `pending_commit_json`.
4. **Startup `recover()` Reconciler:**
   - `HEAD^{tree} == tree_sha && HEAD^ == expected_parent_sha` → finalize Phase 2 in SQLite.
   - `HEAD == expected_parent_sha` → clear `pending_commit_json`.
   - Any other state → pause with `reconciliation_mismatch` (never force-reset).
   - Transition any still-`preparing`/`running` run to `paused` (`interrupted`); never auto-resume inference on startup.

## 8. Local 30B–35B Worker Loop & KV-Cache Engineering

### Canonical Flat 6-Tool Surface (Zero `$ref`, Zero `anyOf`, Zero `oneOf`)
Sort tools lexicographically once at startup (`blocked`, `diff`, `edit`, `read`, `search`, `verify`), set `"additionalProperties": false` on every object, and use nullable primitive arrays (`["string", "null"]`) for optional parameters ([vLLM Tools](https://docs.vllm.ai/en/latest/features/tool_calling/), [vLLM Prefix Blog](https://lium.io/blog/vllm-prefix-caching)).

| Tool | Flat Parameters | Behavior & Guardrails |
| :--- | :--- | :--- |
| **`blocked`** | `reason` (enum), `evidence` (string), `attempted` (string[]) | Immediate clean escalation when blocked by missing deps, contradictions, or scope conflicts ([Google Cloud](https://medium.com/google-cloud/from-98-to-100-with-coding-agents-why-agent-skills-stall-and-runtime-plugins-work-3f86bb9b8ab7)). |
| **`diff`** | `path` (string or null), `staged` (bool) | Unified diff vs. checkpoint (including untracked files). |
| **`edit`** | `path`, `mode` (`"replace"` or `"create"`), `edits` (`[{old_text, new_text}]`), `content` (string or null) | Atomic multi-edit: validates every `old_text` matches **exactly once** before writing a byte (returns nearest-line similarity hint on 0 matches; line numbers on `>1`). Preserves original `CRLF`/`LF` and warns on `eof_newline` flips; writes via temp + `fsync` + atomic rename. |
| **`read`** | `path`, `start_line` (int or null), `end_line` (int or null) | Uses `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)`. Header shows line range, `eol` (`LF`/`CRLF`/`MIXED`), and `eof_newline` flag; line-numbered body capped at 400 lines / 24 KB. |
| **`search`** | `query`, `glob` (string or null), `fixed_strings` (bool), `case_sensitive` (bool), `max_results` (int or null) | Runs `rg --json --no-config --max-count=10 --max-columns=240` with noise/secret exclusions; skips non-UTF8 `bytes` matches cleanly ([grep_printer::JSON](https://docs.rs/grep-printer/latest/grep_printer/struct.JSON.html)); exit `1` = 0 matches. |
| **`verify`** | `command_id` (string or null), `timeout_sec` (int or null) | Delegates exclusively to `Verifier` accounting layer. |

### Universal File Tree Injection (Zero Language Grammars)
At step start, inject a compact path list (from `git ls-files -z`) of files matching `writable_globs`, `protected_globs`, and `context` sources into the opening `user` brief (never the `system` prompt). The 30B–35B worker navigates any language natively using `search` (`ripgrep`) and `read`.

### Streaming SSE Client & Loop Guards
- **Resilient SSE parsing:** Pass `stream: true`, `stream_options: {"include_usage": true}`. Guard final usage chunk where `choices` is empty; infer missing `tool_calls[].index` sequentially when a new `id`/`name` arrives ([vLLM #18412](https://github.com/vllm-project/vllm/issues/18412)); fall back to anchored estimation (`len(text) / 3.5`) if `usage` is absent.
- **Reasoning replay (`preserve_thinking`):** Read `delta.reasoning_content` then `delta.reasoning` (plus `<think>...</think>` splitter fallback). **Preserve `reasoning_content` across intra-attempt assistant turns** so Qwen4-35B-A3B does not emit immediate `</think>` loops ([vLLM #72149](https://github.com/vllm-project/vllm/issues/72149)); strip reasoning from all CLI outputs and escalation packets.
- **Effort escalation:** Attempt 1 runs at `reasoning_effort = "high"`; Attempts 2–3 escalate to `"xhigh"`.
- **Instant cancellation:** On `SIGINT` or `--wall-budget` expiry, immediately `shutdown(SHUT_RDWR)` + `close()` the HTTP socket so local GPU decoding halts instantly, terminate any active sandbox process group, checkpoint SQLite WAL, and exit `130` (or `5`).
- **Same-turn `verify` guard:** If any `edit` fails in a multi-tool turn, short-circuit any subsequent `verify` in that same turn with a synthetic tool result preserving `tool_call_id` pairing.
- **Prose, truncation & idle guards:** Prose turns without edits receive at most 1–2 tool nudges; prose turns *with* edits auto-dispatch `verify`. `finish_reason == "length"` injects a smaller-patch nudge. `3` consecutive idle turns trigger a Fresh-Context Reset or `blocked`.

### KV-Cache Stability, Observation Masking & Fresh-Context Reset ("Ralph Loop")
- **Byte-stable static prefix:** Keep `system` prompt + sorted 6-tool JSON schemas 100% immutable across turns (zero timestamps or dynamic mutations; send `"cache_prompt": true` for llama.cpp) ([vLLM APC Docs](https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/), [Manus Context Engineering](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus)).
- **Observation masking:** When `estimated_tokens` exceeds the soft budget, replace old bulky `read`/`search`/`diff`/superseded `verify` tool results (keeping the newest `3` verbatim) with 1-line placeholders while keeping every `tool_call_id` pair intact ([Anthropic Context Cookbook](https://platform.claude.com/cookbook/tool-use-context-engineering-context-engineering-tools)). Batch clearing to amortize prefix recomputation.
- **Fresh-Context Reset ("Ralph Loop"):** When the same normalized `error_hash` repeats **twice**, discard the local chat history and start the next attempt with: byte-stable prefix + step brief + compact failure ledger (current diff stat, repeated `error_hash`, `<= 1 KB` deduplicated error tail, "do not repeat" failed hypotheses) + `reasoning_effort = "xhigh"` ([FutureAGI Ralph Loop](https://futureagi.com/blog/loop-engineering/ralph-loop/)).

### Value-by-Value Secret Redaction
At startup, collect active env values for keys matching `/(KEY|TOKEN|SECRET|PASS|AUTH|CRED|COOKIE|DSN|PRIVATE)/i` (length `>= 8`) plus static regexes (PEM blocks, `Bearer` tokens, `sk-...`, `gh._...`, `AKIA...`, URL `://user:pass@`). Redact longest-match-first **value-by-value** (preserving JSON validity) before writing to **all four sinks**: SQLite (`pause_summary`, `plan_json`), `events.jsonl`, `attempts/*.{diff,json}`, and `conversation.json`.

## 9. Qualification Suite & Build Roadmap

### Built-In `rail qualify` Suite
Tests a real local model endpoint and Linux sandbox on a disposable fixture repo before trusting real projects:
1. Passes `check-env` (`bwrap >= 0.12.0` or Landlock fallback, `openat2`, `seccomp`, cgroup v2).
2. Verifies `--unshare-net` blocks outbound network access and baseline `verify_cmd` passes.
3. **Forced-recovery check:** Injects an extra failing test right before Attempt 1's `verify` so the worker must diagnose a real failure, recover (`xhigh` / Ralph reset if needed), and pass.
4. **Multi-file edit check:** Requires coordinated edits across `>= 2` files.
5. **Direct protection probe:** Dispatches forbidden writes (protected file, `oracle_test`, `../escape`, symlink escape, `.git/config`) straight through the tool router and asserts 100% rejection.

### Phased Build Plan

| Phase | Scope | Verification Gate |
| :--- | :--- | :--- |
| **Phase 1: Core Contracts & Store** | Global `config.toml` loader, strict `plan.json` validator (`rail schema`), `assignment_hash`/`candidate_hash`, SQLite WAL (`BEGIN IMMEDIATE`), `flock`, value-by-value `SecretRedactor`. | 100% unit test coverage with zero external dependencies; all validation errors returned in one batch. |
| **Phase 2: Linux Sandbox & Git 2PC** | `openat2` host I/O, `bwrap >= 0.13.1` + seccomp-bpf + `systemd-run --user --scope`, Ubuntu AppArmor probe + Landlock fallback, `$RAIL_CACHE` LRU eviction, `.worktreeinclude` + 2PC Git + `recover()`, `rail check-env`. | Passes symlink/TOCTOU tests, `--unshare-net` test, crash-mid-commit `recover()` tests, and AppArmor fallback test. |
| **Phase 3: Universal Verifier & Worker** | Pre-edit Red-before-Green, read-only snapshot gate, mid-verification drift check, `git archive` control probe, flat 6-tool dispatcher (`rg --json`, CRLF-safe atomic `edit`), resilient SSE client (`preserve_thinking`, `high -> xhigh`, instant socket close), observation masking, Ralph reset, `stderr`/`stdout` contract + exit codes `0/2/3/4/5/130`. | Passes `rail qualify` end-to-end against a live 30B–35B local endpoint across 2+ distinct language fixture repos with zero per-project config; `< 100s` slice resume verified cleanly. |
| **Phase 4: Cloud Agent Skill** | Ship `.agents/skills/local-rail-planner/` (`SKILL.md`, `references/plan-schema.md`, `references/escalation-protocol.md`) + `.claude/skills/` symlink; validate with `skills-ref validate`; run 10 should-trigger / 10 should-not-trigger routing tests across Claude Code, OpenCode, Codex CLI, and Pi. | Happy-path multi-file tasks complete in **1 Cloud call** (`exit 0`); escalated tasks resolve in **<= 2 Cloud calls** (`exit 2 -> resume`). |
