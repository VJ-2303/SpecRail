# SpecRail (`rail`)

**Deterministic, Linux-native hybrid coding harness** that delegates scoped multi-file implementation and iterative compile/test loops to a local 30B–35B OpenAI-compatible coding model—while keeping planning, invariants, and escalation in your Cloud agent.

Every run executes inside an isolated Git worktree on branch `rail/<run_id>` with kernel-enforced Linux sandboxing, atomic 2PC commits, strict secret redaction, and bounded machine-readable escalation packets. Your active checkout is never touched.

---

## Why SpecRail?

Cloud frontier agents excel at architecture, decomposition, and edge-case reasoning, but burn huge token budgets on repetitive edit → compile → test → fix loops. Local 30B–35B models excel at those tight loops when given a clean harness, warm KV cache, and hard verification gates.

| Responsibility | Cloud Agent (Planner) | `rail` + Local 30B–35B Model (Worker) |
| :--- | :--- | :--- |
| Architecture, interfaces, invariants | Owns | Follows contract |
| Multi-file edits & compile/test loops | Delegates via `plan.json` | Executes autonomously |
| Verification & scope enforcement | Declares `writable_globs`, `protected_globs`, `verify_cmd`, optional `oracle_tests` | Enforces via Linux sandbox + SHA-256 digests |
| Escalation on genuine blockers | Receives bounded `<= 12 KB` JSON packet (`exit 2`) | Stops cleanly instead of looping |
| Repository safety | Active checkout stays untouched | Commits only verified diffs to `rail/<run_id>` via 2PC |

### Key Features

- **Zero-trust Linux verification sandbox:** `bubblewrap` (`--unshare-net`, `--cap-drop ALL`, `--disable-userns`, `--tmp-overlay`, optional rootless cgroup v2 limits via `systemd-run --user --scope`), with automatic `Landlock + seccomp-bpf` fallback (always blocking `AF_INET`/`AF_INET6` so MPTCP, RAW, ICMP, and SCTP stay blocked too).
- **Pre-edit Red-before-Green & anti-reward-hacking:** Materializes optional `oracle_tests` via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, verifies `verify_cmd` fails before letting the worker edit, monitors protected/oracle digests before and after every gate, and runs a clean baseline control probe on timeouts/OOMs/signals.
- **KV-cache-first local worker loop:** Byte-stable system prompt and lexicographically sorted flat 6-tool surface (`blocked`, `diff`, `edit`, `read`, `search`, `verify`), pinned `reasoning_effort` per warm session, reasoning replay (`preserve_thinking`), hysteresis-based observation masking (preserving the latest `verify` output and clearing stale reasoning blocks oldest-first), and fresh-context Ralph resets when the same normalized `error_hash` repeats twice.
- **Multi-language & cross-Linux out of the box:** Works with Go, Python, Rust, C/C++, JavaScript/TypeScript, Java, Ruby, and any project with a deterministic CLI test command. Handles user-dir toolchains (`mise`, `asdf`, `cargo`, `nvm`, `pyenv`, `rbenv`, `sdkman`, etc.), split-`/usr` distros (Alpine), NixOS (`/nix/store`), `/opt` installs (including CI runner tool caches), `HOME=/` containers, tracked symlinks, git submodules, CRLF/MIXED line endings, and non-English locales.
- **Crash-safe persistence & secret hygiene:** Pure-Go SQLite (`WAL`, single-writer `BEGIN IMMEDIATE`, read-only `inspect` pool), atomic `CreateRunWithPlan` / `ApplyPlanRevision` transactions, 2PC Git commits with startup reconciliation, repo-scoped `flock` locking, and value-by-value secret redaction across logs, artifacts, SQLite, diffs, and `stdout` packets.
- **Instant cancellation & resilient streaming:** Cancelling a turn sends `shutdown(SHUT_RDWR)` directly on the dedicated TCP socket to stop local GPU decoding immediately. Retries transient HTTP `429`/`502`/`503`/`504` and pre-delta transport errors while respecting `Retry-After`. Detects HTTP-200 SSE `{"error": ...}` frames and mid-event EOF truncation.

---

## Architecture

```mermaid
flowchart LR
    Planner["Cloud Agent\n(writes plan.json)"] -->|"rail run / resume --json"| CLI["rail Coordinator\n(repo flock + SQLite WAL)"]
    CLI -->|"isolated branch\nrail/<run_id>"| WT["Git Worktree\n(openat2-anchored I/O)"]
    CLI <-->|"streaming SSE\n(KV-cache prefix stable)"| LLM["Local 30B-35B Endpoint\n(OpenAI-compatible /v1)"]
    CLI --> Worker["Flat 6-Tool Worker\nblocked | diff | edit\nread | search | verify"]
    Worker -->|"edits within\nwritable_globs"| WT
    Worker -->|"immutable snapshot"| Verifier["Verifier Gate\npre-edit red -> verify_cmd\n-> regression_cmd -> drift check"]
    Verifier --> Sandbox["Linux Sandbox\nbwrap + cgroup v2\n(or Landlock + seccomp)"]
    Verifier -->|"verified 2PC commit"| Branch["rail/<run_id>"]
    CLI -->|"exit 0 / 2 / 3 / 4 / 5 / 130"| Planner
```

---

## Prerequisites (Linux)

| Dependency | Requirement | Notes |
| :--- | :--- | :--- |
| Kernel | Linux `>= 5.12` recommended (`>= 5.6` hard floor) | `openat2` required for host I/O; Landlock ABI `v1–v11` supported for fallback |
| Go | Go `1.27.5+` with `CGO_ENABLED=1` | Required for `libseccomp-golang` |
| Host tools | `git >= 2.25`, `ripgrep` (`rg`) | Verified by `rail check-env` |
| Sandbox libs | `bubblewrap` (`bwrap`), `libseccomp-dev` | Falls back to `Landlock + seccomp-bpf` if unprivileged userns is restricted (e.g., AppArmor) |
| Resource limits (optional) | Rootless cgroup v2 + `systemd-run --user --scope` | Defaults: 200% CPU, 3 GiB soft / 4 GiB hard RAM, `MemorySwapMax=0`, 256 tasks |
| Inference server | OpenAI-compatible `/v1/chat/completions` streaming endpoint | e.g., vLLM or llama.cpp serving a 30B–35B tool-calling coding model |

---

## Quickstart

### 1. Install `rail`

```bash
git clone https://github.com/VJ-2303/SpecRail.git
cd SpecRail
make install   # builds and installs bin/rail -> ~/.local/bin/rail (override PREFIX= or INSTALL_DIR=)
```

### 2. Configure `~/.config/rail/config.toml`

Config lives strictly outside all repositories (`rail` refuses any config that resolves inside a target repo). API keys are read from the environment variable named by `api_key_env` and are never stored in SQLite, logs, artifacts, or `plan.json`.

```toml
schema_version = 1

[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "<your-model-id>"
api_key_env = "RAIL_LLM_API_KEY"   # Optional; omit if endpoint needs no auth

# Optional overrides (defaults shown):
# context_window = 131072
# max_output_tokens = 16384
# timeout_s = 120
# attempt1_reasoning_effort = "high"   # Allowed: off, low, high, xhigh
# retry_reasoning_effort = "xhigh"
# mirror_effort_in_chat_template_kwargs = false
# preserve_thinking = true

# [inference.sampling]
# temperature = 1.0
# top_p = 0.95
# top_k = 64

# [budgets]
# max_failed_attempts = 3
# step_active_budget_s = 900
# max_idle_turns = 3
# cache_max_bytes = 10737418240
```

> Tip: `rail` honors `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` for the inference endpoint while keeping sandboxed verification commands completely offline.

### 3. Verify Environment & Qualify End-to-End

```bash
export RAIL_LLM_API_KEY="<your-key>"   # if api_key_env is set

rail check-env   # 11 checks: kernel, bwrap, Landlock/seccomp, openat2, cgroup v2, cache, inference, git/rg, config, SQLite/WAL
rail qualify     # disposable-repo suite: network isolation, 5/5 protection probe, pre-edit red, forced recovery
```

### 4. Run Your First Plan

Write a plan **outside** the tracked repo (e.g., `/tmp/rail-plan-example.json`):

```json
{
  "schema_version": 1,
  "request_id": "req_example",
  "base_commit": "<exact 40-char output of git rev-parse HEAD>",
  "goal": "Implement integer clamping helper and update callers.",
  "steps": [
    {
      "id": "impl-clamp",
      "objective": "Add Clamp(v, lo, hi int) int in mathutil/clamp.go and use it in config/parse.go.",
      "interfaces": ["func Clamp(v, lo, hi int) int"],
      "invariants": ["Returns lo when v < lo, hi when v > hi, and v otherwise."],
      "writable_globs": ["mathutil/clamp.go", "config/parse.go"],
      "protected_globs": ["**/*_test.go", "go.mod"],
      "verify_cmd": ["go", "test", "-count=1", "./mathutil/...", "./config/..."],
      "env": {
        "GOPROXY": "off",
        "GOCACHE": "$RAIL_CACHE/gocache"
      },
      "oracle_tests": []
    }
  ]
}
```

Run it from your clean Git checkout:

```bash
rail run /tmp/rail-plan-example.json --json --wall-budget 100s
```

On exit `0`, review or merge the isolated branch reported in `stdout` (`rail/<run_id>`). Your active branch remains untouched.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `rail run <plan.json> [--json] [--wall-budget 100s] [--max-steps 0]` | Validate and execute a `plan.json` contract in an isolated worktree on `rail/<run_id>`. |
| `rail resume <run_id> [--plan <updated.json>] [--extend-budget 0] [--wall-budget 100s] [--json]` | Resume a paused or checkpointed run. Completed steps are immutable; unchanged active steps carry budgets and protected hashes forward. |
| `rail inspect [<run_id>] [--step -1] [--attempt 0] [--page 1] [--page-size 120] [--json]` | List the 20 most recent runs (when `<run_id>` is omitted) or inspect step ledger, token/cache usage, paginated diffs, and attempt reports strictly read-only. |
| `rail check-env [--json]` | Run all 11 Linux sandbox, host tool (`git >= 2.25`, `rg`), config, SQLite/WAL/`openat2`, and inference readiness probes. |
| `rail qualify [--json]` | Run the built-in disposable-repo qualification suite against your live sandbox and local model. |
| `rail schema` | Print the canonical Draft 2020-12 JSON Schema for `plan.json`. |

### Semantic Exit Codes

| Exit Code | Meaning | Action |
| :---: | :--- | :--- |
| `0` | Success (all steps verified & committed on `rail/<run_id>`, or `check-env` / `qualify` / `inspect` succeeded) | Report branch & committed SHAs (or inspect output) |
| `2` | Paused with a bounded `<= 12 KB` `EscalationPacket` on `stdout` | Inspect packet (`pre_edit_already_passed`, `oracle_conflict`, `scope_violation`, `worker_blocked`, `idle_loop`, `no_change_loop`, `max_attempts_exhausted`, `reconciliation_mismatch`, `mid_verification_drift`), update plan, and `rail resume --plan ...` |
| `3` | Invalid CLI args, invalid `plan.json`, secret detected in plan, duplicate `request_id`, or `not_found` | Fix reported issues and re-run |
| `4` | Infrastructure, sandbox, dirty checkout, missing config/tool, or commit failure | Resolve the host/environment blocker |
| `5` | Checkpointed budget pause (`wall_budget_exceeded`, `max_steps_reached`, `step_budget_exceeded`) | Run `rail resume <run_id>` (add `--extend-budget 300` for `step_budget_exceeded`) |
| `130` | Interrupted (`SIGINT` / `SIGTERM`); progress checkpointed cleanly | Inspect or resume when ready |

---

## Worker Tool Surface

The local model interacts strictly through **6 flat, closed JSON tools** (`additionalProperties: false`, sorted lexicographically for deterministic KV-cache prefixes):

| Tool | Capabilities & Guardrails |
| :--- | :--- |
| `read` | Line-numbered slices up to `800` lines / `48 KB`; emits `next_start_line` on truncation; rejects binary (NUL), `.git/**`, and `.worktreeinclude` secret files; strips CR on CRLF display. |
| `search` | Ripgrep-backed search with `files_only=true` (path listing via `--files` / `--files-with-matches`), `context_lines` (`0–5`), `offset` pagination, automatic `--multiline` for unescaped `\n`/`\r` regexes, mandatory `!` exclusions for `.git`/`node_modules`/secrets, bounded stdout/stderr, and partial-result warnings. |
| `edit` | Atomic `replace` (exact unique match with auto-stripped read prefixes, safe uniform indent normalization, CRLF/MIXED-EOL preservation, edit receipts, and zero-subprocess syntax notes for Go/JSON/TOML/XML), `replace_all` (non-overlapping single-file rename), `create`, and `delete`—all strictly gated by `PolicyEngine` + `openat2`. |
| `diff` | Unified diff against step checkpoint (with filtered/capped untracked diffs, diff-stat header on truncation, and secret redaction). |
| `verify` | Runs `verify_cmd` (+ `regression_cmd` when `command_id` is `null`/`"verify"`), `"verify_only"`, or `"regression"` inside the offline sandbox (`timeout_sec`: default `120`, max `600`, bounded by step budget). |
| `blocked` | Structured escalation signal (`missing_dependency`, `contradictory_spec`, `scope_conflict`, `preexisting_failure`, `other`) when a step cannot proceed within scope. |

---

## Cloud Agent Skill Setup

The repo ships the canonical planner skill at [`.agents/skills/local-rail-planner/`](.agents/skills/local-rail-planner/) (with a checked-in symlink at `.claude/skills/local-rail-planner`).

To install it globally for your Cloud coding agents:

```bash
ln -s "$(pwd)/.agents/skills/local-rail-planner" ~/.agents/skills/local-rail-planner
ln -s "$(pwd)/.agents/skills/local-rail-planner" ~/.claude/skills/local-rail-planner
ln -s "$(pwd)/.agents/skills/local-rail-planner" ~/.gemini/config/skills/local-rail-planner
```

Reference docs bundled with the skill:
- [`references/plan-schema.md`](.agents/skills/local-rail-planner/references/plan-schema.md) — verified in CI against `rail schema`
- [`references/escalation-protocol.md`](.agents/skills/local-rail-planner/references/escalation-protocol.md) — compact escalation recovery playbook

---

## Security Model & Host Paths

- **Default-deny writes:** Every path written, created, or deleted must match `writable_globs` and must not match `protected_globs`, `oracle_tests`, or `.git/**`.
- **No shell strings:** `verify_cmd` and `regression_cmd` are executed directly as argv arrays (`sh -c`, `env -S`, and POSIX `+o ... -c` forms are rejected during validation).
- **Secret isolation:** Host credential dirs (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.azure`, `~/.config/{rail,gcloud,gh,op,...}`, keyring dirs, dotfiles like `.netrc`/`.npmrc`/`.pypirc`/`.git-credentials`) and custom `XDG_*` paths are masked in both `bwrap` and Landlock (even when symlinked or when `HOME=/`). Plans containing secrets are rejected with exact JSONPath diagnostics (`[secret_in_plan]`).
- **Host layout (XDG Base Directory spec):**
  - Config: `$XDG_CONFIG_HOME/rail/config.toml` (default `~/.config/rail/config.toml`)
  - State: `$XDG_STATE_HOME/rail/` (`state.db`, `worktrees/`, `runs/`, `locks/`)
  - Cache: `$XDG_CACHE_HOME/rail/` (LRU-evicted per repo up to `cache_max_bytes`, exposed inside the sandbox as `$RAIL_CACHE`)

---

## Troubleshooting

- **`bwrap` restricted by AppArmor (Ubuntu 24.04+/26.04):** `rail check-env` automatically falls back to `Landlock + seccomp-bpf` and reports `selected_backend=landlock`.
- **Exit `4` (`dirty_checkout`):** `rail` refuses to start on a dirty working tree and lists up to 10 dirty paths. Commit or stash changes first.
- **User-installed toolchains (`mise`, `cargo`, `nvm`, `pyenv`, `java`, CI `/opt/hostedtoolcache`):** Supported automatically; trusted `$HOME` toolchain dirs are appended after `DefaultSafePATH`, and resolved `argv[0]` toolchain roots outside `/usr` are mounted/allowed read-only when safe.
- **Exit `5` (`step_budget_exceeded`) on large Rust/C++/Go `-race` suites:** Resume with `rail resume <run_id> --extend-budget 300`, or raise `budgets.step_active_budget_s` in `~/.config/rail/config.toml`.
- **`sqlite_version` / `openat2` failure in `check-env`:** `rail` requires SQLite `>= 3.51.3` (bundled via pure-Go `modernc.org/sqlite`) and probes WAL + `openat2` directly inside `$XDG_STATE_HOME/rail`—avoid placing `XDG_STATE_HOME` on NFS/FUSE filesystems without WAL/flock support.

---

## Project Layout

| Package | Responsibility |
| :--- | :--- |
| `cmd/rail` | Single-threaded Landlock child trampoline and CLI entrypoint |
| `internal/cli` | `kong` subcommands, coordinator loop, 2PC commit, recovery, artifacts, and bounded JSON packets |
| `internal/config` | Strict TOML config loading, validation, out-of-repo enforcement, and XDG paths |
| `internal/inference` | OpenAI-compatible SSE client, `SHUT_RDWR` cancellation, retry logic, token estimation, `<think>` splitter |
| `internal/plan` | `plan.json` schema generation, strict validation, `PolicyEngine`, and canonical hashes |
| `internal/qualify` | Built-in disposable-repo qualification suite and protection probes |
| `internal/redact` | Value-by-value secret redaction (env trie, static patterns, RFC 3986 userinfo, JSONPath scanner) |
| `internal/sandbox` | Environment probes, `bwrap`/cgroup v2 runner, Landlock+seccomp fallback, process reaper, LRU cache |
| `internal/store` | Pure-Go SQLite WAL state store, atomic plan/run/step transactions, read-only `inspect` pool |
| `internal/verifier` | Pre-edit red-before-green, snapshot verification, mid-verification drift check, error hashing, control probes |
| `internal/worker` | Flat 6-tool router, edit matching/indent/syntax helpers, KV-stable prompts, observation masking, Ralph resets |
| `internal/workspace` | `flock` repo locking, `openat2`-anchored host I/O, Git worktrees, filtered diffs, and 2PC helpers |

---

## Development

```bash
make check       # go vet, go test, and schema-check against plan-schema.md
make test-race   # full race-detector suite across all 11 packages
make lint        # golangci-lint run
make schema-check # verify `rail schema` matches plan-schema.md byte-for-byte
make clean       # remove bin/, dist/, coverage.out
```

See [`docs/plan.md`](docs/plan.md) for the full design specification.
