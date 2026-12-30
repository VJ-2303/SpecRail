# `rail` (SpecRail)

Deterministic, zero-config, Linux-native hybrid coding harness that delegates scoped multi-file implementation and compile/test loops to a local 30B–35B OpenAI-compatible coding model while keeping planning, invariants, and escalation in a Cloud agent.

Commits are created on an isolated branch (`rail/<run_id>`) using a disposable Git worktree and 2PC commit flow—your active checkout is never modified.

## Prerequisites (Linux)

- Linux kernel `>= 5.12` recommended (`>= 5.6` hard floor)
- Go `1.27+` with CGO enabled (`CGO_ENABLED=1`)
- `git` and `ripgrep` (`rg`)
- `bubblewrap` (`bwrap`) and `libseccomp-dev` (Landlock + seccomp fallback is supported if user namespaces are restricted)
- A local OpenAI-compatible inference server (e.g., vLLM or llama.cpp) serving a 30B–35B coding model

## Configuration (`~/.config/rail/config.toml`)

Config lives strictly outside all repositories (`rail` refuses any config that resolves inside a target repo).

```toml
schema_version = 1

[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "<your-model-id>"
# api_key_env = "RAIL_LLM_API_KEY"   # Optional; read from env, never persisted

# Optional overrides (documented defaults shown):
# context_window = 131072
# max_output_tokens = 8192
# timeout_s = 120
# attempt1_reasoning_effort = "high" # Allowed: off, low, high, xhigh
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

## Install & Verify

```bash
# Build and install rail to ~/.local/bin (override with PREFIX= or INSTALL_DIR=)
make install

# Probe sandbox backend, host tools, SQLite version, config, and inference endpoint
rail check-env

# Run the disposable-repo end-to-end qualification suite against your local model
rail qualify
```

## Cloud Agent Skill Symlink

The canonical skill lives in `.agents/skills/local-rail-planner/` and is symlinked into `.claude/skills/`:

```bash
ln -s ../../.agents/skills/local-rail-planner .claude/skills/local-rail-planner
```

(This symlink is already checked into this repository.)

## Commands

| Command | Description |
| :--- | :--- |
| `rail run <plan.json> [--json] [--wall-budget 100s] [--max-steps 0]` | Execute a `plan.json` contract in an isolated worktree on branch `rail/<run_id>`. |
| `rail resume <run_id> [--plan <updated.json>] [--extend-budget 0] [--wall-budget 100s] [--json]` | Resume a paused or checkpointed run (completed steps are immutable). |
| `rail inspect [<run_id>] [--step -1] [--attempt 0] [--page 1] [--page-size 120] [--json]` | List recent runs (when `<run_id>` is omitted) or inspect step states, usage, diffs, and attempt reports. |
| `rail check-env [--json]` | Run Linux sandbox, host tool (`git`, `rg`), config, SQLite version, and inference readiness probes. |
| `rail qualify [--json]` | Run the built-in disposable-repo qualification suite (network isolation, protection probe, pre-edit red, forced recovery). |
| `rail schema` | Print the canonical Draft 2020-12 JSON Schema for `plan.json`. |

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (all steps verified and committed on `rail/<run_id>`, or probe/inspect succeeded). |
| `2` | Paused with a bounded `EscalationPacket` on `stdout` (`pre_edit_already_passed`, `oracle_conflict`, `scope_violation`, `worker_blocked`, `idle_loop`, `no_change_loop`, `max_attempts_exhausted`, `reconciliation_mismatch`, `mid_verification_drift`). |
| `3` | Invalid CLI args, invalid `plan.json`, secret detected in plan, duplicate `request_id`, or `not_found`. |
| `4` | Infrastructure, sandbox, dirty checkout, missing config/tool, or commit failure. |
| `5` | Checkpointed budget pause (`--wall-budget`, `--max-steps`, or `step_budget_exceeded`). Resume with `rail resume`. |
| `130` | Interrupted (`SIGINT` / `SIGTERM`); state checkpointed cleanly. |

## Development

```bash
make check      # go vet, go test, and schema-check against plan-schema.md
make test-race  # race detector test run
make lint       # golangci-lint run
```
