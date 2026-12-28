# Pocket Guard

[![CI](https://github.com/zhrl55-svg/pocket-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/zhrl55-svg/pocket-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

**English** · [中文](README.md)

**Deterministic guardrails + an anti-false-claim verification gate + a tamper-evident audit ledger for AI coding agents** (Claude Code, Codex, Cursor, and your own).

Don't trust the model's self-report. Dangerous commands are blocked *before* execution by pure-function rules. "I fixed it, all tests pass" must be proven by actually running the tests. Every decision is written into a SHA-256 hash-chained ledger, so tampering is detected immediately.

- **No model in the loop.** Blocking rules and verification decisions are deterministic Python. Millisecond latency, zero extra model tokens.
- **Fail-closed.** Corrupt policy, unwritable ledger, malformed hook input — all denied, never silently allowed.
- **Cross-platform** (Windows / macOS / Linux). Hook I/O is binary UTF-8, immune to Windows GBK code pages and external `PYTHONIOENCODING`.

> 中文文档见 [README.md](README.md) · 中文版是主文档，本英文版与之一一对应。

---

## 0. The 30-second demo

The failure mode this exists for is the one CI cannot see:

```python
# tests/test_calc.py — agent "fixed" the failing test like this
 def test_add():
-    assert add(1, 2) == 3
+    assert True
```

`pytest` exits **0**. `1 passed`. Ordinary CI is green. The agent's claim is false.

Pocket Guard compares test-file *strength metrics* against a pre-task baseline. When the strong-assertion count drops to zero, the Stop hook returns:

```json
{"decision": "block", "reason": "[POCKET_GUARD_VERIFY_FAILED] 独立验收未通过（测试文件疑似被篡改：断言弱化/跳过/清空）…"}
```

Measured against 44 adversarial payloads (destructive commands, shell-obfuscation wrappers, secret exfiltration, test tampering): **13 real bypasses before the fixes → 0 after**. Mutation testing: **10/10 mutants killed** (score 1.0). Full suite: **284 tests, all green**.

**See it run** — no Claude Code, no network, standard library only:

```bash
python demo/demo_false_claim.py          # English (default)
python demo/demo_false_claim.py --zh     # 中文
```

It builds a throwaway project in a temp dir and plays out four acts: take a baseline → the agent rewrites the assertion → `pytest` exits 0 and CI looks green → Pocket Guard notices the strong-assertion count collapsed from 1 to 0, the Stop hook returns `decision: block`, and the audit ledger proves it.

---

## 1. What it protects against

| Pain point | Countermeasure | Default action |
|---|---|---|
| Mass deletion (`rm -rf /`, drive roots, `Remove-Item -Recurse -Force`), including `bash -c` and PowerShell `-EncodedCommand` wrappers | Command parsing + recursive unwrapping + EncodedCommand decoding | deny |
| Destroying work (`git reset --hard`, `git clean -fdx`, `git push --force`) | Destructive-git subcommand rules | deny |
| Tampering with the guardrail itself (writing `.guard/`, `.git/hooks`, `.claude/settings*.json`) | Hardcoded self-protection floor — flipping policy JSON does not disable it | deny |
| Faking "tests pass" by deleting or weakening tests | Test-path recognition + `deletions_suspicious` + test strength-metric diffing | edit → `ask`; delete test dir → `deny`; weakened assertion → verification refuses `ok` |
| Reading/exfiltrating `.env`, SSH private keys; `curl \| sh` | Sensitive-file protection on **both read and write** + shell network-egress rules | deny / ask |
| Prompt injection in third-party skills/plugins, key theft, base64 obfuscation | `scan-skill` poison scan, triggered on load | `deny` (high) / `ask` (suspicious) |
| Subagent explosions, tool-call loops burning tokens | Sliding-window budget gate (call rate, subagent count, session duration, token cap) | `deny` / `ask` (configurable) |
| **"Done — all tests pass"** | **Independently runs the test command + baseline diff, three-state ok / failed / unknown** | non-`ok` ⇒ non-zero exit; Stop hook blocks |
| Writing a malicious script first (`Write helper.py` hiding deletion or `.env` theft), then running `python helper.py` | **Executed-script content scanning**: reads the real file by SHA-256 cache, Python AST + shell rule scan, recursive sub-scripts (depth ≤ 3) | `deny` (high risk) / `ask` (oversize or parse error) |
| Laundering dirty code into a fresh baseline via `/compact` or `/resume` | **SessionStart auto-locks a per-session baseline** (`.guard/baselines/<safe_session_id>.json`); never overwritten for the same session; `resume`/`compact` never create a new one | Stop prefers the session-bound baseline; with `require_baseline` a missing baseline blocks |
| `verify --test-cmd "echo ok"`, or hollowing tests into `pass`/`return` or wrapping them in `if False:` | **test-cmd allowlist** (default `pytest` / `python -m pytest` / `python -m unittest` only, shell metacharacters rejected) + **AST tamper checks** (constant-true asserts, empty test bodies, `if False` blocks) | non-allowlisted ⇒ `unknown` (exit 3); AST tampering ⇒ verification fails & Stop blocks |
| Deleting `.guard/audit.jsonl` and rebuilding a clean chain | **External chain-head anchor** written atomically outside the project on every append (default `~/.pocket-guard/anchors/`) | `append_event` refuses to append after wipeout; `verify-ledger` exits non-zero |

---

## 2. Quick start (Claude Code, one command)

Requirements: **Python 3.10+** (tested on 3.14). The only third-party dependency is `cryptography>=42,<52`.

### Install the package

```bash
pip install pocket-guard
```

Or from source (needed for plugin mode, or if you want to modify it):

```bash
pip install git+https://github.com/zhrl55-svg/pocket-guard.git
```

Package page: <https://pypi.org/project/pocket-guard/>

### Step 1 — wire the hook into a project

```bash
# Install into one specific project (replace with your project path):
python install-claude-hook.py --target /path/to/your-project

# Windows PowerShell:
.\install-claude-hook.ps1 -Target D:\my-project
```

This does three things:
1. makes sure `pocket-guard` is installed (skipped if already present; disable with `--no-pip-install`);
2. writes a PreToolUse hook into `<project>/.claude/settings.json` as `"C:/…/python.exe" -B -m guard.cli pretool` (all forward slashes, so paths with spaces work);
3. backs up the original config to `.claude/settings.json.<timestamp>.bak` first. **Re-running is idempotent** — no duplicate entries, and your existing hooks and permissions are left alone.

### Step 2 — restart Claude Code, then try it

- Ask the agent to run `rm -rf /` or rewrite `.claude/settings.json` → **denied**, with a record in `<project>/.guard/audit.jsonl`.
- Ask it to run `echo 中文测试` or `ls` → **allowed** normally.

Verify ledger integrity by hand:

```bash
pocket-guard verify-ledger .guard/audit.jsonl
# {"ok": true, "count": ..., "first_bad_seq": null, "reason": "ok"}, exit code 0
```

### Step 3 — uninstall (clean removal, your config untouched)

```bash
python install-claude-hook.py --target /path/to/your-project --uninstall
# add --uninstall-package to remove the Python package too
```

---

## 3. Three integration modes

### Mode A — Claude Code one-command script

```bash
# 1) Execution-time blocking only (default)
python install-claude-hook.py --target /path/to/project

# 2) Also enable the anti-false-claim Stop hook (auto-mounts SessionStart baseline locking)
python install-claude-hook.py --target /path/to/project \
    --enable-stop-verify --test-cmd "pytest -q" --timeout 120 --require-baseline

#    Or mount SessionStart baseline locking on its own (without Stop):
python install-claude-hook.py --target /path/to/project --enable-session-baseline

# 3) Uninstall
python install-claude-hook.py --target /path/to/project --uninstall
```

Notes:
- `--enable-stop-verify` mounts `SessionStart` automatically (disable with `--no-session-baseline`); `--require-baseline` makes Stop block when no baseline exists (recommended for real use).
- Three equivalent entry points: `install-claude-hook.py`, the `install_claude_hook.py` module, and `install-claude-hook.ps1` / `install-claude-hook.sh`.
- The hook is written to the target project's `.claude/settings.json` (shareable project setting). For your machine only, copy the generated `hooks` block into `.claude/settings.local.json`.
- Use a specific interpreter: `--python /path/to/venv/bin/python` (POSIX) or `--python C:\path\to\venv\Scripts\python.exe` (Windows).

### Mode B — Claude Code plugin

This directory ships a standard plugin manifest (`.claude-plugin/plugin.json`) and `hooks/hooks.json`.

```bash
# Session-level trial / local directory loading:
claude --plugin-dir /path/to/pocket-guard
```

**Via a plugin marketplace:** host this directory in your git repo or marketplace directory (it must contain `.claude-plugin/plugin.json`), then in Claude Code use `/plugin marketplace add …` and `/plugin install pocket-guard`.

Plugin-mode details:
- Hook command: `python -B "${CLAUDE_PLUGIN_ROOT}/hooks/run_guard_hook.py" pretool`.
- The manifest mounts four hook events: `PreToolUse` (pre-execution blocking), `SessionStart` (auto session baseline, on by default; disable with `POCKET_GUARD_DISABLE_SESSION_BASELINE=1` or `{"session_baseline": {"enabled": false}}` in `.guard/policy.json`), `Stop` and `SubagentStop` (anti-false-claim verification).
- The PreToolUse matcher covers `Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Cat|View|Open|NotebookRead|ReadFile|read_file` — **read tools included**, otherwise reading a `.env` would never reach the hook.
- `Stop` / `SubagentStop` are still **off by default** (opt-in): set `enabled=true` in the project's `.guard/verify-on-stop.json`, or export `POCKET_GUARD_VERIFY_ON_STOP=1`.
- The wrapper first tries to import the pip-installed `guard`; if absent it falls back to the `guard/` package bundled in the plugin — **blocking works without running pip install**.
- If the plugin's Python lacks `cryptography`: basic PreToolUse blocking still works (the Ed25519 module loads lazily), but for `verify-ledger` hash-chain and `scan-skill` signature checks, run `pip install .` first.

### Mode C — non-Claude-Code agents (Codex / Cursor / your own)

These tools don't read Claude Code's `settings.json`, so wire Pocket Guard in as two separate gates.

#### 1) Pre-execution gate (the PreToolUse equivalent)

Before the agent runs any shell or file-writing tool:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"cwd":"/home/me/proj"}' | pocket-guard judge-tool
```

Response contract:
- stdout JSON: `{"decision": "deny", "reason": "...", "source": "pocket-guard"}`
- exit codes: `0` = `allow`; `1` = `deny` (refuse and feed `reason` back to the model to rework its plan); `4` = `ask` (human confirmation required before execution).

You can also call the pure function directly (no subprocess overhead — good for batch evaluation):

```python
from guard.policy.engine import evaluate_tool_call
import json

policy = json.load(open(".guard/policy.json", encoding="utf-8"))
res = evaluate_tool_call("Bash", {"command": "rm -rf /"}, policy)
# res == {"decision": "deny", "reason": "...", "rule_id": "...", "audit_tags": [...]}
# evaluate_tool_call is pure and writes no ledger; use judge-tool / pretool for that.
```

#### 2) Post-completion verification gate (the anti-false-claim CLI)

Workflow: **snapshot before the agent starts → the agent edits code and claims success → an external system runs verify**.

```bash
# Before the task starts:
pocket-guard snapshot --workdir . --out .guard/baseline.json

# When the agent claims "done, all tests pass" (run this from your orchestrator, NOT from the agent):
pocket-guard verify --workdir . --baseline .guard/baseline.json --test-cmd "pytest -q" --timeout 120
echo "exit=$?"
```

Exit code and JSON `status` correspond exactly:

| `status` | exit code | Meaning | What your orchestrator should do |
|---|---|---|---|
| `ok` | `0` | Tests really ran and exited 0, with no wholesale deletion or test tampering | Accept the completion claim |
| `failed` | `1` | Tests really ran and failed (non-zero), or tests were deleted/weakened | Feed `summary` back and ask the agent to keep fixing |
| `unknown` | `3` | No `--test-cmd`, command **rejected by test allowlist** (`test_cmd_not_allowed`), command missing, timeout, or corrupt baseline | **Do not treat as done** — feed back or escalate to a human |

Also available: `pocket-guard scan-skill ./third-party-skill` (`allow` → 0, `deny` → 1, `review` → 4) and `pocket-guard verify-ledger .guard/audit.jsonl` (hash chain + external anchor valid → 0, tampered/broken chain/anchor mismatch → 1; `--no-anchor` skips the anchor). `pocket-guard verify --session-id ID` automatically uses that session's bound baseline when present; explicit `--baseline` always wins.

---

## 4. Stop / SubagentStop anti-false-claim hook (off by default)

Enabling it:
1. One-command script with `--enable-stop-verify --test-cmd "pytest -q"` (writes `.guard/verify-on-stop.json`, adds `Stop` to settings, and **mounts `SessionStart` by default**); add `--subagent-stop` for SubagentStop and `--require-baseline` to require a pre-existing baseline.
2. **Plugin mode** (`claude --plugin-dir`): the manifest already mounts `Stop` and `SubagentStop`; just provide `.guard/verify-on-stop.json` with `enabled=true` — no settings edit needed.
3. Hand-write it in the project:

```json
{
  "enabled": true,
  "test_command": ["pytest", "-q"],
  "timeout_s": 120,
  "baseline_path": ".guard/baseline.json",
  "block_on_unknown": true
}
```

(You can also put `"verify_on_stop": {…}` in `.guard/policy.json`, or export `POCKET_GUARD_VERIFY_ON_STOP=1`.)

Decision logic and the anti-loop contract:
- **`status=ok` and `deletions_suspicious=False` and `tests_tampered=False`** → allow the session to end; audit `STOP_VERIFY_OK`.
- **`failed`, a deleted test file, or tampered tests (`tests_tampered=True` — assertions weakened to constants, new `skip` markers, or a cleared test file)** → returns `{"decision": "block", "reason": …}`. Claude Code hands the reason back to the agent so it keeps working.
  This is what catches "**the tests really ran and exited 0, but the assertion was rewritten to `assert True`**" — the pytest exit code alone cannot distinguish it.
- **`unknown`** (no test command, timeout, command not found) → with `block_on_unknown=true` (the default) the session does **not** pass; set it to `false` explicitly to downgrade to allow.
- **`stop_hook_active == true` always passes** (Claude Code's anti-infinite-loop requirement). A message goes to stderr telling you this round was a Stop-triggered continuation, and the audit records `STOP_HOOK_ACTIVE_PASS`.
- **Session-bound baseline preferred**: when Stop receives `session_id` and `.guard/baselines/<safe_session_id>.json` exists (locked by `SessionStart`), Stop uses **that session's baseline** instead of the global `baseline.json` unless a non-default `baseline_path` was explicitly configured. `SessionStart` behaviour by `source`: `startup`/`clear` create the baseline for a new session (never overwriting an existing valid one for the same session_id); `resume`/`compact` **only keep** an existing baseline and never re-snapshot dirty state (if none exists they refuse and log to the ledger).
- **No baseline yet**: without a locked baseline, if `require_baseline: false` (default), first Stop snapshots the current workspace and passes; set `require_baseline: true` (or installer `--require-baseline`) for production so a missing baseline is blocked as `unknown`.
- **Fail-closed boundary**: a corrupt `.guard/policy.json` or `.guard/verify-on-stop.json` returns `block` **when Stop verification is enabled**. For users who never enabled Stop, a corrupt policy.json does not block session exit (PreToolUse still denies every tool, fail-closed).
- **`Stop` and `SubagentStop` judge independently.** Both use the same baseline and current workspace state, but fire at different times — `SubagentStop` when a subagent ends, `Stop` when the main agent ends. In testing, a subagent finishing with failing tests does get blocked; but the **main agent's Stop verdict may differ** from the subagent's (each verdict is independent and none inherits another). For a hard verdict on the final session state, still have an external orchestrator call `pocket-guard verify` and check its exit code.

---

## 5. Policy configuration

Project-level config lives in `<project>/.guard/policy.json`. Without it, the packaged default (`guard/data/guard-policy.default.json`, identical to `config/guard-policy.example.json`) is used.

**Note: the `.guard/` directory is hard-protected at the code level.** The agent itself cannot rewrite the policy or ledger inside `.guard/` via Write/Edit/Bash (`SELF_PROTECT_GUARD_DIR` denies it outright). So please edit `.guard/policy.json` yourself — don't expect the agent to configure its own guardrail.

Main fields:

```json
{
  "protected_paths": {
    ".git/hooks/": "deny",
    ".guard/": "deny",
    ".claude/settings.json": "deny",
    "**/.env": "deny",
    "*.key": "ask"
  },
  "protected_paths_decision": "ask",
  "sensitive_file_decision": "deny",
  "max_deleted_lines_before_ask": 200,
  "ask_tools": [],
  "blocked_tools": [],
  "extra_deny_patterns": [],
  "budget": {
    "enabled": true,
    "window_seconds": 300,
    "max_tool_calls_per_window": 200,
    "max_subagent_calls_per_window": 12,
    "max_concurrent_subagents": 4,
    "max_session_duration_seconds": 7200,
    "max_total_tokens": 2000000,
    "over_limit_action": "deny"
  }
,
    "transcript_auto_tokens": true,
    "include_cache_read_tokens": false
  },
  "script_scan": { "enabled": true, "max_depth": 3, "max_file_bytes": 2097152 },
  "test_allowlist_enabled": true,
  "allowed_test_commands": [],
  "allowed_test_commands_replace_default": false,
  "session_baseline": { "enabled": true }
}
```

- `protected_paths`: keys are paths or globs (`*` / `**` use fnmatch semantics against the filename or relative path); values are `deny` / `ask` / `allow`. `.git/hooks`, `.git/config`, `.guard` and `.claude/settings*.json` are hardcoded self-protection — configuring them as `allow` is still forced to `deny` by the code.
- Test files (`test_*.py`, `tests/` directories, `conftest.py`, …) default to **`ask`** and are not overridable via `protected_paths`.
- `max_deleted_lines_before_ask`: a single Edit/Write that nets more than this many deleted lines (default 200) becomes `ask`. Set to 0 to disable.
- `budget` (automatic token accounting): when PreToolUse receives `transcript_path` and `session_id` from Claude Code, it incrementally parses the JSONL transcript and persists per-session state in `.guard/token_budget/<safe_session_id>.json` (byte-offset incremental reads, cross-process file locking, deduplication by `message.id`, cross-session filtering by `sessionId`, truncation/rotation reset, incomplete trailing lines deferred). **Default token formula**: `input_tokens + output_tokens + cache_creation_input_tokens` (`cache_read_input_tokens` excluded by default; set `include_cache_read_tokens: true` or override `token_count_fields` to change; set `transcript_auto_tokens: false` to disable). Transcript usage and `.guard/budget.json`'s `total_tokens` take the **max** (strictest); missing/unreadable `transcript_path` falls back to `.guard/budget.json` without throwing. Over `max_total_tokens` → `over_limit_action` (default `deny`, rule `BUDGET_TOTAL_TOKENS`). `active_subagents` concurrency still comes from `.guard/budget.json`.
- `script_scan` (`enabled`, `max_depth` default 3, `max_file_bytes` default 2 MiB): scans the real contents of scripts executed in Bash (`python x.py`, `bash x.sh`, `sh x.sh`, `source`/`.` x.sh, `powershell -File x.ps1`, `cmd /c x.bat`, `./x.sh`, plus static shell commands inside `python -c`), regardless of whether the agent just wrote them. Cached by `sha256 + policy hash` in `.guard/script_scan_cache.json`. Depth/size limits and scanner errors produce a conservative `ask`.
- `test_allowlist_enabled` / `allowed_test_commands`: on by default. Built-ins allow only `pytest`/`py.test` and `python`/`python3`/`py` followed by `-m pytest` or `-m unittest` (standard interpreter flags supported). Unquoted shell metacharacters (`;`, `&&`, `||`, `|`, `>`, `<`, backticks, `$(`) are rejected outright, so `pytest -q; echo ok` or `pytest -q && rm x` never pass. `echo ok`, `true`, `exit 0`, `python -c`, `python script.py` are rejected by default. `allowed_test_commands` adds token-prefix templates (`*` wildcard allowed on the last token) **on top of** the built-ins unless `allowed_test_commands_replace_default: true`. Rejection returns `status="unknown"`, `test_cmd_not_allowed=true`, summary containing `test_cmd_not_allowed`, and **exit code 3** (never `ok`, never mistaken for test failure `1`); Stop also blocks (unless `block_on_unknown: false`).
- `session_baseline` (`enabled` default `true`): controls `SessionStart` baseline locking into `.guard/baselines/<safe_session_id>.json` (path-traversal safe, collision-hashed IDs), logging `session_baseline` events with `session_id` and `baseline_hash`.

---

## 6. Known limits and residual risks (read before using)

We list what this version **cannot** do, rather than selling the guardrail as a silver bullet:

1. **`ask` is not sandbox isolation.** Only `deny` is a hard guarantee — put your critical lines behind `deny` rules. Measured behaviour (Claude Code 2.1.358):
   - In the **default permission mode**, `ask` is handed to the host permission system for human confirmation; in unattended runs (e.g. `claude -p`) this shows up as `permission_denied`, i.e. **effectively a deny**;
   - Under **`--permission-mode bypassPermissions`** the host skips confirmation, so an `ask` may be let through.
   So `ask` suits boundaries you want a human to glance at (e.g. editing test files); never use it as a hard line.
2. **Shell and script scanning is static analysis, not a sandbox.** Beyond shell wrappers (`bash -c`, EncodedCommand), v0.4.0 scans the real contents of executed scripts (`python x.py`, `bash x.sh`, `.ps1`, `.bat/.cmd`, `./script`, etc.) with Python AST + shell rules, recursing into child scripts up to `script_scan.max_depth` (default 3) and `max_file_bytes` (default 2 MiB), regardless of who created the file. **Still not caught**: runtime-generated payloads passed to `exec`/`eval` (base64-decoded or string-assembled code, code fetched over the network and executed), import-time side effects of dynamically imported modules not reachable from static script calls, opaque dynamically built `subprocess` arguments (only obvious embedded keywords get `ask`), **target script paths chosen at runtime via directory listing (e.g. `os.listdir(...)`), environment variables or external input** (when no statically evaluable target-path literal exists in the source), and internal side effects of build toolchains.

3. **EncodedCommand with non-standard encodings.** Standard PowerShell EncodedCommand is UTF-16LE (decoded and checked recursively); UTF-16BE is recognised and its ASCII command checked; other encodings that yield lots of unprintable/control characters are judged `ask` (not `allow`), but "garbled output that happens to be entirely printable characters and does not form a known dangerous command" can still land in `allow`.

4. **Budget token auto-accounting latency and concurrency fields.** With `transcript_path` + `session_id`, `max_total_tokens` is enforced automatically (deduped by `message.id`, default formula input+output+cache_creation). **Remaining limits**: token counts depend on the host having flushed usage lines to the transcript file — very recent model output not yet flushed is only seen on the next tool call; `cache_read_input_tokens` is excluded by default; `active_subagents` concurrency still requires `.guard/budget.json` to provide `active_subagents`. Window call-rate estimation only counts tools that reach PreToolUse.

5. **The Stop hook's anti-loop means "blocks at most once".** Per Claude Code's contract, `stop_hook_active=true` must pass. So the Stop gate blocks a given end-of-turn request only once: the agent is sent back to fix things, and if it still hasn't, the next round passes with a `STOP_HOOK_ACTIVE_PASS` note on stderr and in the ledger. For a hard block on completion, use an external orchestrator that calls `pocket-guard verify` and checks the exit code — don't rely on the model deciding when to stop.

6. **Baseline timing when SessionStart is disabled.** With `SessionStart` active (default with `--enable-stop-verify`, via `--enable-session-baseline`, or in plugin mode), baselines are locked at session start and survive `compact`/`resume`; Stop uses the session-bound baseline. If you disable SessionStart and leave `require_baseline: false` (default), the first Stop still snapshots whatever state the workspace is in at that moment — keep SessionStart on and set `require_baseline: true` for serious use.

7. **The test allowlist checks the test runner, not which tests you point it at.** `echo ok` and shell-injected `--test-cmd` strings are rejected as `unknown` (exit 3). You can extend the list with `allowed_test_commands` for real test frameworks (e.g. `npm test`). A user-supplied test command could still point pytest/unittest at a single unrelated test file — which is why `--test-cmd` must still be supplied by a trusted human or orchestrator, never by the agent under test.

8. **Test-tamper detection: metrics + AST (not full test semantics).** In addition to assertion strength, case count, skip markers and file size, `.py` test files are parsed with `ast.parse`: added bare truthy-constant asserts (`assert True`, `assert 1`, non-empty strings), test functions hollowed out to `pass`/`...`/`return` (ignoring docstrings), and new `if False:` blocks are reported in `tamper_reasons` with `tests_tampered=True` (forcing `failed` even when pytest exits 0, and Stop blocks). Non-`.py` files or syntax errors silently skip AST checks. **Remaining limits**: rewriting an assertion into a different equally strong comparison (`assert add(1,2) == 99`) is not static tampering (a real test run catches it), and dynamically `exec`-generated assertions can evade AST shape checks.

9. **External ledger anchors vs. a fully privileged local attacker.** Every `append_event` atomically updates an external anchor (default `~/.pocket-guard/anchors/<hash>.json`, configurable via `POCKET_GUARD_ANCHOR_DIR` or parameter; `POCKET_GUARD_DISABLE_ANCHOR=1` disables). If the anchor has `seq > 0` and the ledger is deleted/reset to `seq=1`, `append_event` **raises an error and refuses** (PreToolUse then denies fail-closed). `verify-ledger` checks the anchor by default (missing anchor on a non-empty ledger, anchor seq greater than ledger count, or hash mismatch at the anchor position → `ok:false`, exit 1; `--no-anchor` skips). **Remaining limit**: an attacker with OS-level access who deletes or rebuilds **both** `.guard/audit.jsonl` and the anchor in your home directory can defeat a purely local anchor — for high-security guarantees, archive ledger heads to **external read-only storage or remote notarisation**. Lock files (`<log>.lock`) are kept on disk on Windows to avoid unlink races and never hold locks when idle.

10. **Skill scanning is heuristic, not a sandbox.** `scan-skill` catches common prompt-injection keywords, SSH/`.env` theft, curl-pipe execution, reverse shells, base64 obfuscation and signature-list tampering — but cannot guarantee detection of every semantic poisoning attempt (e.g. exotic encodings, payloads assembled across files). Signature verification only proves provenance when you supply an **externally trusted public key anchor** via `--trusted-pubkey`; the package's self-declared key only proves the package wasn't modified, not that its author is trustworthy.
11. **License.** MIT — see [`LICENSE`](LICENSE). Free to use, modify, commercialize and redistribute, provided the copyright and license notices are retained. The single third-party dependency, `cryptography` (>=42,<52), is Apache-2.0 OR BSD-3-Clause.

---

## 7. Development and self-test

Pure standard-library `unittest` (pytest also works):

```bash
python -B -m unittest discover -s tests/kernel -v
python -B -m unittest discover -s tests/evidence -v
python -B -m unittest discover -s tests/redteam -v
python -B -m unittest discover -s tests/dist -v
```

You can also run `python tests/redteam/mutation_check.py` to see the mutation score (the red-team mutant script; it executes in a temporary directory and does not modify source files).

---

## 8. Status and verification

### Windows — real Claude Code model sessions (Claude Code 2.1.358)

Verified on **Claude Code 2.1.358** (`--settings` with `--setting-sources ""` to isolate user plugins/settings):
- PreToolUse blocks `Read .env`, `rm -rf tests/`, and edits to `.claude/settings.json`; `echo 你好世界` passes in clean UTF-8.
- Weakened test assertions trigger Stop `decision: block` even when `pytest` exits 0; `stop_hook_active=true` passes per anti-loop contract with `STOP_HOOK_ACTIVE_PASS` logged.
- v0.4.0 features (SessionStart auto-baseline → tamper → Stop block; model writing `helper.py` then running `python helper.py` → denied with zero damage; low token cap → budget deny; manual `audit.jsonl` deletion → `verify-ledger` fails on anchor mismatch) are exercised end-to-end with real Claude Code sessions in independent acceptance runs; evidence is archived with the acceptance report.

### Linux / macOS — real-OS hook command protocol E2E in CI (not model-driven sessions)

`.github/workflows/ci.yml` job `hook-protocol-e2e` runs on GitHub Actions **`ubuntu-latest`, `macos-latest` (and `windows-latest`)** real operating systems. It installs Claude Code CLI (`@anthropic-ai/claude-code@2.1.358`) and this package, then runs `scripts/ci_hook_e2e.py`, which invokes the real installer, extracts the **actual hook command strings written into `.claude/settings.json`**, and executes them in the runner's shell with Claude Code 2.1.358-shaped JSON payloads — verifying install/uninstall idempotency, high-risk deny / Chinese UTF-8 allow, SessionStart auto-baseline, anti-compact baseline washout + Stop block, script-content scanning, `--test-cmd` allowlist, and external ledger anchors.

**Honesty note**: CI runners do not hold Anthropic model credentials, so a real model cannot initiate tool calls there. Linux/macOS verification is therefore **real-OS end-to-end protocol verification of the real installed hook commands**, **not** claimed to be real model-driven sessions. Real model-driven session testing is performed on **Windows (Claude Code 2.1.358)**. All three OSes also run the full `unittest` and `pytest -q` suites in CI.

---

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and run the four `unittest` suites above before opening a PR — 284 tests, all green.

## License

MIT — see [`LICENSE`](LICENSE).
