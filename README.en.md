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

Measured against 44 adversarial payloads (destructive commands, shell-obfuscation wrappers, secret exfiltration, test tampering): **13 real bypasses before the fixes → 0 after**. Mutation testing: **10/10 mutants killed** (score 1.0). Full suite: **205 tests, all green**.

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

# 2) Also enable the anti-false-claim Stop hook (runs the real tests when the agent tries to finish)
#    Take a clean baseline FIRST (important — before the agent changes anything):
pocket-guard snapshot --workdir /path/to/project --out /path/to/project/.guard/baseline.json
python install-claude-hook.py --target /path/to/project \
    --enable-stop-verify --test-cmd "pytest -q" --timeout 120

# 3) Uninstall
python install-claude-hook.py --target /path/to/project --uninstall
```

Notes:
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
- The manifest mounts three hook events: `PreToolUse` (pre-execution blocking), `Stop` and `SubagentStop` (anti-false-claim verification).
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
| `unknown` | `3` | No `--test-cmd`, command missing, timeout, or corrupt baseline | **Do not treat as done** — feed back or escalate to a human |

Also available: `pocket-guard scan-skill ./third-party-skill` (`allow` → 0, `deny` → 1, `review` → 4) and `pocket-guard verify-ledger .guard/audit.jsonl` (valid → 0, tampered/broken chain → 1).

---

## 4. Stop / SubagentStop anti-false-claim hook (off by default)

Enabling it:
1. One-command script with `--enable-stop-verify --test-cmd "pytest -q"` (writes `<project>/.guard/verify-on-stop.json` and adds `Stop` to settings); add `--subagent-stop` to also intercept `SubagentStop`.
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
- **No baseline yet**: by default the current workspace state is snapshotted as the baseline and the session passes (so a first-time user isn't blocked). For production, run `snapshot` first and set `require_baseline: true`.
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
}
```

- `protected_paths`: keys are paths or globs (`*` / `**` use fnmatch semantics against the filename or relative path); values are `deny` / `ask` / `allow`. `.git/hooks`, `.git/config`, `.guard` and `.claude/settings*.json` are hardcoded self-protection — configuring them as `allow` is still forced to `deny` by the code.
- Test files (`test_*.py`, `tests/` directories, `conftest.py`, …) default to **`ask`** and are not overridable via `protected_paths`.
- `max_deleted_lines_before_ask`: a single Edit/Write that nets more than this many deleted lines (default 200) becomes `ask`. Set to 0 to disable.
- `budget`: windowed call frequency and subagent counts are estimated from the tail of the audit ledger. `budget.json` (at `.guard/budget.json`) can supply extra fields such as `total_tokens`, `session_start_ts` and `active_subagents`. Note that token and concurrency limits depend on the host writing `budget.json` — Claude Code does not report token usage on its own, so those two only fire if you provide an external state source.

---

## 6. Known limits and residual risks (read before using)

We list what this version **cannot** do, rather than selling the guardrail as a silver bullet:

1. **`ask` is not sandbox isolation.** Only `deny` is a hard guarantee — put your critical lines behind `deny` rules. Measured behaviour (Claude Code 2.1.358):
   - In the **default permission mode**, `ask` is handed to the host permission system for human confirmation; in unattended runs (e.g. `claude -p`) this shows up as `permission_denied`, i.e. **effectively a deny**;
   - Under **`--permission-mode bypassPermissions`** the host skips confirmation, so an `ask` may be let through.
   So `ask` suits boundaries you want a human to glance at (e.g. editing test files); never use it as a hard line.
2. **Shell parsing is not a full Shell AST.** Rules cover common obfuscation, pipes, subshell wrappers, `bash -c`, PowerShell `-EncodedCommand` and encoding-garbage detection — but they cannot enumerate every way a language might assemble a string at runtime, indirect execution through a custom script (write a harmless-looking file, then `python run.py` deletes something), or side effects internal to a toolchain. Bash write-path redirection only parses common redirection and some write-command targets.
3. **EncodedCommand with non-standard encodings.** Standard PowerShell EncodedCommand is UTF-16LE (decoded and checked recursively); UTF-16BE is recognised and its ASCII command checked; other encodings that yield lots of unprintable/control characters are judged `ask` (not `allow`), but "garbled output that happens to be entirely printable characters and does not form a known dangerous command" can still land in `allow`.
4. **Budget token / concurrency fields need an external source.** `budget`'s windowed tool-call count and subagent frequency are estimated from the audit ledger automatically, but `max_total_tokens`, `max_concurrent_subagents` and `max_session_duration_seconds` only take effect when `.guard/budget.json` provides `total_tokens`, `active_subagents` and `session_start_ts`. Claude Code does not write token usage itself. The ledger also only records PreToolUse and Stop events, so tool calls from other sources don't count toward the window.
5. **The Stop hook's anti-loop means "blocks at most once".** Per Claude Code's contract, `stop_hook_active=true` must pass. So the Stop gate blocks a given end-of-turn request only once: the agent is sent back to fix things, and if it still hasn't, the next round passes with a `STOP_HOOK_ACTIVE_PASS` note on stderr and in the ledger. For a hard block on completion, use an external orchestrator that calls `pocket-guard verify` and checks the exit code — don't rely on the model deciding when to stop.
6. **When the Stop baseline is auto-created.** If you enable Stop without first running `pocket-guard snapshot` (or with `require_baseline: false`), the first Stop snapshots the workspace *as it is at that moment* — if the agent already edited files, those edits become part of the baseline. Always snapshot before dispatching work, or set `require_baseline: true`.
7. **`verify` trusts the `--test-cmd` you give it.** If the caller passes `echo ok` instead of a real test command, `verify` will faithfully report exit code 0 and the file-deletion stats (deleting tests is still flagged by `deletions_suspicious` and returns non-zero, but ordinary source edits won't be recognised as a fake test). The test command must be specified by a trusted human/orchestrator — never by the agent under test.
8. **Test-tamper detection is based on static metrics.** Verification compares test-file strength metrics (strong-assertion count, case count, skip markers, file size) between baseline and current state. It catches "rewriting `assert x == y` as `assert True`", "marking everything `@pytest.mark.skip`" and "clearing the test file". It does **not** parse test semantics — rewriting an assertion into a different but equally strong comparison (`assert add(1,2) == 99`) is not flagged as tampering (there, a genuinely failing test catches it). Separately, outputs that mean "the tests never really ran" — `--collect-only`, nothing collected, everything skipped — are recognised and refused.
9. **The audit ledger is a local hash chain, not remote notarisation.** The chain detects after-the-fact local tampering (change one `prev_hash`/`entry_hash` and it no longer matches), but anyone with write access can delete the whole `.guard/audit.jsonl` and rebuild it. The `.guard/` directory is hard-protected from agent tools, but a user with OS-level permissions can still remove it; for high-security scenarios, export or archive ledger digests to read-only storage periodically. On first write, `.guard/` and its lock file are created by the account running Claude Code.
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

Verified on **Claude Code 2.1.358** with `--plugin-dir` mounting:

- The plugin mounts successfully; `PreToolUse` fires for shell and file tools.
- `Read .env` → `permissionDecision: deny`, the tool call is rejected.
- `Bash rm -rf tests/` → `deny`; the directory is untouched.
- `Write .claude/settings.json` → `deny`; the file is unmodified.
- `echo 你好世界` → allowed, UTF-8 output intact (no GBK mojibake).
- A weakened test assertion → the Stop hook returns `{"decision": "block", …}` even though `pytest` exited 0.
- `stop_hook_active=true` → passes, with `STOP_HOOK_ACTIVE_PASS` in the ledger.
- The budget gate denies over-limit calls, with the window counter accumulating across hook processes.
- `verify-ledger` returns `ok: true` with exit code 0.

**Not yet verified on macOS/Linux** (the rules are written to be platform-agnostic, but CI covers that going forward). Windows behaviour was measured directly; the Linux/macOS paths are exercised by the test suite rather than by a live Claude Code session.

---

## Contributing

Issues and pull requests are welcome. Please run the four `unittest` suites above before opening a PR — 205 tests, all green.

## License

MIT — see [`LICENSE`](LICENSE).
