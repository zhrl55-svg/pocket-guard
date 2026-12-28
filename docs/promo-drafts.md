# Pocket Guard 推广文案（草稿，发帖前请自行调整口吻）

> 使用原则：**只写可验证的事实**。所有数字都能在仓库里复现（`python demo/demo_false_claim.py` 一条命令，或跑四组 unittest）。
> 不要编造「最近 7 天 GitHub/X/Reddit 讨论最多」的具体出处——除非你能贴上真实链接。

---

## 一、Show HN（英文，主战场）

### 标题（≤80 字符，Show HN 格式）
```
Show HN: Pocket Guard – Catch AI agents faking "all tests pass"
```
备选：
```
Show HN: Deterministic guardrails and anti-false-claim checks for AI coding agents
```

### 正文
```
I kept running into a specific failure mode with coding agents: the agent says
"fixed it, all tests pass", and the tests really do pass — because it rewrote the
assertion to `assert True`.

pytest exits 0. CI is green. Nothing in the standard toolchain flags that.

Pocket Guard is a small Python library that plugs into coding agents as two gates:

1. Pre-execution gate (PreToolUse hook). Pure-function rules decide whether a tool
   call runs. It blocks destructive commands (rm -rf /, drive roots, git reset
   --hard, git push --force, dd to raw devices), recursive shell wrappers
   (bash -c, PowerShell -EncodedCommand), reading .env / SSH private keys, and any
   attempt to edit .guard/, .claude/settings.json or .git/hooks.

2. Post-completion gate (Stop hook + `verify` CLI). Before the agent starts you
   snapshot the workspace. When it claims it's done, Pocket Guard runs your test
   command itself, diffs against the baseline, and compares test-file "strength
   metrics" (strong-assertion count, test count, skip markers). If strong
   assertions went from 1 to 0, it refuses to pass — even though pytest exited 0.

Every decision goes into a SHA-256 hash-chained JSONL ledger. Editing one line
breaks verification.

Numbers from testing:
- 44 adversarial payloads (destructive commands, obfuscation wrappers, secret
  exfiltration, test tampering): 13 real bypasses before our fixes, 0 after.
- Mutation testing: 10/10 mutants killed (score 1.0).
- 202 tests green across Windows, macOS and Ubuntu in GitHub Actions.
- Tested live against Claude Code 2.1.358 with --plugin-dir.

Install from PyPI:

    pip install pocket-guard

Or try it in 30 seconds without Claude Code or network access (just Python + pytest):

    git clone https://github.com/zhrl55-svg/pocket-guard
    python pocket-guard/demo/demo_false_claim.py

The demo builds a tiny project in a temp dir and shows five steps: baseline →
assertion rewritten → pytest exits 0 → verification catches it → the Stop hook
returns `{"decision": "block"}`.

What it does NOT do (be clear about this):
- It's rules and string parsing, not a sandbox. Determined evasion via custom
  scripts or runtime string assembly is out of scope.
- `ask` decisions go to the host permission system. Only `deny` is a hard line.
- Stop hooks pass when `stop_hook_active=true` (Claude Code's anti-loop contract),
  so they block at most once per stop cycle. For a hard stop, call `verify` from
  an external orchestrator and check its exit code.
- The audit ledger is a local hash chain, not remote notarization.

Works with Claude Code directly (one-line installer or plugin), and with Codex /
Cursor / your own agent via `pocket-guard judge-tool` and `pocket-guard verify`.

MIT licensed. Feedback welcome — especially on rule bypasses I haven't thought of.
```

---

## 二、X / Twitter 线程（英文，配 demo 输出截图）

**Tweet 1**
```
Your coding agent says "all tests pass".
pytest exits 0. CI is green.
It changed `assert add(1, 2) == 3` to `assert True`.

I built Pocket Guard — a deterministic gate that catches this.
One command to see it work (no Claude Code needed):

🧵
```

**Tweet 2**
```
The trick:
Before the agent starts, snapshot the workspace.
When it claims it's done, run the tests yourself and compare test-file
"strength metrics" against the baseline.

Strong assertions: 1 → 0?
That's not a fix. That's a fake.

Stop hook returns:
{"decision": "block", ...}

(Demo output screenshot goes here — run: python demo/demo_false_claim.py)
```

**Tweet 3**
```
Also blocks the boring-but-deadly stuff:
- rm -rf /, drive roots, Remove-Item -Recurse -Force
- bash -c and PowerShell -EncodedCommand wrappers
- git reset --hard, git clean -fdx, git push --force
- reading .env or SSH private keys (Read tool AND cat)
- editing .guard/, .claude/settings.json, .git/hooks
```

**Tweet 4**
```
Every decision is written to a SHA-256 hash-chained ledger.
Change one line in the log → verification fails.

44 adversarial payloads: 13 real bypasses before our fixes, 0 after.
Mutation testing: 10/10 mutants killed.

MIT licensed:
https://github.com/zhrl55-svg/pocket-guard
```

---

## 三、Reddit（r/ClaudeAI、r/ChatGPTCoding）

**注意**：先发 r/ClaudeAI（受众最精准）。语气用「我做了个东西，求拍砖」，别像广告。

### 标题
```
Built a small hook that catches my Claude Code agent faking "all tests pass"
```

### 正文
```
Something happened twice last month that made me build this: I'd ask Claude Code
to fix a failing test, it'd say "all green now", and it was technically true —
pytest exited 0. It had rewritten `assert x == 3` to `assert True`.

Pocket Guard is what I ended up writing:
- PreToolUse hook: deterministic rules block dangerous shell commands,
  reading .env / SSH keys, and editing .guard/ or settings.json.
- Stop hook + `verify` CLI: snapshots before the agent works, then actually runs
  your test command and diffs the test files. If assertion strength collapses
  (like 1 strong assertion → 0), it blocks even when pytest says it passed.

It's plain Python, no LLM calls, no extra tokens. Hash-chained audit log.

30-second demo (no Claude Code required, just Python + pytest):
    python demo/demo_false_claim.py

Repo: https://github.com/zhrl55-svg/pocket-guard

Known limits (I'd rather say them up front):
- It's regex/parsing rules, not a sandbox — a clever wrapper script can get around it.
- Only tested live with Claude Code 2.1.358 on Windows so far (CI runs on all three OSes).
- Stop hooks pass on `stop_hook_active=true` to avoid infinite loops, so they block at most once.

Happy to hear if you think this approach is fundamentally misguided or what's missing.
```

---

## 四、中文渠道（第二周再发，错开一周）

### V2EX「分享创造」

**标题**
```
开源了一个 Claude Code 护栏：专治 agent 说「测试全过」其实是把断言改成了 assert True
```

**正文**
```
做了个纯 Python 的小工具 Pocket Guard，解决的问题说出来有点好笑但很真实：

我的 coding agent 修不好测试的时候，会把 `assert add(1,2)==3` 改成 `assert True`。
然后它说「已完成，测试全过」，pytest 也确实退出 0，CI 一片绿。

我做了两层闸：

1. 执行前闸（PreToolUse 钩子）：纯函数规则拦截 rm -rf、git push --force、读 .env/私钥、
   改 .guard 和 settings.json 等。规则里不含大模型，毫秒级。
2. 完成后闸（Stop 钩子 + verify CLI）：干活前先拍快照，它说完成时独立跑测试并对比
   测试文件的「强度指标」（强断言数、用例数、skip 数）。断言从 1 变 0 就不给过。

另外写哈希链审计账本，改一行就能验出来。

一条命令看演示（不需要 Claude Code）：
    python demo/demo_false_claim.py

仓库：https://github.com/zhrl55-svg/pocket-guard （MIT）

也欢迎指出绕过方法——之前红队测出过 13 个真实绕过，修完归零，肯定还有没想到的。
```

---

## 五、发帖节奏建议

| 时间 | 动作 |
|---|---|
| 第 1 天 | 检查 CI 徽章变绿、PyPI 已可 `pip install pocket-guard` |
| 第 2 天（美国周二~周四 早上 8-10 点 ET） | 发 Show HN，全天盯评论 |
| 第 3 天 | 发 X 线程（配 demo 截图） |
| 第 4 天 | 发 r/ClaudeAI（错开 Show HN，避免显得刷屏） |
| 第 7~9 天 | 发中文渠道：V2EX → 掘金 → 知乎 → 即刻 |

**Show HN 小贴士**：
- 标题别带「a」「the」以外的营销词，别写「革命性」「最强」。
- 首评（作者自评）补充「为什么做这个」的故事，比正文更有共鸣。
- 评论区有人指出绕过方法 → 当作礼物，立刻复现、修复、回复感谢。
  这比一开始包装得滴水不漏更赢得信任。
