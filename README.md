# Pocket Guard

[![CI](https://github.com/zhrl55-svg/pocket-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/zhrl55-svg/pocket-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

[English](README.en.md) · **中文**

给 AI 编程代理（Claude Code、Codex、Cursor 等）装上的**确定性护栏 + 防谎报独立验收闸 + 不可抵赖审计账本**。

不信模型自述：危险命令在执行前被纯函数规则拦截；「我做完了、测试全过」必须靠真实跑测试验证；每一条判定写进 SHA-256 哈希链账本，篡改账本立刻验不出来。

- **不依赖大模型判断**：拦截规则与验收判定全部是确定性 Python 代码，毫秒级完成，不额外消耗模型 token。
- **失败关闭（fail-closed）**：策略文件损坏、账本写不进去、钩子输入非法，一律拒绝执行（deny / block），绝不静默放行。
- **跨平台（Windows / macOS / Linux）**：钩子输入输出固定走二进制 UTF-8，不受 Windows GBK 代码页或外部 PYTHONIOENCODING 影响。

---

## 0. 30 秒看懂

这个项目要解决的是 **CI 看不见的那种失败**：

```python
# tests/test_calc.py —— agent「修复」失败测试的方式
 def test_add():
-    assert add(1, 2) == 3
+    assert True
```

`pytest` 退出码是 **0**，`1 passed`，普通 CI 全绿——agent 的完成声明是假的。

Pocket Guard 会把测试文件的**强度指标**与任务前的基线比对。当强断言数归零时，Stop 钩子返回：

```json
{"decision": "block", "reason": "[POCKET_GUARD_VERIFY_FAILED] 独立验收未通过（测试文件疑似被篡改：断言弱化/跳过/清空）…"}
```

实测数据（44 个对抗载荷：破坏性命令、Shell 混淆包装、密钥外泄、测试篡改）：**修复前 13 个真实绕过 → 修复后 0 个**。变异测试 **10/10 全杀**（得分 1.0）。测试套件 **285 项全绿**。

**直接看效果** —— 不需要 Claude Code、不联网，只用标准库：

```bash
python demo/demo_false_claim.py          # 英文（默认）
python demo/demo_false_claim.py --zh     # 中文
```

脚本会在临时目录造一个最小项目，演出四幕：建立基线 → agent 改写断言 → `pytest` 退出 0、CI 全绿 → Pocket Guard 发现强断言数从 1 归零，Stop 钩子返回 `decision: block`，审计账本留下铁证。

---

## 1. 它能防什么

| 痛点 | 对策 | 默认动作 |
|---|---|---|
| 乱删目录/磁盘（`rm -rf /`、盘符根、`Remove-Item -Recurse -Force`），含 `bash -c` / PowerShell `-EncodedCommand` 包装 | 命令解析 + 递归解包 + EncodedCommand 解码检查 | deny |
| 破坏工作成果（`git reset --hard`、`git clean -fdx`、`git push --force`） | 破坏性 git 子命令规则 | deny |
| 篡改护栏自身（写 `.guard/`、`.git/hooks`、`.claude/settings*.json`） | 代码硬编码自保护底线，改策略 JSON 也关不掉 | deny |
| 删改测试文件伪造「测试全过」 | 测试文件路径识别 + 验收 `deletions_suspicious` 检查 + 测试强度指标比对 | 改测试 `ask`；删测试目录 `deny`；验收检测到断言弱化/跳过/清空则不判 ok |
| 读取/外泄 `.env`、SSH 私钥，`curl \| sh` 远程执行 | 敏感文件**读取与写入**双重保护 + Shell 网络外发规则 | deny / ask |
| 第三方 Skill / 插件藏提示注入、偷私钥、混淆 base64 | `scan-skill` 投毒扫描 + 加载时联动 | `deny`（高危）/ `ask`（可疑） |
| 子代理并发爆炸、工具调用死循环烧 token | 滑动窗口预算闸（工具频率、子代理数、会话时长、token 上限） | `deny` / `ask`（可配） |
| **谎报「已修复、测试全过」** | **独立实跑测试命令 + 基线快照 diff，三态 ok / failed / unknown** | 非 ok 退出码非 0；Stop 钩子 block |
| 先 `Write` 恶意脚本（如 `helper.py` 藏删目录/偷 `.env`）再执行 `python helper.py` | **被执行脚本内容扫描**：按 sha256 缓存读取脚本真实内容，AST（`os.system`/`subprocess`/`open`/`shutil.rmtree`）+ shell 规则双扫，支持递归子脚本（深度≤3） | `deny`（高危）/ `ask`（超限或解析异常） |
| `/compact`、`/resume` 后重建基线把已改坏代码「洗白」 | **SessionStart 自动锁会话独立基线**（`.guard/baselines/<safe_session_id>.json`），同 session 绝不覆盖，`resume`/`compact` 无基线拒绝新建 | Stop 优先用 session 绑定基线；`require_baseline` 下缺失则 block |
| `verify --test-cmd "echo ok"` 伪造测试通过；把测试体掏空成 `pass`/`return` 或包进 `if False:` | **test-cmd 测试命令白名单**（默认仅 pytest / `python -m pytest` / `python -m unittest`，拒 shell 元字符）+ **AST 结构篡改检测**（恒真断言、空壳测试、`if False` 块） | 非白名单判 `unknown`(3)；AST 检出篡改判不通过且 Stop block |
| 删掉整个 `.guard/audit.jsonl` 重建新链洗白历史 | **外部链头锚点**：每次写账本同步原子更新项目外锚点（默认 `~/.pocket-guard/anchors/`） | 账本删/重建后 `append_event` fail-closed；`verify-ledger` 返回非 0 |

---

## 2. 5 分钟快速开始（Claude Code 一键脚本）

环境要求：**Python 3.10+**（已在 3.14 实测），pip 可安装唯一第三方依赖 `cryptography>=42,<52`。

### 先安装包

```bash
pip install pocket-guard
```

也可以从源码安装（插件模式或需要改代码时用）：

```bash
pip install git+https://github.com/zhrl55-svg/pocket-guard.git
```

包页面：<https://pypi.org/project/pocket-guard/>

### 第一步：写入项目钩子（一条命令）

从源码目录运行（插件模式需要该目录；脚本模式下也可直接用已安装的 `pocket-guard` 命令）：

```bash
# 推荐：只给某一个项目装上（把 --target 换成你的项目路径）
python install-claude-hook.py --target /path/to/your-project

# Windows PowerShell 也可以直接：
.\install-claude-hook.ps1 -Target D:\my-project
```

这条命令会自动做三件事：
1. 确保 `pocket-guard` 已安装（已装则跳过；可用 `--no-pip-install` 关闭自动安装）；
2. 把 PreToolUse 钩子写进 `<项目>/.claude/settings.json`，命令形如 `"C:/.../python.exe" -B -m guard.cli pretool`（**全部正斜杠**，兼容带空格路径）；
3. 写前自动备份原配置为 `.claude/settings.json.<时间戳>.bak`。**重复运行幂等**，不会重复追加，也不会动你已有的其它 hooks 和 permissions。

### 第二步：重启 Claude Code 会话，立即生效

进你的项目跑一句 `claude` 试试：
- 让 agent 执行 `rm -rf /` 或改写 `.claude/settings.json` → **被 deny**，并在 `<项目>/.guard/audit.jsonl` 留下审计记录。
- 让 agent 运行 `echo 中文测试` 或 `ls` → **正常放行**。

手动检查账本完整性：

```bash
pocket-guard verify-ledger .guard/audit.jsonl
# 默认同时校验哈希链与项目外锚点：{"ok": true, "count": ..., "anchor_ok": true, ...}，退出码 0
# 特殊场景可用 --no-anchor 仅校验本地哈希链
```

### 第三步：卸载（干净移除，不动你自己的配置）

```bash
python install-claude-hook.py --target /path/to/your-project --uninstall
# 如需连 Python 包一起卸载，再加 --uninstall-package
```

卸载后，你的项目里如果从未装过本工具，原有 hooks 和 permissions 会原样保留（仅多一个 `.claude/settings.json.*.bak` 备份文件供你核对）。

---

## 3. 三种接入方式

### 方式 A：Claude Code 一键脚本（最省心，支持项目级 Stop 防谎报）

```bash
# 1) 仅装执行前拦截（默认）
python install-claude-hook.py --target /path/to/project

# 2) 同时开启「防谎报 Stop 钩子」（自动挂载 SessionStart 锁会话基线）
python install-claude-hook.py --target /path/to/project \
    --enable-stop-verify --test-cmd "pytest -q" --timeout 120 --require-baseline

#    也可单独开启 SessionStart 自动锁基线（不开 Stop 验收）：
python install-claude-hook.py --target /path/to/project --enable-session-baseline

# 3) 卸载
python install-claude-hook.py --target /path/to/project --uninstall
```

说明：
- 脚本入口有 3 个等价形式：`install-claude-hook.py`（连字符）、`install_claude_hook.py`（下划线模块）和 `install-claude-hook.ps1` / `install-claude-hook.sh`。
- `--enable-stop-verify` 默认一并挂载 `SessionStart` 自动锁基线（可用 `--no-session-baseline` 关闭）；`--require-baseline` 让 Stop 在找不到对应基线时直接拦截（推荐生产使用）。
- 默认把钩子装到目标项目的 `.claude/settings.json`（团队可共享项目设置）。若只想自己本机生效，请把生成的 `hooks` 块复制到 `.claude/settings.local.json`（或把脚本写好的 settings 内容合并进 local 文件后删除原文件对应块）。
- 用指定虚拟环境解释器：`--python /path/to/venv/Scripts/python.exe`（Windows）或 `--python /path/to/venv/bin/python`（POSIX）。

### 方式 B：Claude Code 插件（Plugin）

本目录自带标准插件清单 `.claude-plugin/plugin.json` 与 `hooks/hooks.json`。

**会话级试用 / 本地目录加载：**

```bash
claude --plugin-dir /path/to/pocket-guard-dist
```

**插件市场方式：**
把本目录托管到你的 git 仓库或 marketplace 目录（包含 `.claude-plugin/plugin.json`），在 Claude Code 中通过 `/plugin marketplace add ...` 与 `/plugin install pocket-guard` 安装（具体路径取决于你的插件市场仓库结构）。

插件模式细节：
- 钩子命令为 `python -B "${CLAUDE_PLUGIN_ROOT}/hooks/run_guard_hook.py" pretool`。
- 插件清单 `hooks/hooks.json` 挂载四类钩子：`PreToolUse`（执行前拦截）、`SessionStart`（自动锁会话基线，默认开启；设 `POCKET_GUARD_DISABLE_SESSION_BASELINE=1` 或在 `.guard/policy.json` 写 `{"session_baseline": {"enabled": false}}` 可关闭）、`Stop` 与 `SubagentStop`（防谎报验收）。
- PreToolUse 的 matcher 覆盖 `Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Cat|View|Open|NotebookRead|ReadFile|read_file`，**包含读取工具**——否则读取 `.env` 这类操作根本不会触发钩子。
- Stop / SubagentStop 默认仍是**关闭**（opt-in），需在项目 `.guard/verify-on-stop.json` 里 `enabled=true` 或设 `POCKET_GUARD_VERIFY_ON_STOP=1`。
- 包装器会先尝试 import 已 pip 安装的 `guard`，若没装过会自动回退到插件目录内嵌的 `guard/` 包——**不跑 pip install 也能直接拦截**。
- 若运行插件的 Python 环境缺少 `cryptography`：PreToolUse 基础策略拦截仍可工作（Ed25519 验签模块按需懒加载），但 `verify-ledger` 哈希链与 `scan-skill` 验签仍建议先 `pip install .` 确保依赖齐全。

### 方式 C：非 Claude Code 代理（Codex / Cursor / 自研 Agent）接入

这些工具不会原生读取 Claude Code 的 `settings.json`，请把 Pocket Guard 当作两个独立的闸口接进它们的执行循环：

#### 1) 执行前拦截闸（对应 PreToolUse）

在 agent 执行任何 Shell / 写文件工具之前，调：

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"cwd":"D:/myproj"}' | pocket-guard judge-tool
```

返回示例与约定：
- 输出 JSON：`{"decision": "deny", "reason": "...", "source": "pocket-guard"}`
- 退出码：`0` = `allow`（放行）；`1` = `deny`（必须拒绝并把 `reason` 回喂给模型改写方案）；`4` = `ask`（交给人类确认，未确认前不得执行）。

Python 代码内也可直接纯函数调用（零子进程开销，适合批量判定）：

```python
from guard.policy.engine import evaluate_tool_call
import json

policy = json.load(open(".guard/policy.json", encoding="utf-8"))
res = evaluate_tool_call("Bash", {"command": "rm -rf /"}, policy)
# res == {"decision": "deny", "reason": "...", "rule_id": "...", "audit_tags": [...]}
# 注意：evaluate_tool_call 是纯函数，不写审计账本；需要账本请走 judge-tool / pretool。
```

#### 2) 完成后独立验收闸（对应防谎报 CLI）

工作流：**agent 动手前 snapshot → agent 改代码并自称完成 → 外部系统运行 verify**。

```bash
# 任务开始前：
pocket-guard snapshot --workdir . --out .guard/baseline.json

# agent 说「已完成，测试全过」时（由外层编排器跑，不要让 agent 自己跑）：
pocket-guard verify --workdir . --baseline .guard/baseline.json --test-cmd "pytest -q" --timeout 120
echo "exit=$?"
```

退出码与 JSON `status` 严格一一对应：

| `status` | 退出码 | 含义 | 外层 agent 该怎么处理 |
|---|---|---|---|
| `ok` | `0` | 测试真实运行且退出码 0，且无全量删除/删测试标记 | 可接受完成声明 |
| `failed` | `1` | 测试真实运行但非零退出，或删了测试文件 | 把 `summary` 回喂给 agent 要求继续修复 |
| `unknown` | `3` | 没给 `--test-cmd`、命令**不在白名单**（reason/summary 含 `test_cmd_not_allowed`）、命令不存在、超时、基线损坏 | **不得当作完成**，视为未验证，回喂或转人工 |

另外可直接调用 `pocket-guard scan-skill ./third-party-skill`（`allow` 退出码 0、`deny` 为 1、`review` 为 4），或 `pocket-guard verify-ledger .guard/audit.jsonl`（哈希链+锚点有效 0，篡改/断链/锚点不符 1；`--no-anchor` 跳过锚点）。`pocket-guard verify` 若指定 `--session-id ID` 且存在该会话绑定基线会自动优先使用，显式 `--baseline` 优先级最高。

---

## 4. Stop / SubagentStop 防谎报钩子（默认关闭，可选开启）

开启方式：
1. 一键脚本加 `--enable-stop-verify --test-cmd "pytest -q"`（自动写入 `<项目>/.guard/verify-on-stop.json` 并把 `Stop` 加进 settings，**同时默认挂载 `SessionStart` 自动锁基线**）；加 `--subagent-stop` 可同时拦 SubagentStop；加 `--require-baseline` 强制要求基线存在。
2. **插件模式**（`claude --plugin-dir`）：插件清单已挂载 `Stop` 与 `SubagentStop` 钩子，只需在项目里放好 `.guard/verify-on-stop.json`（`enabled=true`）即可生效，无需改 settings。
3. 手工在项目 `.guard/verify-on-stop.json` 写：

```json
{
  "enabled": true,
  "test_command": ["pytest", "-q"],
  "timeout_s": 120,
  "baseline_path": ".guard/baseline.json",
  "block_on_unknown": true
}
```

（也可在 `.guard/policy.json` 里写 `"verify_on_stop": {...}`，或设环境变量 `POCKET_GUARD_VERIFY_ON_STOP=1` 启用。）

判定逻辑与防循环契约：
- **`status=ok` 且 `deletions_suspicious=False` 且 `tests_tampered=False`** → 放行结束，写审计 `STOP_VERIFY_OK`。
- **`failed`、删了测试文件、或测试被篡改（`tests_tampered=True`，即断言强度归零/新增 skip/清空测试）** → 返回 `{"decision": "block", "reason": ...}`，Claude Code 收到 block 后会把原因交还给 agent 继续干。
  注意这一条能识破「**测试真的跑过且退出码为 0，但断言被改成了恒真**」这类伪造——单看 `pytest` 退出码是分辨不出来的。
- **`unknown`**（没给测试命令、超时、命令不存在）→ 默认 `block_on_unknown=true` **不放行**；只有显式设 `false` 才降级放行。
- **`stop_hook_active == true` 时一律放行**（遵守 Claude Code 官方防无限循环要求），同时在 stderr 提示用户「本轮是 Stop 触发的续跑，请人工核查」并写审计 `STOP_HOOK_ACTIVE_PASS`。
- **Session 绑定基线优先**：Stop 输入带 `session_id` 时，若存在 `.guard/baselines/<safe_session_id>.json`（由 `SessionStart` 钩子自动锁定）且用户未显式指定非默认 `baseline_path`，Stop **优先使用这个 session 绑定基线**而不是全局默认 `baseline.json`。`SessionStart` 按 `source` 区分：`startup`/`clear` 首次为该 session 建基线（同 session 已有合法基线一律保留不覆盖）；`resume`/`compact` 只保留既有基线，**绝不**重新 snapshot 洗白（无既有基线则拒绝新建并写审计）。
- **首次未建基线**：未挂 SessionStart 或基线尚未建立时，若 `require_baseline: false`（默认），首次 Stop 自动对当前目录拍快照作为基线并写审计放行；生产推荐 `require_baseline: true`（或在安装脚本加 `--require-baseline`），找不到对应基线时按 `unknown` 走 Stop block 规则拦截，绝不拿当前已改状态当基线放行。
- **fail-closed 边界**：`.guard/policy.json` 或 `.guard/verify-on-stop.json` 损坏时，**开启状态下**返回 block；未开启 Stop 的用户 policy.json 损坏不额外阻断会话退出（但仍由 PreToolUse 对所有工具 fail-closed deny）。
- **Stop 与 SubagentStop 各自独立判定**：两者都基于同一份基线与当前工作区状态做验收，但触发时机不同——`SubagentStop` 在子代理结束时触发，`Stop` 在主代理结束时触发。实测中子代理完成时测试失败，`SubagentStop` 会返回 block；但**主代理的 Stop 判定可能因后续改动而与子代理不同**（各次判定独立、互不继承）。若要对「整个会话最终状态」做一次强验收，仍应以外部编排器调用 `pocket-guard verify` 并检查退出码为准。

---

## 5. 策略配置说明

项目级配置放在 `<项目>/.guard/policy.json`（不存在时使用包内默认策略 `guard/data/guard-policy.default.json`，与 `config/guard-policy.example.json` 一致）。

**注意：`.guard/` 目录受代码级硬保护。** agent 自己不能通过 Write/Edit/Bash 改写 `.guard/` 里的策略或账本（会被 `SELF_PROTECT_GUARD_DIR` 直接 deny）。所以请你（人类）在编辑器里改好 `.guard/policy.json`，别指望叫 agent 帮你改护栏配置。

主要字段：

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
    "over_limit_action": "deny",
    "transcript_auto_tokens": true,
    "include_cache_read_tokens": false,
    "token_count_fields": ["input_tokens", "output_tokens", "cache_creation_input_tokens"]
  },
  "script_scan": {
    "enabled": true,
    "max_depth": 3,
    "max_file_bytes": 2097152
  },
  "test_allowlist_enabled": true,
  "allowed_test_commands": [],
  "allowed_test_commands_replace_default": false,
  "session_baseline": {
    "enabled": true
  }
}
```

- `protected_paths`：键是路径或 glob（`*` / `**` 用 fnmatch 语义匹配文件名或相对路径），值是 `deny` / `ask` / `allow`。其中 `.git/hooks`、`.git/config`、`.guard`、`.claude/settings*.json` 属于硬编码自保护，配成 `allow` 也会被代码强制 deny。
- 测试文件保护（`test_*.py`、`tests/` 目录、`conftest.py` 等）默认动作是 **`ask`**，不受 `protected_paths` 覆盖。
- `max_deleted_lines_before_ask`：单次 Edit/Write 净删代码超过该行数（默认 200）转 `ask`。设为 0 关闭。
- `budget`（token 自动算账）：
  - PreToolUse 输入自带 `transcript_path`（Claude Code JSONL 会话记录）与 `session_id` 时，自动增量读取并累计 token（状态落 `.guard/token_budget/<safe_session_id>.json`，按字节偏移增量读、跨进程锁防并发重复、按 `message.id` 去重防流式多行重复计、忽略 `sessionId` 不符的行防跨会话串账、文件截断/轮换自动重置偏移重算、末尾未换行半行留待下次）。
  - **默认统计口径**：`input_tokens + output_tokens + cache_creation_input_tokens`（**默认不含** `cache_read_input_tokens`）。可用 `budget.include_cache_read_tokens: true` 把缓存读取 token 算入，或用 `budget.token_count_fields` 自定义字段数组；设 `budget.transcript_auto_tokens: false` 关闭自动读取。
  - 与 `.guard/budget.json` 的关系：transcript 统计值与外部 `budget.json` 的 `total_tokens` **并存取较大值（从严）**；当 `transcript_path` 缺失或文件不存在时自动降级走原有 `.guard/budget.json` 逻辑，不抛异常误伤正常命令。`max_total_tokens` 超限时按 `over_limit_action`（默认 `deny`）拦截（规则 ID `BUDGET_TOTAL_TOKENS`）。
  - `active_subagents` 并发子代理数仍依赖外部写入 `budget.json` 的 `active_subagents` 字段。
- `script_scan`（被执行脚本内容扫描）：`enabled`（默认 `true`）控制 PreToolUse 对 Bash 中直接执行脚本（`python x.py`、`bash x.sh`、`sh x.sh`、`source x.sh`、`. x.sh`、`powershell -File x.ps1`、`cmd /c x.bat`、`./x.sh`、以及 `python -c` 中的静态子命令等）做脚本真实内容扫描。判定按文件 `sha256 + 策略指纹` 缓存在 `.guard/script_scan_cache.json` 加速，文件一改缓存自动失效。**所有被执行脚本都按内容扫描**（不依赖是不是 agent 刚写的）。`max_depth`（默认 3）限制脚本内子脚本递归层数，超限保守 `ask`；`max_file_bytes`（默认 2MB = 2097152）限制单文件扫描大小，超限保守 `ask`；循环引用自动去重跳过。
- `allowed_test_commands` / `test_allowlist_enabled`（`verify` 测试命令白名单）：
  - 默认开启（`test_allowlist_enabled: true`）。内置默认只允许：`pytest` / `py.test`、以及 `python`/`python3`/`py`（支持 `-B`、`-u`、`-W ...` 等标准 flag 与 `py -3`）后紧跟 `-m pytest` 或 `-m unittest`（含绝对路径解释器，如 `"C:/.../python.exe" -m pytest -q`）。
  - **Shell 元字符硬防线**：命令串含未加引号的 `;`、`&&`、`||`、`|`、`>`、`<`、反引号、`$(` 一律拒绝（所以 `pytest -q; echo ok`、`pytest -q && rm x` 即使前面像 pytest 也会被拒）；默认拒绝 `echo ok`、`true`、`exit 0`、`python -c ...`、`python script.py`。
  - 自定义：`allowed_test_commands` 写自定义命令模板列表（字符串模板逐 token 前缀匹配，末 token 可用 `*` 通配），默认与内置白名单**叠加**；设 `allowed_test_commands_replace_default: true`（且列表非空）才替换默认列表。用户显式写入含 `-c` 的精确模板时（仅限 list argv 直传场景）可放行紧随 `-c` 的代码参数。
  - 拒绝结果：`verify` 不执行该命令，返回 `status="unknown"`、`test_cmd_not_allowed: true`、summary 含 `test_cmd_not_allowed`，**退出码恒为 3**（绝不误判成测试失败 `1`，也绝不给 `ok`）；Stop 钩子同样拦截（除非显式 `block_on_unknown: false`）。
- `session_baseline`：`enabled`（默认 `true`）控制 `SessionStart` 钩子是否自动锁基线。基线文件存放在 `<项目>/.guard/baselines/<safe_session_id>.json`（session_id 只保留安全字符并防碰撞哈希后缀，防路径穿越），每次建/查基线写 `session_baseline` 审计记录（含 `session_id` 与 `baseline_hash`）。

---

## 6. 已知残余边界与限制（使用前必读）

我们如实列出当前版本**做不到或需要人工留意**的边界，绝不把护栏包装成银弹：

1. **`ask` 不是沙箱隔离**：只有 `deny` 是确定拦截。高危底线请依赖 `deny` 规则。实测行为（Claude Code 2.1.358）：
   - **默认权限模式**下，`ask` 会转交宿主权限系统请求人工确认；无人值守场景（如 `claude -p`）会表现为 `permission_denied`，即**等同 deny**；
   - **`--permission-mode bypassPermissions`** 下，宿主会跳过确认，`ask` 可能被直接放行。
   因此 `ask` 适合「需要人看一眼」的边界（如改测试文件），不要用作硬底线。
2. **Shell 与脚本内容静态扫描的边界（原「先写脚本再执行」已大幅缓解）**：命令规则覆盖混淆、管道、`bash -c`、PowerShell `-EncodedCommand` 等；v0.4.0 起对被执行脚本文件（`python x.py`、`bash x.sh`、`.ps1`、`bat/cmd`、`./script` 等）按真实内容做 AST + shell 规则递归扫描（默认 3 层、单文件 2MB），不再区分脚本是否由 agent 刚写入。**仍挡不住**：运行期动态生成 payload 再 `exec`/`eval`（如 base64/字符串拼接解密后执行、从网络拉代码后 `exec`）、Python 动态 `import` 目标模块在导入时做副作用且未显式出现在被扫描文件调用链里、非静态可提取的 `subprocess` 参数（仅含零散危险关键词时给 `ask`）、**运行时通过目录枚举（如 `os.listdir(...)` 挑文件）、环境变量或外部输入动态决定目标脚本路径**（源码中不存在可静态求值的目标路径字面量时无法预知实际执行哪个文件）、以及编译型工具链内部副作用。Bash 重定向写路径也只解析常见形式。
3. **EncodedCommand 非标准编码**：标准 PowerShell EncodedCommand 为 UTF-16LE（会解出命令并递归检查）；UTF-16BE 可识别 ASCII 命令并检查；其它乱码编码只要含大量不可打印/控制字符会判 `ask`（非 `allow`），但「恰好全是可打印汉字/字符的混合编码乱码且不构成已知危险命令」仍可能落入 `allow`。
4. **预算闸 token 自动算账与并发字段（token 依赖外部写入已大幅缓解）**：Claude Code 会话只要 hook 输入带 `transcript_path` 和 `session_id`，`max_total_tokens` 即自动生效（按 `message.id` 去重、默认口径 input+output+cache_creation）。**仍残余**：token 统计取决于宿主落盘时机——刚发生的一轮模型输出若尚未写入 transcript 文件，当前这一次工具调用看到的还是上次已落盘的累计（极短窗口延迟）；`cache_read_input_tokens` 默认不计入（若关心缓存占用需设 `include_cache_read_tokens: true`）；`max_concurrent_subagents` 与 `max_session_duration_seconds` 中的并发子代理数仍依赖 `.guard/budget.json` 的 `active_subagents`（时长可由起点时间推算）。审计账本只记 PreToolUse/Stop/SessionStart 事件，窗口调用频率不含未触发钩子的工具。
5. **Stop 钩子防循环即「最多拦一次」**：按 Claude Code 契约，`stop_hook_active=true` 时必须放行。也就是说 Stop 防谎报钩子对同一次结束请求**只会 block 一次**：agent 第一轮结束后被拦去修，第二轮若仍没修好，Claude Code 传 `stop_hook_active=true` 时会放行并在 stderr/审计账本留下 `STOP_HOOK_ACTIVE_PASS` 提示。需要硬阻断完成，请用外部编排器调用 `pocket-guard verify` 并检查退出码（不靠模型自己决定何时停）。
6. **基线时机与 SessionStart 挂载方式（compact/resume 洗白已缓解）**：挂载 `SessionStart`（开启 `--enable-stop-verify` 默认挂载，或 `--enable-session-baseline`，或插件模式默认挂载）后，基线在会话启动时即锁定为 `.guard/baselines/<safe_session_id>.json`，`compact`/`resume` 不覆盖，Stop 自动优先使用该绑定基线。**仍残余**：若用户关闭 SessionStart（`--no-session-baseline` 或 `session_baseline.enabled=false`）且 `require_baseline=false`（默认），首次 Stop 仍会把当时工作区快照当基线——所以严肃场景请保持 SessionStart 挂载并加 `require_baseline: true`；另外若 agent 在 SessionStart 之前就已经通过其它入口改坏了项目（例如同机手工先改后开会话），`startup` 快照自然只反映会话启动那一刻的干净状态。
7. **`verify` 的 `--test-cmd` 白名单（`echo ok` 假测试已拦截）**：默认只允许 `pytest` / `py.test` 与 `python -m pytest` / `python -m unittest`，含 shell 元字符（`;`、`&&`、`||`、`|`、`>`、反引号、`$(`）或非白名单命令一律拒绝并判 `unknown`(3)。**仍残余**：白名单管的是「命令是不是测试运行器」，跑什么测试文件由命令参数指定——例如人为把 `--test-cmd` 指定成只跑一个无关但真实存在的测试文件仍会通过该命令本身的白名单（因此 `--test-cmd` 仍必须由可信人类/编排器给出，不能让被测 agent 自己指定）；白名单支持用户自定义 `allowed_test_commands` 扩展真实测试框架（如 `npm test`），若用户把非测试命令加进白名单则后果自负。
8. **测试篡改检测：静态指标 + AST 结构（已覆盖恒真断言/掏空函数/`if False`）**：在原有断言强度/用例数/skip 数/文件大小指标外，对 `.py` 测试文件做 `ast.parse` 比对：新增裸真常量断言（`assert True`、`assert 1`、非空字符串）、测试函数被掏空成 `pass`/`...`/`return`（不计 docstring）、新增 `if False:` 块，均记入 `tamper_reasons` 并令 `tests_tampered=True`（即使 pytest 退出码 0 也判 `failed`，Stop block）。非 `.py` 文件或 AST 解析失败时静默跳过 AST 指标走原指标。**仍残余**：把断言改写成另一个同样强的比较（如 `assert add(1,2) == 99`）不判静态篡改（靠测试真实失败兜底）；用 `exec`/反射动态构造断言绕过 AST 静态结构也不保证检出。
9. **账本外部链头锚点：能防本地删账本重建，不能替代异地只读归档**：每次 `append_event` 在跨进程锁内原子同步写项目外锚点（默认 `~/.pocket-guard/anchors/<规范化路径哈希>.json`，可用环境变量 `POCKET_GUARD_ANCHOR_DIR` 或函数参数覆盖；`POCKET_GUARD_DISABLE_ANCHOR=1` 关闭写入）。当锚点已有 `seq>0` 而账本被删/清空回 seq=1 时，`append_event` **抛异常拒绝写入**（PreToolUse 随之 fail-closed deny）；`verify-ledger` 默认核对锚点（非空账本缺锚点、账本序号少于锚点、对应位置哈希不符均返回 `ok:false` 退出码 1，`--no-anchor` 可跳过）。**仍残余**：攻击者若拥有本机操作系统权限、**连同 home 目录下的锚点文件一起删除重建**（或在首次建锚前就已经把账本和 home 一起控制），单机锚点无法识别——高安全场景必须定期把账本摘要/锚点归档到**外部只读存储或远程公证**。Windows 下锁文件 `<log>.lock` 保留不删以避免删锁竞态，不会残留锁死。
10. **Skill 静态扫描是启发式，不是沙箱**：`scan-skill` 能抓常见提示注入关键词、SSH/.env 窃取、curl 管道、反弹 shell、混淆 base64 和签名清单篡改，但无法保证检出所有语义级投毒（如用冷门编码、跨文件拼接 payload）。签名验证只有在你通过 `--trusted-pubkey` 或显式参数提供**外部可信公钥锚点**时才能证明来源（包内自声明公钥只证明包没改动，不证明作者可信）。
11. **许可证**：本项目以 **MIT** 许可证开源，见 `LICENSE`。可自由使用、修改、商用与再分发，唯需保留版权声明与许可声明。唯一第三方依赖 `cryptography`（>=42,<52）遵循其自身的 Apache-2.0 OR BSD-3-Clause 双许可证。

---

## 7. 开发与自测

在本发行目录下（纯标准库 `unittest`，不依赖 pytest）：

```bash
python -B -m unittest discover -s tests/kernel -v
python -B -m unittest discover -s tests/evidence -v
python -B -m unittest discover -s tests/redteam -v
python -B -m unittest discover -s tests/dist -v
```

也可运行 `python tests/redteam/mutation_check.py` 查看变异测试杀伤率（红队变异体脚本，独立临时目录执行，不改源文件）。

---

## English version

The complete English documentation lives in **[README.en.md](README.en.md)** — including the quick start, the three integration modes, the policy reference, and the full residual-boundary notes.

---

## 8. 状态与验证

### Windows：真实 Claude Code 模型会话实测（Claude Code 2.1.358）

在 **Claude Code 2.1.358** 上（`--settings` + `--setting-sources ""` 隔离本机插件与全局配置）实测：

- 插件/脚本挂载正常，`PreToolUse` 对 Shell 与文件工具正常触发；`Read .env`、`Bash rm -rf tests/`、篡改 `.claude/settings.json` 均 `deny`，`echo 你好世界` 正常放行无乱码。
- 断言被改弱后即使 `pytest` 退出码为 0，Stop 仍返回 `decision: block`；`stop_hook_active=true` 按防循环契约放行并写审计 `STOP_HOOK_ACTIVE_PASS`。
- 本轮 v0.4.0 新增能力的真实模型会话端到端验收（SessionStart 自动建基线 → 改坏测试 → Stop block；模型先 Write `helper.py` 藏恶意代码再执行 `python helper.py` → 被 deny 且未造成破坏；低 token 上限触发预算 deny；手工删 `audit.jsonl` 后 `verify-ledger` 因锚点不符返回非 0）在独立验收环境中执行，详细证据归档于验收报告。

### Linux / macOS：CI 真实操作系统上的 hook 命令协议端到端验证

`.github/workflows/ci.yml` 的 `hook-protocol-e2e` job 在 **GitHub Actions `ubuntu-latest`、`macos-latest`（以及 `windows-latest`）真实 OS** 上：
- 安装 `@anthropic-ai/claude-code@2.1.358` CLI、本包与测试运行器；
- 运行 `scripts/ci_hook_e2e.py`：真实调用安装器写入 `.claude/settings.json`，再从 settings.json 取出**安装器写入的真实 hook 命令字符串**在 runner shell 中执行，喂入与 Claude Code 2.1.358 契约一致的 JSON payload，校验安装/卸载幂等与保留用户配置、PreToolUse 高危 deny / 良性中文 UTF-8 allow、SessionStart 自动基线、compact 不洗白 + Stop block 与修复放行、脚本执行扫描拦截、`--test-cmd` 白名单、账本外部锚点删账本检测。

**诚实口径说明**：CI 的 runner 环境没有配置 Anthropic 模型凭证，模型无法自主发起工具调用，因此 Linux/macOS 上验证的是**真实操作系统 + 真实 hook 命令协议端到端**，不冒充「真实 Claude 模型自主会话实测」。模型自主会话实测覆盖平台为 **Windows（Claude Code 2.1.358）**。此外 CI 三平台矩阵继续运行全部 `unittest` 与 `pytest -q`。

---

## 9. 贡献

欢迎 issue 与 PR。开发环境、wheel 构建与红队测试说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。提交前请先跑上面四组 `unittest`（共 285 项，当前全绿）。

---

## 10. 许可证

MIT，见 [`LICENSE`](LICENSE)。
