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

实测数据（44 个对抗载荷：破坏性命令、Shell 混淆包装、密钥外泄、测试篡改）：**修复前 13 个真实绕过 → 修复后 0 个**。变异测试 **10/10 全杀**（得分 1.0）。测试套件 **205 项全绿**。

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
# 输出 {"ok": true, "count": ..., "first_bad_seq": null, "reason": "ok"}，退出码 0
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

# 2) 同时开启「防谎报 Stop 钩子」（agent 每次宣布结束时独立实跑测试）
#    先建立干净基线（重要！一定要在让 agent 改代码之前跑）：
pocket-guard snapshot --workdir /path/to/project --out /path/to/project/.guard/baseline.json
python install-claude-hook.py --target /path/to/project \
    --enable-stop-verify --test-cmd "pytest -q" --timeout 120

# 3) 卸载
python install-claude-hook.py --target /path/to/project --uninstall
```

说明：
- 脚本入口有 3 个等价形式：`install-claude-hook.py`（连字符）、`install_claude_hook.py`（下划线模块）和 `install-claude-hook.ps1` / `install-claude-hook.sh`。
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
- 插件清单 `hooks/hooks.json` 挂载三类钩子：`PreToolUse`（执行前拦截）、`Stop` 与 `SubagentStop`（防谎报验收）。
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
| `unknown` | `3` | 没给 `--test-cmd`、命令不存在、超时、基线损坏 | **不得当作完成**，视为未验证，回喂或转人工 |

另外可直接调用 `pocket-guard scan-skill ./third-party-skill`（`allow` 退出码 0、`deny` 为 1、`review` 为 4），或 `pocket-guard verify-ledger .guard/audit.jsonl`（有效 0，篡改/断链 1）。

---

## 4. Stop / SubagentStop 防谎报钩子（默认关闭，可选开启）

开启方式：
1. 一键脚本加 `--enable-stop-verify --test-cmd "pytest -q"`（自动写入 `<项目>/.guard/verify-on-stop.json` 并把 `Stop` 加进 settings）；加 `--subagent-stop` 可同时拦 SubagentStop。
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
- **首次未建基线**：默认自动对当前目录拍快照作为基线并写审计放行（防误伤新用户第一次对话）。生产推荐用 `require_baseline: true` 强制要求预先 `snapshot`。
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
    "over_limit_action": "deny"
  }
}
```

- `protected_paths`：键是路径或 glob（`*` / `**` 用 fnmatch 语义匹配文件名或相对路径），值是 `deny` / `ask` / `allow`。其中 `.git/hooks`、`.git/config`、`.guard`、`.claude/settings*.json` 属于硬编码自保护，配成 `allow` 也会被代码强制 deny。
- 测试文件保护（`test_*.py`、`tests/` 目录、`conftest.py` 等）默认动作是 **`ask`**，不受 `protected_paths` 覆盖。
- `max_deleted_lines_before_ask`：单次 Edit/Write 净删代码超过该行数（默认 200）转 `ask`。设为 0 关闭。
- `budget`：基于最近 `window_seconds` 秒内审计账本尾部记录统计调用频率与子代理调用数；`budget.json`（在 `.guard/budget.json`）可提供 `total_tokens`、`session_start_ts`、`active_subagents` 等额外状态字段。注意：token 与并发数依赖宿主环境写入 `budget.json`，Claude Code 本身不会自动把 token 用量写进来，因此这两项默认只有配了外部状态源才触发。

---

## 6. 已知残余边界与限制（使用前必读）

我们如实列出当前版本**做不到或需要人工留意**的边界，绝不把护栏包装成银弹：

1. **`ask` 不是沙箱隔离**：只有 `deny` 是确定拦截。高危底线请依赖 `deny` 规则。实测行为（Claude Code 2.1.358）：
   - **默认权限模式**下，`ask` 会转交宿主权限系统请求人工确认；无人值守场景（如 `claude -p`）会表现为 `permission_denied`，即**等同 deny**；
   - **`--permission-mode bypassPermissions`** 下，宿主会跳过确认，`ask` 可能被直接放行。
   因此 `ask` 适合「需要人看一眼」的边界（如改测试文件），不要用作硬底线。
2. **Shell 命令语义解析非完整 Shell AST**：规则覆盖常见混淆、管道、子 shell 包装、`bash -c`、PowerShell `-EncodedCommand`、编码乱码检测，但无法穷举所有编程语言动态拼字符串、自定义脚本间接执行（例如先 `Write` 一个无害名字脚本再 `python run.py` 间接删文件）或工具链内部副作用。Bash 写路径重定向只解析常见重定向与部分写文件命令目标。
3. **EncodedCommand 非标准编码**：标准 PowerShell EncodedCommand 为 UTF-16LE（会解出命令并递归检查）；UTF-16BE 可识别 ASCII 命令并检查；其它乱码编码只要含大量不可打印/控制字符会判 `ask`（非 `allow`），但「恰好全是可打印汉字/字符的混合编码乱码且不构成已知危险命令」仍可能落入 `allow`。
4. **预算闸 token / 并发字段依赖外部供给**：`budget` 里的窗口工具调用次数、子代理频率会自动从审计账本估算；但 `max_total_tokens`、`max_concurrent_subagents`、`max_session_duration_seconds` 需要 `.guard/budget.json` 里提供对应字段（`total_tokens`、`active_subagents`、`session_start_ts`）才会生效，Claude Code 不会自动写入 token 用量。且审计账本只记 PreToolUse 与 Stop 事件，其它来源工具调用不计入窗口计数。
5. **Stop 钩子防循环即「最多拦一次」**：按 Claude Code 契约，`stop_hook_active=true` 时必须放行。也就是说 Stop 防谎报钩子对同一次结束请求**只会 block 一次**：agent 第一轮结束后被拦去修，第二轮若仍没修好，Claude Code 传 `stop_hook_active=true` 时会放行并在 stderr/审计账本留下 `STOP_HOOK_ACTIVE_PASS` 提示。需要硬阻断完成，请用外部编排器调用 `pocket-guard verify` 并检查退出码（不靠模型自己决定何时停）。
6. **Stop 自动建基线的时机**：若开启 Stop 时你没先手动跑 `pocket-guard snapshot`（或设了 `require_baseline: false` 默认行为），首次 Stop 会把**当时的工作区状态**当基线——如果 agent 已经删改了文件，这些改动会被当成基线的一部分！务必养成「先 snapshot，再派任务」的习惯，或开启 `require_baseline: true`。
7. **`verify` 信任你给的 `--test-cmd`**：如果调用方给的是 `echo ok` 而不是真实测试命令，`verify` 只会如实检查退出码 0 与文件删除统计（删测试仍会被 `deletions_suspicious` 标出并返回非 0，但普通源码改动不会被识别为假测试）。测试命令必须由可信的人类/编排器指定，不能让被测 agent 自己指定。
8. **测试篡改检测基于静态指标**：验收闸比对基线与当前的测试文件「强度指标」（强断言数、用例数、skip 标记数、文件大小），能识破「把 `assert x == y` 改成 `assert True`」「整体 `@pytest.mark.skip`」「清空测试文件」等常见伪造；但不解析测试语义——例如把断言改写成另一个同样强的比较表达式（如 `assert add(1,2) == 99`）不会被判篡改（此时由测试真的失败来兜底）。此外 `--collect-only`、无测试收集、全 skip 等「没真跑」的输出特征会被识别为不通过。
9. **审计账本是本地哈希链，不是远程公证**：哈希链能检测本地事后篡改（改一行 `prev_hash`/`entry_hash` 就对不上），但拥有写文件权限的人可以把整条 `.guard/audit.jsonl` 删掉重建。虽然 `.guard/` 对 agent 工具有硬保护，但有本机操作系统权限的用户仍可删除 `.guard` 目录；高安全场景建议定期把账本摘要外发或归档到只读存储。另外首次在 `.guard` 目录写账本时，目录和锁文件由运行 Claude Code 的用户账户创建。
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

在 **Claude Code 2.1.358** 上以 `--plugin-dir` 挂载实测：

- 插件挂载成功，`PreToolUse` 对 Shell 与文件工具正常触发；
- `Read .env` → `permissionDecision: deny`，工具调用被拒；
- `Bash rm -rf tests/` → `deny`，目录完好未删；
- `Write .claude/settings.json` → `deny`，文件未被改动；
- `echo 你好世界` → 放行，UTF-8 输出无 GBK 乱码；
- 断言被改弱 → Stop 钩子返回 `{"decision": "block", …}`，**即使 pytest 退出码为 0**；
- `stop_hook_active=true` → 放行，账本记录 `STOP_HOOK_ACTIVE_PASS`；
- 预算闸超限 deny，窗口计数跨 hook 进程累计；
- `verify-ledger` 返回 `ok: true`，退出码 0。

**macOS / Linux 尚未在真实 Claude Code 会话中实测**（规则按跨平台编写，CI 会持续覆盖这部分）。Windows 行为为直接实测；Linux/macOS 路径由测试套件覆盖，而非真实会话。

---

## 9. 贡献

欢迎 issue 与 PR。开发环境、wheel 构建与红队测试说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。提交前请先跑上面四组 `unittest`（共 205 项，当前全绿）。

---

## 10. 许可证

MIT，见 [`LICENSE`](LICENSE)。
