# Pocket Guard 开箱即用发行版 · 短设计文档（2026-12-28）

## 目标与边界
- **目标**：陌生人拿到 发行目录（本仓库根）（或 wheel 包）后，只按 README 即可 `pip install .`、一条命令把钩子写入目标项目 `.claude/settings.json`（或 `--plugin-dir` / 插件市场方式加载）、获得 PreToolUse 拦截 + 账本审计 + 防谎报 CLI + 可选 Stop/SubagentStop 独立验收闸。
- **非目标 / 不做的**：不修改 原始开发目录 已签收代码与证据；不动 上游能力层项目；不做任何 git push；不替代 Claude Code 权限模型（`ask` 仍交给宿主权限确认流）；不把静态扫描当成沙箱。
- **约束**：Python ≥ 3.10（本机验证 3.14），仅依赖 `cryptography>=42,<52`；所有钩子 stdin/stdout 走二进制 UTF-8，不依赖 GBK 或外部 `PYTHONIOENCODING`；实现者自签无效，最终由证据同事与红队同事独立验收。

## 方案选择（Approaches）
1. **源码内直接 PYTHONPATH 引用 + 拷配置（弃用）**：卸载不干净、目录被移动即坏、易污染宿主环境。
2. **pip 安装包 + 包内内置默认策略 + console script 钩子命令（采用）**：
   - `pretool.py` 默认策略查找顺序：`importlib.resources` / 包内 `guard/data/guard-policy.default.json` → 源码树 `config/guard-policy.example.json`（兼容旧测试直接跑仓库源码）。
   - 一键脚本 `install-claude-hook.py`（提供 `install-claude-hook.ps1` / `.sh` 包装）把 `[python_exe, -B, -m, guard.cli, pretool]` 写入目标项目 `.claude/settings.json`（也可 `--mode stop` / `--all-hooks` 开启 Stop 验收）。由于用 `-m guard.cli` 依赖解释器已安装 `pocket-guard`，脚本在 `--pip-install` 模式下会先调用目标 python `-m pip install <发行目录>`（默认开启，除非 `--no-pip-install`），确保目标解释器一定能 import 到 `guard`。
   - 写 settings 前备份为 `settings.json.bak-pocket-guard`（已存在备份不覆盖最早原件，或按时间戳备份），只增删带标记的自有 hook 项（通过 command 包含 `guard.cli` 且含 `pretool`/`stop` 识别），保留用户其它 matcher 与 hook，幂等；`--uninstall` 只移除自有条目并清理空的自有 matcher 组。
3. **仅插件 manifest（保留为并存入口，不单独作为唯一方案）**：`.claude-plugin/plugin.json` + `hooks/hooks.json` 用 `${CLAUDE_PLUGIN_ROOT}` 指向插件自带 wrapper 脚本，wrapper 内优先 `exec pocket-guard` 或 `python -m guard.cli`（自动探测已安装 console script 或回退到插件目录内嵌 `guard/` 包，保证 `--plugin-dir` 未 pip install 也能跑！）。

## 各模块接口（固定签名）
- `guard/cli.py`（`main(argv)` 返回 int，console script `pocket-guard = guard.cli:main`）：
  - `pretool`：不变。
  - `verify-ledger <path>`：不变。
  - `snapshot --workdir <dir> --out <file>`：调 `snapshot_repo` 写 UTF-8 JSON（原子写临时文件再替换），stdout 输出 `{"ok": true, "path": ..., "files": N}`，退出码 0；失败非 0。
  - `verify --workdir <dir> --baseline <file|-> --test-cmd "<命令字符串>" --timeout 120 [--json-out <file>]`：`--test-cmd` 用 `shlex.split(..., posix=(os.name != "nt"))` 解析成 list（Windows 下 posix=False 并剥离首尾引号），调 `verify_claim`。stdout 输出完整 JSON（含 `status`/`exit_code`/`files_*`/`deletions_suspicious`/`summary`）。退出码：`ok` → 0；`failed` → 1；`unknown` → 3（文档明确：非 0 一律不放行）。缺 `--test-cmd` 时仍执行 `verify_claim(..., None)` 返回 `unknown`（exit 3）。
  - `scan-skill <dir> [--trusted-pubkey <hex>]`：调 `scan_skill_dir`，stdout 输出结果 JSON；退出码：`allow` → 0，`review` → 4，`deny` → 1。
  - `stop`（Stop / SubagentStop hook 入口）与 `stop-subagent`（或统一 `stop` 读取 `hook_event_name`）：从 stdin 读 JSON。
- `guard/hooks/stop.py`：`run_stop_hook(raw_stdin: str, hook_event_name: str = "Stop") -> dict | None`
  - 开关（任一满足才启用，否则返回 None 放行）：项目 `.guard/policy.json` 中 `verify_on_stop.enabled == true`，或环境变量 `POCKET_GUARD_VERIFY_ON_STOP=1`，或存在 `.guard/verify-on-stop.json`（一键脚本 `--enable-stop-verify` 写入该文件并含 `test_command` 列表）。
  - 配置来源：`.guard/verify-on-stop.json`（`{"test_command": ["pytest","-q"], "timeout_s": 120, "baseline_path": ".guard/baseline.json"}`），字段可被 `.guard/policy.json` 的 `verify_on_stop` 覆盖。
  - 若 `stop_hook_active == True`：**直接放行（返回 None）并写一条审计事件** `rule_id="STOP_HOOK_ACTIVE_PASS"`，在 stderr 输出提示（Claude Code 对 Stop hook stderr 展示给用户）。防无限循环。
  - 若无 baseline：若配置了 baseline_path 但文件不存在 → 自动对当前工作区 `snapshot_repo` 建基线并写一条 `STOP_BASELINE_AUTO_CREATED` 审计后放行（首次接入保护，不阻断正常首次对话）；若是显式 `--require-baseline` 则判 unknown → block。
  - 否则读 baseline JSON 调 `verify_claim`：
    - `status == "ok"` 且 `deletions_suspicious == False` → 写审计事件（`kind: "verify_stop"`, `status`, `summary`）后返回 None 放行。
    - `status == "failed"` 或 `deletions_suspicious == True` → 返回 `{"decision": "block", "reason": "[POCKET_GUARD_VERIFY_FAILED] ..."}`（Claude Code Stop hook 的 block 协议），写审计。
    - `status == "unknown"`（超时/没给测试命令/命令不存在）→ 策略默认 `block_on_unknown: true` → 返回 `{"decision": "block", "reason": "[POCKET_GUARD_VERIFY_UNKNOWN] ... 未获得有效测试通过证据..."}`；若配置显式 `block_on_unknown: false` 才放行并记审计。防循环仍由 `stop_hook_active` 兜底。
  - Stop 钩子内部任何未预期异常或策略文件损坏 → fail-closed `block`（并写明 fail-closed 原因），同时尽力写审计。
- EncodedCommand 收敛（`guard/policy/rules.py`）：解码出 `decoded` 后统计可打印字符比例（`ch.isprintable() or ch in "\r\n\t"`），若 `< 0.85` 或含大量 NUL/替换符，返回 `("ask", "EncodedCommand 解码后含大量不可打印字符，无法确认真实命令内容", "BASH_ENCODED_UNPRINTABLE", "encoded_command")`，不进入子命令 allow。正常 UTF-16LE 与 UTF-8 ASCII/中文命令不受影响。
- 安装脚本 `install_claude_hook.py`（仓库根；同时提供 `install-claude-hook.py` 同名入口与 `install-claude-hook.ps1` / `.sh`）：
  - `python install-claude-hook.py --target <项目目录> [--enable-stop-verify --test-cmd "pytest -q"] [--python <解释器路径>] [--no-pip-install]`：默认先用目标 python `pip install <脚本所在目录>`（若失败且 `--no-pip-install` 未给则报错退出，fail-closed，不写半残配置）。写入 settings.json 的命令为 `"<python正斜杠路径>" -B -m guard.cli pretool`（引号包裹路径以兼容空格路径）。matcher 为 `"Bash|Write|Edit|MultiEdit|NotebookEdit"`（缺省 PreToolUse 组）；Stop 启用时额外写 `"Stop"`（以及 `--subagent-stop` 时 `"SubagentStop"`）matcher 组。
  - 每次修改 settings.json 前：若原文件存在且内容会变，复制到 `.claude/settings.json.pocket-guard.bak`（若已存在同名备份则另存带时间戳的 `.bak.YYYYmmddHHMMSS`，绝不覆盖唯一备份）。
  - `--uninstall`：移除所有 command 含 `guard.cli` 与 `pretool`（或 Stop/SubagentStop 里由本工具写入的）的 hook 条目，空 matcher 组移除，其它用户 hooks 原样保留；如启用了 Stop 配置，询问参数 `--keep-policy` 或默认一并清理自己创建的 `.guard/verify-on-stop.json`（仅当带本工具标记 `"installed_by": "pocket-guard"`）。

## Review Focus（测试必须覆盖）
1. pip 安装到干净目录后，在不含源码 cwd 的地方运行 `pocket-guard pretool`（不设 PYTHONPATH），默认策略从包内资源读到 → deny `rm -rf /`。
2. 一键脚本重复跑两次 settings.json 不重复；已有用户自定义 hook（含 PreToolUse 中其它 command）完全保留；`--uninstall` 后只剩用户原 hooks；损坏的原 settings.json 不被覆盖且报错退出。
3. Stop 钩子 `stop_hook_active=True` 一律放行；测试失败时 `decision=block`；无测试命令且 `block_on_unknown=true` 时 `block`；`status=ok` 但删了测试文件（`deletions_suspicious=True`）也 block。
4. UTF-16LE 正常 EncodedCommand 仍按内层命令 deny；UTF-16BE/GBK 不可打印乱码 EncodedCommand 判 `ask` 而非 `allow`。
5. 插件模式 `--plugin-dir` 不传 `--settings` 时，`${CLAUDE_PLUGIN_ROOT}/hooks/run_pretool.py`（内嵌于插件目录）在未 pip install 到全局 python 时也能跑通。
