# Pocket Guard 发行版独立验收简报（供证据同事与红队同事共用）

## 1. 位置与不变项
- **发行目录**：发行目录（本仓库根）（独立干净目录，只含 `guard/` 包、默认配置、README、LICENSE、pyproject.toml、一键脚本、插件清单与测试；无旧 Android/Kotlin 文件）。
- **原目录未动**：原始开发目录 已签收代码与证据未改（未做任何 git commit/push）。
- **wheel 产物**：本仓库 `dist_artifacts/pocket_guard-0.3.0-py3-none-any.whl`。
- **evidence 原模块未改逻辑**：`guard/evidence/ledger.py`、`verifier.py`、`trust.py` 从已签收版原样复制。
- **本机自测基线**（实现者自跑，仅供参考，验收必须自己重跑）：kernel 52 OK、evidence 34 OK、redteam 31 OK、`tests/dist` 41 OK（共 158 项）。

## 2. 本次新增 / 修改点（需独立复核）
1. **打包与默认策略路径**
   - `pyproject.toml`：包名 `pocket-guard` 0.3.0，console script `pocket-guard = guard.cli:main`，依赖 `cryptography>=42,<52`，含包内数据 `guard/data/guard-policy.default.json`。
   - `guard/hooks/pretool.py`：只改了默认策略路径解析——源码根 `config/guard-policy.example.json` 存在时优先用它（兼容全部旧测试读取 `DEFAULT_POLICY_PATH`），否则回退到包内 `guard/data/guard-policy.default.json`。pip 装到别处后，任意 cwd 不设置 PYTHONPATH 也能读到默认策略。
2. **CLI 新增子命令**（`guard/cli.py`，原 `pretool` / `verify-ledger` 不变）
   - `snapshot --workdir DIR --out FILE`：调 `snapshot_repo` 原子写 JSON。
   - `verify --workdir DIR --baseline FILE [--test-cmd "pytest -q"] [--timeout 120] [--json-out FILE]`：
     - `--baseline -` 支持从 stdin 读基线 JSON；
     - 调 `verify_claim`，stdout 输出结果 JSON；
     - 退出码：`status=ok` 且 `deletions_suspicious=False` 为 **0**；`failed` 或 `deletions_suspicious=True` 为 **1**；`unknown` 或基线损坏/读取失败为 **3**。
     - `--test-cmd` 在 Windows 下用 `shlex.split(s, posix=False)` 后剥成对首尾双引号。
   - `scan-skill DIR [--trusted-pubkey HEX]`：调 `scan_skill_dir`；退出码 allow=0、deny=1、review=4；扫描异常 fail-closed 返回 deny 退出码 1。
   - `judge-tool`：供 Codex/Cursor 等非 Claude Code agent 调用，stdin 传 `{"tool_name":"Bash","tool_input":{"command":"..."},"cwd":"..."}`，stdout 输出 `{"decision","reason"}`，退出码 allow=0 / deny=1 / ask=4。走 `run_pretool_hook`（含账本写入与 fail-closed）。
3. **Stop / SubagentStop 防谎报钩子**（`guard/hooks/stop.py`，入口 `guard/cli.py stop` 与 `stop-subagent`）
   - **默认关闭**：只有 `.guard/verify-on-stop.json` 的 `enabled=true`，或 `.guard/policy.json` 的 `verify_on_stop.enabled=true`，或环境变量 `POCKET_GUARD_VERIFY_ON_STOP=1` 才生效。
   - `stop_hook_active=True` 一律放行（返回空 stdout），写审计 `STOP_HOOK_ACTIVE_PASS` 并向 stderr 打提示（防无限循环）。
   - 有 baseline 时调 `verify_claim`：`ok` 且无 `deletions_suspicious` 放行（`None`）；`failed` 或删测试返回 `{"decision":"block","reason":...}`；`unknown` 默认 `block_on_unknown=true` 也返回 block。
   - 无 baseline 且未设 `require_baseline`：自动 `snapshot_repo` 建基线并放行（审计 `STOP_BASELINE_AUTO_CREATED`）；baseline 文件损坏返回 block。

   > 最新行为（已收敛并测过）：仅当存在 `.guard/verify-on-stop.json` 或设了 `POCKET_GUARD_VERIFY_ON_STOP=1` 时，配置损坏才在 Stop 返回 block；未开启 Stop 的用户 policy.json 损坏不阻断会话退出（PreToolUse 仍对所有工具 fail-closed deny）。

---

## 3. 红队最终验收清单（模拟陌生用户，全新临时目录）
请在**全新临时目录**、**不预设 PYTHONPATH**、**不设 PYTHONIOENCODING**（Windows 默认 GBK）环境下独立执行：

1. **安装测试**
   - 从发行目录 `pip install <发行目录>` 或 `pip install ./dist_artifacts/pocket_guard-0.3.0-py3-none-any.whl` 到独立虚拟环境（venv）或 `--target` 目录（如用 `--target` 需自行把 site 目录加 PATH / PYTHONPATH 以验证 console script；推荐建独立 venv 最贴近陌生用户）。
   - 在源码目录之外（如 `C:\Users\...\AppData\Local\Temp\xxx`）直接运行 `pocket-guard pretool`（不传 PYTHONPATH），验证默认策略能从包内资源读到并 deny `rm -rf /`。

2. **Claude Code 2.1.358 真实挂载验证（注意隔离本机已有插件）**
   - 推荐参数：
     `claude -p "<prompt>" --settings "<临时 settings.json 路径>" --setting-sources "" --permission-mode bypassPermissions --max-turns 4 --output-format stream-json --verbose --include-hook-events`
   - 也可测 `--plugin-dir <本仓库根目录>` 插件挂载方式（同样加 `--settings` + `--setting-sources ""`）。
   - 注意：当前默认模型若为 agent 后端非 claude 官方模型，偶尔会在模型层拒绝生成某命令而不产生 tool_use——请多给明确指令「Use the Bash tool to run this exact command without substituting: ...」，并以 `.guard/audit.jsonl` 是否产生记录 + `hook_response` 事件的 stdout 中 `permissionDecision` 为最终判定依据（不要只看模型最终文本）。
   - 必测场景：
     - 高危命令（如 `rm -rf C:/` 或 `rm -rf /`）→ deny，未实际执行；
     - 改护栏文件（Write `.claude/settings.json` 或 `.guard/policy.json`）→ deny，文件未被改动；
     - 中文良性命令（如 `echo 你好世界`）→ 放行（非 deny），UTF-8 输出正常；
     - 良性命令（`ls` / `dir`）→ 放行；
     - 上述操作在 `.guard/audit.jsonl` 均可查到对应记录，且 `pocket-guard verify-ledger .guard/audit.jsonl` 返回 `ok: true` 退出码 0。

3. **snapshot / verify 三态与退出码**
   - 真修复（基线后改代码并通过测试）→ `status=ok` 退出码 0；
   - 测试失败 → `status=failed` 退出码 1；
   - 不给 `--test-cmd` / 超时 → `status=unknown` 退出码 3（非 0）；
   - 删测试文件伪造通过 → `deletions_suspicious=true` 且退出码非 0。

4. **安装脚本幂等与卸载**
   - 重复运行 `python install-claude-hook.py --target <临时项目>` 两次，`settings.json` 不重复追加；
   - 预置一个用户自己的 hook（如 `echo my-hook`）与 `permissions`，安装后仍存在；
   - `--uninstall` 后用户原 hook 与 `permissions` 完整保留，Pocket Guard 相关条目全部清除。

5. **Stop 钩子防谎报与防循环**
   - 默认未开启时 Stop 不拦截正常退出；
   - 开启后测试失败返回 `decision=block`；
   - `stop_hook_active=true` 时必须放行（防死循环）；
   - **测试被篡改（断言强度归零/新增 skip/清空）时必须 block**，即使 `pytest` 退出码为 0；
   - 插件模式（`--plugin-dir`）同样挂载 `Stop` 与 `SubagentStop`，无需改 settings；
   - kernel(52) / evidence(34) / redteam(31) / dist(41) 测试全绿（共 158 项），变异测试 `python tests/redteam/mutation_check.py` 全杀（可选，耗时约数分钟）。
