# 贡献指南（CONTRIBUTING）

感谢参与 Pocket Guard！本仓库是一个**纯 Python 包**（包名 `pocket-guard`，源码包 `guard/`），为 AI 编程代理提供确定性执行前拦截、防谎报独立验收与哈希链审计账本。

钩子配置、三种接入方式、策略字段与已知边界请参阅 [`README.md`](README.md)。

## 环境要求

- Python **3.10+**（已在 3.14 实测）。
- 唯一第三方运行依赖：`cryptography>=42,<52`。
- 测试主要使用 Python 标准库 `unittest`；CI 中同时运行 `pytest -q` 做兼容性回归。
- 仓库为纯 Python 跨平台项目，使用标准 Python 打包流程（`setuptools` / `pyproject.toml`），没有任何移动端或 JVM 构建链。

## 本地开发安装

建议在虚拟环境中开发：

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS / Linux:     source .venv/bin/activate
pip install -e .
pip install build pytest
```

## 构建 wheel 包

```bash
python -m pip install --upgrade pip build setuptools wheel
python -m build --wheel --no-isolation
```

构建产物位于 `dist/` 目录（已加入 `.gitignore`，请勿提交构建产物）。

## 运行测试

提交前请运行以下 4 组 `unittest`（与 `.github/workflows/ci.yml` 一致，共 205 项用例）：

```bash
python -B -m unittest discover -s tests/kernel -v
python -B -m unittest discover -s tests/evidence -v
python -B -m unittest discover -s tests/redteam -v
python -B -m unittest discover -s tests/dist -v
```

其中：

- `tests/kernel`：PreToolUse / Stop 钩子、策略引擎、自保护、预算闸、安装脚本与打包契约。
- `tests/evidence`：哈希链审计账本（ledger）、Ed25519 信任验签（trust）、独立验收与防篡改造假（verifier）。
- `tests/redteam`：独立红队攻击语料测试（`attack_corpus.json` + `test_redteam.py`）。
- `tests/dist`：发行包元数据、许可证、README 安装说明一致性等检查。

### 红队测试与变异测试

红队单元测试已包含在上面第 3 条 `unittest` 命令中；也可以单独运行：

```bash
python -B -m unittest discover -s tests/redteam -v
```

查看变异测试杀伤率（脚本在独立临时目录执行，不修改工作区源码）：

```bash
python tests/redteam/mutation_check.py
```

如本地已安装 `pytest`，也可运行与 CI 一致的兼容测试：

```bash
python -m pytest -q
```

## 提交规范

- 一个提交只做一件事，提交信息写清动机与改动范围。
- 不提交密钥、凭证、`.guard/` 运行时数据或构建产物。
- 修改 PreToolUse / Stop 行为时，必须同步补充单元测试，确保失败关闭（fail-closed）语义不被破坏。
- 推送或合并前确认 4 组 `unittest` 全部通过。
