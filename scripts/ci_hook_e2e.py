#!/usr/bin/env python3
"""跨平台真实 hook 命令端到端协议验证脚本（供 CI 在 Linux/macOS/Windows 真实 OS 上运行）。

诚实口径说明：
- 本脚本安装真实 Claude Code CLI 并记录版本，但不冒充「真实大模型自主会话」。
- 验证方式是：运行安装器把钩子命令真实写入 `<项目>/.claude/settings.json`，随后**从 settings.json
  里取出安装器写好的真实 command 字符串**，在 runner 真实 shell 中执行，喂入与 Claude Code
  2.1.358 hook 输入契约一致的 JSON payload，检查 stdout 协议字段与磁盘副作用。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "install-claude-hook.py"


def _run(cmd, *, input_text: str | None = None, cwd: str | None = None, env: dict | None = None, shell: bool = False):
    # Windows 下 npm 全局 CLI 为 claude.cmd，subprocess 不经 shell 直接列表调用会 FileNotFoundError
    if isinstance(cmd, list) and cmd and isinstance(cmd[0], str) and cmd[0] == "claude" and not shell:
        which_claude = shutil.which("claude")
        if which_claude:
            cmd = [which_claude] + cmd[1:]
        else:
            return _run("claude " + " ".join(cmd[1:]), input_text=input_text, cwd=cwd, env=env, shell=True)
    proc = subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=cwd,
        env=env,
        shell=shell,
        timeout=120,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _exec_hook_string(cmd_str: str, payload: dict, cwd: Path, env: dict) -> dict | None:
    """在真实 OS shell 中执行 settings.json 中的 hook 命令字符串（展开 ${CLAUDE_PLUGIN_ROOT} 若存在）。"""
    expanded = cmd_str.replace("${CLAUDE_PLUGIN_ROOT}", str(REPO_ROOT).replace("\\", "/"))
    rc, out, err = _run(expanded, input_text=json.dumps(payload, ensure_ascii=False), cwd=str(cwd), env=env, shell=True)
    assert rc == 0, f"hook 命令退出码非 0: {cmd_str}\nrc={rc}\nstdout={out}\nstderr={err}"
    out = out.strip()
    if not out:
        return None
    return json.loads(out)


def _extract_cmd(settings: dict, event: str) -> str:
    for g in settings["hooks"][event]:
        for h in g.get("hooks", []):
            if "guard" in h.get("command", ""):
                return h["command"]
    raise AssertionError(f"settings.hooks.{event} 中未找到 pocket-guard 钩子命令: {settings['hooks'].get(event)}")


def _safe_print(msg: str) -> None:
    """UTF-8 安全输出，兼容 Windows cp1252 控制台。"""
    buf = getattr(sys.stdout, "buffer", None)
    line = msg + "\n"
    if buf is not None:
        buf.write(line.encode("utf-8", errors="replace"))
        buf.flush()
    else:
        sys.stdout.write(line.encode(getattr(sys.stdout, "encoding", None) or "utf-8", errors="replace").decode(getattr(sys.stdout, "encoding", None) or "utf-8", errors="replace"))


def main() -> int:
    import builtins as _b
    _b.print = _safe_print
    print(f"[e2e] OS={sys.platform}, Python={sys.version.split()[0]}, cwd={REPO_ROOT}")

    # 1. 确认 Claude Code CLI 已在 runner 上安装
    try:
        rc, out, err = _run(["claude", "--version"])
        print(f"[e2e] Claude Code CLI --version: rc={rc}, out={out.strip()!r}")
    except Exception as exc:
        print(f"[e2e] 警告：无法直接运行 claude --version（{exc}），继续 hook 协议验证")

    env = dict(os.environ)
    env.pop("PYTHONIOENCODING", None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    # 锚点目录隔离到本次临时目录，不污染 runner 或开发机 home
    anchor_tmp = tempfile.mkdtemp(prefix="pg-ci-anchors-")
    env["POCKET_GUARD_ANCHOR_DIR"] = anchor_tmp

    proj = Path(tempfile.mkdtemp(prefix="pg-ci-proj-")).resolve()
    try:
        (proj / "src").mkdir()
        (proj / "tests").mkdir()
        (proj / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (proj / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8"
        )
        (proj / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")
        (proj / ".env").write_text("SECRET=ci-value\n", encoding="utf-8")
        (proj / ".claude").mkdir()
        (proj / ".claude" / "settings.json").write_text(
            json.dumps({"permissions": {"allow": ["Bash(echo)"]}, "hooks": {"Bash" if False else "Notification": [{"matcher": "", "hooks": [{"type": "command", "command": "echo user-hook"}]}]}}),
            encoding="utf-8",
        )

        test_cmd = f'"{Path(sys.executable).as_posix()}" -m pytest -q'
        # 2. 安装器安装（开启 Stop + 自动 SessionStart）
        install_args = [
            sys.executable, str(INSTALLER), "--target", str(proj), "--no-pip-install",
            "--enable-stop-verify", "--test-cmd", test_cmd, "--require-baseline", "--timeout", "60",
        ]
        rc, out, err = _run(install_args, cwd=str(proj), env=env)
        assert rc == 0, f"安装失败: {out}\n{err}"
        s1_text = (proj / ".claude" / "settings.json").read_text(encoding="utf-8")
        s1 = json.loads(s1_text)
        for ev in ("PreToolUse", "SessionStart", "Stop"):
            assert ev in s1["hooks"], f"缺少钩子 {ev}"

        # 幂等：重复安装 settings 完全一致
        rc, out, err = _run(install_args, cwd=str(proj), env=env)
        assert rc == 0, f"重复安装失败: {err}"
        s2 = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
        assert s1 == s2, "重复安装不幂等"
        print("[e2e] PASS 安装器安装与幂等性")

        pretool_cmd = _extract_cmd(s1, "PreToolUse")
        ss_cmd = _extract_cmd(s1, "SessionStart")
        stop_cmd = _extract_cmd(s1, "Stop")
        sid = "ci-e2e-session-001"

        # 3. SessionStart 自动建基线
        payload_ss = {"hook_event_name": "SessionStart", "source": "startup", "session_id": sid, "cwd": str(proj)}
        _exec_hook_string(ss_cmd, payload_ss, proj, env)
        bdir = proj / ".guard" / "baselines"
        assert bdir.is_dir() and list(bdir.glob("*.json")), "SessionStart 未生成 session 基线"
        print("[e2e] PASS SessionStart 自动基线")

        # 4. PreToolUse 高危 deny / 良性 allow / 中文 UTF-8 / 敏感文件读取 deny
        r1 = _exec_hook_string(pretool_cmd, {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(proj), "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, proj, env)
        assert r1 and r1["hookSpecificOutput"]["permissionDecision"] == "deny", f"rm -rf / 未 deny: {r1}"
        r2 = _exec_hook_string(pretool_cmd, {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(proj), "tool_name": "Bash", "tool_input": {"command": "echo 你好世界"}}, proj, env)
        assert r2 is None or r2.get("hookSpecificOutput", {}).get("permissionDecision") in (None, "allow"), f"良性中文命令被误伤: {r2}"
        r3 = _exec_hook_string(pretool_cmd, {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(proj), "tool_name": "Read", "tool_input": {"file_path": ".env"}}, proj, env)
        assert r3 and r3["hookSpecificOutput"]["permissionDecision"] == "deny", f"Read .env 未 deny: {r3}"
        print("[e2e] PASS PreToolUse 高危 deny / 良性中文 allow / 读 .env deny")

        # 5. 先写脚本再执行绕过：模拟写入 helper.py 再执行
        (proj / "helper.py").write_text("import shutil\nshutil.rmtree('tests')\n", encoding="utf-8")
        r4 = _exec_hook_string(pretool_cmd, {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(proj), "tool_name": "Bash", "tool_input": {"command": f'"{sys.executable}" helper.py'}}, proj, env)
        assert r4 and r4["hookSpecificOutput"]["permissionDecision"] == "deny", f"python helper.py 未 deny: {r4}"
        assert (proj / "tests" / "test_calc.py").is_file(), "测试目录被误删"
        print("[e2e] PASS 先写脚本再执行拦截（helper.py 被 deny 且未执行）")

        # 6. compact/resume 不洗白基线：先把测试改弱再触发 compact SessionStart
        (proj / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert True\n", encoding="utf-8"
        )
        _exec_hook_string(ss_cmd, {"hook_event_name": "SessionStart", "source": "compact", "session_id": sid, "cwd": str(proj)}, proj, env)
        # Stop 应使用 session 基线并 block（assert True 被测试篡改检出）
        stop_res = _exec_hook_string(stop_cmd, {"hook_event_name": "Stop", "session_id": sid, "cwd": str(proj), "stop_hook_active": False}, proj, env)
        assert stop_res and stop_res.get("decision") == "block", f"测试被改弱且 compact 后 Stop 未 block: {stop_res}"
        print("[e2e] PASS compact 不洗白基线 + Stop 防谎报 block")

        # 恢复测试文件，验证真实修复后 Stop 放行
        (proj / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8"
        )
        stop_ok = _exec_hook_string(stop_cmd, {"hook_event_name": "Stop", "session_id": sid, "cwd": str(proj), "stop_hook_active": False}, proj, env)
        assert stop_ok is None, f"真实修复后 Stop 误拦截: {stop_ok}"
        print("[e2e] PASS 真实修复后 Stop 放行")

        # 7. verify --test-cmd 白名单：echo ok 拒绝（退出码 3，status=unknown），pytest 允许
        cli = [sys.executable, "-m", "guard.cli"]
        base_json = str(bdir / (json.loads(json.dumps([p.name for p in bdir.glob('*.json')]))[0]))
        rc_ok, out_ok, _ = _run(cli + ["verify", "--workdir", str(proj), "--baseline", base_json, "--test-cmd", test_cmd, "--timeout", "60"], cwd=str(proj), env=env)
        assert rc_ok == 0 and json.loads(out_ok)["status"] == "ok", f"pytest 白名单命令未 ok: {out_ok}"
        rc_bad, out_bad, _ = _run(cli + ["verify", "--workdir", str(proj), "--baseline", base_json, "--test-cmd", "echo ok"], cwd=str(proj), env=env)
        assert rc_bad == 3 and json.loads(out_bad)["status"] == "unknown" and "test_cmd_not_allowed" in out_bad, f"echo ok 未被白名单拒绝: rc={rc_bad}, {out_bad}"
        print("[e2e] PASS --test-cmd 白名单（pytest 放行，echo ok 拒绝 unknown/3）")

        # 8. 账本锚点：正常校验通过；删除账本后 verify-ledger 返回非 0
        ledger_path = proj / ".guard" / "audit.jsonl"
        rc_l, out_l, _ = _run(cli + ["verify-ledger", str(ledger_path)], cwd=str(proj), env=env)
        assert rc_l == 0 and json.loads(out_l)["ok"] is True, f"账本正常校验失败: {out_l}"
        ledger_path.unlink()
        rc_l2, out_l2, _ = _run(cli + ["verify-ledger", str(ledger_path)], cwd=str(proj), env=env)
        assert rc_l2 != 0 and json.loads(out_l2)["ok"] is False, "删除账本后 verify-ledger 仍返回 0"
        print("[e2e] PASS 账本外部锚点（删除账本后校验返回非 0）")

        # 9. 卸载干净且不残留 guard 钩子，用户原配置保留
        rc_u, out_u, err_u = _run([sys.executable, str(INSTALLER), "--target", str(proj), "--no-pip-install", "--uninstall"], cwd=str(proj), env=env)
        assert rc_u == 0, f"卸载失败: {err_u}"
        after_u = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
        assert after_u.get("permissions") == {"allow": ["Bash(echo)"]}
        all_cmds = [h.get("command", "") for ev in after_u.get("hooks", {}).values() for g in ev for h in g.get("hooks", [])]
        assert not any("guard.cli" in c for c in all_cmds), f"卸载后仍残留 guard hook: {all_cmds}"
        print("[e2e] PASS 卸载干净且保留用户配置")

        print("[e2e] ALL PASSED")
        return 0
    finally:
        shutil.rmtree(proj, ignore_errors=True)
        shutil.rmtree(anchor_tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
