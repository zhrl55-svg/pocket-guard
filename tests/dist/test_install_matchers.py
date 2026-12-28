"""一键安装脚本生成的 settings.json 必须覆盖读取工具，且升级后不残留旧 matcher。

此前安装脚本写入的 PreToolUse matcher 不含 Read，
导致「读取 .env 拦截」在脚本安装路径下对 Read 工具完全失效。
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SCRIPT = REPO_ROOT / "install_claude_hook.py"


class TestInstallScriptMatchers(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pg-install-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _install(self, target: Path, *extra: str) -> dict:
        cmd = [
            sys.executable, str(INSTALL_SCRIPT),
            "--target", str(target),
            "--no-pip-install",
            *extra,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, f"安装失败: {proc.stdout}\n{proc.stderr}")
        return json.loads((target / ".claude" / "settings.json").read_text(encoding="utf-8"))

    def test_installed_matcher_covers_read_tools(self):
        settings = self._install(self.tmp)
        matchers = []
        for group in settings["hooks"]["PreToolUse"]:
            matchers.extend(str(group.get("matcher", "")).split("|"))
        matchers = [m.strip() for m in matchers if m.strip()]
        for tool in ("Read", "Bash", "Write", "Edit"):
            with self.subTest(tool=tool):
                self.assertIn(tool, matchers, f"安装脚本的 matcher 未覆盖 {tool}")

    def test_reinstall_is_idempotent_no_duplicate_groups(self):
        self._install(self.tmp)
        settings = self._install(self.tmp)
        groups = settings["hooks"]["PreToolUse"]
        # 同一 matcher 不应出现重复分组
        seen = [str(g.get("matcher", "")) for g in groups]
        with self.subTest():
            self.assertEqual(len(seen), len(set(seen)), f"出现重复 matcher 分组: {seen}")
        # pocket-guard 的命令只应出现一次
        cmds = [h["command"] for g in groups for h in g.get("hooks", [])]
        pg_cmds = [c for c in cmds if "guard.cli pretool" in c or "run_guard_hook.py" in c]
        with self.subTest():
            self.assertEqual(len(pg_cmds), 1, f"pocket-guard 钩子命令重复: {pg_cmds}")

    def test_upgrade_from_old_matcher_leaves_no_stale_entry(self):
        """旧版装过（matcher 不含 Read）时，重新安装不应留下失效的旧条目。"""
        settings_dir = self.tmp / ".claude"
        settings_dir.mkdir(parents=True, exist_ok=True)
        old_cmd = '"C:/Python/python.exe" -B -m guard.cli pretool'
        (settings_dir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
                                "hooks": [{"type": "command", "command": old_cmd}],
                            }
                        ]
                    }
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self._install(self.tmp)
        settings = json.loads((settings_dir / "settings.json").read_text(encoding="utf-8"))
        groups = settings["hooks"]["PreToolUse"]
        matchers = [str(g.get("matcher", "")) for g in groups]
        cmds = [h["command"] for g in groups for h in g.get("hooks", [])]
        with self.subTest():
            self.assertNotIn("Bash|Write|Edit|MultiEdit|NotebookEdit", matchers,
                             "升级后仍残留旧 matcher 分组")
        pg_cmds = [c for c in cmds if "guard.cli pretool" in c]
        with self.subTest():
            self.assertEqual(len(pg_cmds), 1, f"pocket-guard 钩子应只剩一条: {pg_cmds}")

    def test_uninstall_removes_pocket_guard_entries_only(self):
        self._install(self.tmp)
        settings_path = self.tmp / ".claude" / "settings.json"
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        settings["hooks"]["PreToolUse"].append(
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo my-own-hook"}]}
        )
        settings_path.write_text(json.dumps(settings, ensure_ascii=False), encoding="utf-8")

        cmd = [
            sys.executable, str(INSTALL_SCRIPT),
            "--target", str(self.tmp),
            "--no-pip-install",
            "--uninstall",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, f"卸载失败: {proc.stdout}\n{proc.stderr}")

        after = json.loads(settings_path.read_text(encoding="utf-8"))
        cmds = [h["command"] for g in after.get("hooks", {}).get("PreToolUse", []) for h in g.get("hooks", [])]
        with self.subTest():
            self.assertIn("echo my-own-hook", cmds, "卸载误删了用户自有钩子")
            self.assertFalse(
                any("guard.cli pretool" in c or "run_guard_hook.py" in c for c in cmds),
                "卸载未清除 pocket-guard 钩子",
            )


if __name__ == "__main__":
    unittest.main()
