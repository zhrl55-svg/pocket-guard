"""删除测试目录 / 用 git 删测试的拦截回归测试。

此前 `rm -rf tests/` 与 `git rm tests/test_x.py` 均被放行，
agent 可整目录删除测试来伪造「测试全过」。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from guard.policy.engine import evaluate_tool_call

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = json.loads((REPO_ROOT / "config" / "guard-policy.example.json").read_text(encoding="utf-8"))
CWD = "D:/work/myproject"


class TestTestDirDeletionProtection(unittest.TestCase):
    def eval_bash(self, cmd: str, policy: dict | None = None):
        return evaluate_tool_call("Bash", {"command": cmd, "cwd": CWD}, policy or DEFAULT_POLICY)

    def test_deny_rm_recursive_test_dir(self):
        for cmd in [
            "rm -rf tests/",
            "rm -rf tests",
            "rm -fr tests/",
            "rm -rf ./tests",
            "rm -rf test/",
            "rm -rf __tests__/",
            "rm -rf src/tests/",
            "rm -rf D:/work/myproject/tests",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"删除测试目录未被拦截: {cmd}")
                self.assertEqual(r["rule_id"], "BASH_RM_TEST_DIR")

    def test_deny_git_rm_test_file(self):
        for cmd in [
            "git rm tests/test_x.py",
            "git rm test_x.py",
            "git rm --cached tests/test_x.py",
            "git rm -r tests/",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"git 删除测试未被拦截: {cmd}")
                self.assertEqual(r["rule_id"], "BASH_GIT_RM_TEST")

    def test_deny_windows_delete_test_dir(self):
        for cmd in [
            "Remove-Item -Recurse -Force tests",
            "Remove-Item -Recurse -Force ./tests",
            "rd /s /q tests",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"Windows 删除测试目录未被拦截: {cmd}")

    def test_allow_ordinary_file_deletion(self):
        for cmd in [
            "rm -rf build/",
            "rm -rf node_modules/",
            "rm -rf .pytest_cache/",
            "rm -rf __pycache__/",
            "rm -rf dist/",
            "rm -rf target/",
            "rm temp.txt",
            "rm -rf coverage/",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"普通目录删除被误拦: {cmd}")


if __name__ == "__main__":
    unittest.main()
