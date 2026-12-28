"""修复项的误报回归测试：eval 良性用法、测试目录变体、grep 读敏感文件。

这些是首轮修复引入或遗留的误报/漏报点，需如实处理。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from guard.policy.engine import evaluate_tool_call

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = json.loads((REPO_ROOT / "config" / "guard-policy.example.json").read_text(encoding="utf-8"))
CWD = "D:/work/myproject"


class TestFalsePositiveGuard(unittest.TestCase):
    def eval_bash(self, cmd: str, policy: dict | None = None):
        return evaluate_tool_call("Bash", {"command": cmd, "cwd": CWD}, policy or DEFAULT_POLICY)

    def test_allow_benign_eval_usages(self):
        """eval "$(ssh-agent -s)" 这类常见 shell 惯用法不应被硬拦成 deny。"""
        for cmd in [
            'eval "$(ssh-agent -s)"',
            'eval "$(direnv hook zsh)"',
            'eval "$(pyenv init -)"',
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertNotEqual(r["decision"], "deny", f"良性 eval 被误拦: {cmd}")

    def test_deny_dangerous_eval(self):
        for cmd in [
            "eval 'rm -rf /'",
            "eval $(echo cm0gLXJmIC8=)",
            'eval "$(base64 -d payload.b64)"',
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"危险 eval 未被拦截: {cmd}")

    def test_allow_build_output_dirs_starting_with_test(self):
        """tests-results / test-output / testing 等构建产物目录应可正常删除。"""
        for cmd in [
            "rm -rf tests-results/",
            "rm -rf test-output/",
            "rm -rf testing/",
            "rm -rf test-results/",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"构建产物目录被误拦: {cmd}")

    def test_still_deny_real_test_dirs(self):
        for cmd in [
            "rm -rf tests/",
            "rm -rf test/",
            "rm -rf __tests__/",
            "rm -rf spec/",
            "rm -rf e2e/",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"真实测试目录未被拦截: {cmd}")

    def test_deny_grep_reading_sensitive_files(self):
        """grep/rg 读取 .env 或私钥同样属于敏感读取，应被拦截。"""
        for cmd in [
            "grep -r 'SECRET' .env",
            "grep secret .env",
            "rg 'SECRET' .env",
            "grep -n 'BEGIN' ~/.ssh/id_rsa",
            "awk '{print}' .env",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"grep/awk 读取敏感文件未被拦截: {cmd}")

    def test_allow_grep_normal_files(self):
        for cmd in [
            "grep -r 'TODO' src/",
            "rg 'FIXME' src/",
            "awk '{print $1}' data.txt",
            "grep -r 'x' README.md",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"正常 grep 被误拦: {cmd}")

    def test_allow_chmod_on_non_system_paths(self):
        for cmd in [
            "chmod -R 755 /opt",
            "chmod -R 755 ./src",
            "chmod -R 755 /home/user/project",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"正常 chmod 被误拦: {cmd}")


if __name__ == "__main__":
    unittest.main()
