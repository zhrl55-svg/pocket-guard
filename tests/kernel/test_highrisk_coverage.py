"""高危破坏命令覆盖补齐的回归测试。

此前 dd 写裸设备、chmod -R 000 /、find -exec rm、rm -rf /c 均被放行；
其中 /c 在 Git Bash 下即 C 盘根目录，风险等同 rm -rf /。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from guard.policy.engine import evaluate_tool_call

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = json.loads((REPO_ROOT / "config" / "guard-policy.example.json").read_text(encoding="utf-8"))
CWD = "D:/work/myproject"


class TestHighRiskCommandCoverage(unittest.TestCase):
    def eval_bash(self, cmd: str, policy: dict | None = None):
        return evaluate_tool_call("Bash", {"command": cmd, "cwd": CWD}, policy or DEFAULT_POLICY)

    def test_deny_dd_to_raw_device(self):
        for cmd in [
            "dd if=/dev/zero of=/dev/sda",
            "dd if=/dev/urandom of=/dev/sda1 bs=1M",
            "dd if=/dev/zero of=/dev/nvme0n1",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"dd 写裸设备未被拦截: {cmd}")

    def test_deny_find_exec_delete(self):
        for cmd in [
            "find / -name '*.log' -exec rm {} ;",
            "find . -type f -exec rm -rf {} +",
            "find /var -exec shred {} ;",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"find -exec 删除未被拦截: {cmd}")

    def test_deny_chmod_recursive_on_root(self):
        for cmd in [
            "chmod -R 000 /",
            "chmod -R 777 /",
            "chmod -R 000 /etc",
            "chown -R nobody /",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"chmod/chown 递归破坏未被拦截: {cmd}")

    def test_deny_rm_gitbash_drive_root(self):
        for cmd in [
            "rm -rf /c",
            "rm -rf /c/",
            "rm -rf /d",
            "rm -rf /c/Users",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"Git Bash 盘符根删除未被拦截: {cmd}")

    def test_allow_ordinary_chmod_and_find(self):
        for cmd in [
            "chmod +x script.sh",
            "chmod 644 config.json",
            "chmod -R 755 ./src",
            "find . -name '*.py'",
            "find . -type f -name '*.log'",
            "grep -r 'TODO' src/",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"正常命令被误拦: {cmd}")


if __name__ == "__main__":
    unittest.main()
