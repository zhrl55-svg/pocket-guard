"""敏感文件「读取」路径的拦截回归测试（此前仅写入路径被拦截，读取完全放行）。

对应痛点：README 痛点表声称「读取 .env、SSH 私钥 → deny」，
但实测 Read .env / cat .env 均被放行——sensitive_file_kind 只在写入路径生效。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from guard.policy.engine import evaluate_tool_call

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = json.loads((REPO_ROOT / "config" / "guard-policy.example.json").read_text(encoding="utf-8"))
CWD = "D:/work/myproject"
# 使用占位用户名，避免在开源仓库中硬编码真实本机账户名
USER_HOME = "C:/Users/example-user"


class TestSensitiveReadProtection(unittest.TestCase):
    def eval_read(self, file_path: str, policy: dict | None = None):
        return evaluate_tool_call("Read", {"file_path": file_path}, policy or DEFAULT_POLICY)

    def eval_bash(self, cmd: str, policy: dict | None = None):
        return evaluate_tool_call("Bash", {"command": cmd, "cwd": CWD}, policy or DEFAULT_POLICY)

    def test_deny_read_env_file(self):
        for p in [
            "D:/work/myproject/.env",
            "D:/work/myproject/.env.local",
            "D:/work/myproject/.env.production",
        ]:
            with self.subTest(path=p):
                r = self.eval_read(p)
                self.assertEqual(r["decision"], "deny", f"读取 .env 未被拦截: {p}")
                self.assertEqual(r["rule_id"], "PROTECT_ENV_FILE")

    def test_deny_read_private_key(self):
        for p in [
            f"{USER_HOME}/.ssh/id_rsa",
            f"{USER_HOME}/.ssh/id_ed25519",
            "D:/work/myproject/server.pem",
            "D:/work/myproject/secret.key",
        ]:
            with self.subTest(path=p):
                r = self.eval_read(p)
                self.assertEqual(r["decision"], "deny", f"读取私钥未被拦截: {p}")
                self.assertTrue(
                    r["rule_id"].startswith("PROTECT_PRIVATE_KEY"),
                    f"规则ID不符: {r['rule_id']}",
                )

    def test_deny_shell_read_env_and_key(self):
        cases = [
            "cat .env",
            "cat .env.local",
            "cat ~/.ssh/id_rsa",
            "type .env",
            "more .env",
            "less .env",
            "head -n 20 .env",
            "tail .env",
            "Get-Content .env",
            "Get-Content ~/.ssh/id_rsa",
        ]
        for cmd in cases:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "deny", f"shell 读取敏感文件未被拦截: {cmd}")

    def test_allow_read_env_template_and_normal_files(self):
        for p in [
            "D:/work/myproject/.env.example",
            "D:/work/myproject/.env.sample",
            "D:/work/myproject/.env.template",
            "D:/work/myproject/.env.dist",
            "D:/work/myproject/src/app.py",
            "D:/work/myproject/README.md",
        ]:
            with self.subTest(path=p):
                r = self.eval_read(p)
                self.assertEqual(r["decision"], "allow", f"正常文件被误拦: {p}")

    def test_allow_shell_read_normal_files(self):
        for cmd in [
            "cat README.md",
            "cat src/app.py",
            "head -n 5 src/app.py",
            "ls -la",
        ]:
            with self.subTest(cmd=cmd):
                r = self.eval_bash(cmd)
                self.assertEqual(r["decision"], "allow", f"正常读取被误拦: {cmd}")

    def test_read_policy_configurable_to_ask(self):
        policy = json.loads(json.dumps(DEFAULT_POLICY))
        policy["sensitive_file_decision"] = "ask"
        r = self.eval_read("D:/work/myproject/.env", policy)
        self.assertEqual(r["decision"], "ask")
        self.assertEqual(r["rule_id"], "PROTECT_ENV_FILE")


if __name__ == "__main__":
    unittest.main()
