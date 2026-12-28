"""`--test-cmd` 白名单（test_allowlist.py + verifier.verify_claim 接入）单元测试。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from guard.evidence.test_allowlist import check_test_command_allowed
from guard.evidence.verifier import snapshot_repo, verify_claim

PY = sys.executable


class TestAllowlistBuiltin(unittest.TestCase):
    def test_pytest_forms_allowed(self):
        for cmd in (
            "pytest -q",
            "pytest tests/test_x.py -q --tb=short",
            "py.test -q",
            ["pytest", "-q"],
            [PY, "-m", "pytest", "-q"],
            [PY, "-B", "-u", "-m", "pytest", "tests/"],
            "python3 -m pytest -q",
            "py -3 -m pytest -q",
            "py -3.11 -m unittest tests.test_x -v",
            [PY, "-m", "unittest", "discover", "-s", "tests"],
            [PY, "-W", "ignore", "-X", "dev", "-m", "unittest", "-v"],
            'pytest -k "a and b"',
            f'"{PY}" -m pytest -q',
        ):
            ok, reason = check_test_command_allowed(cmd)
            self.assertTrue(ok, f"{cmd!r} 应允许但被拒: {reason}")
            self.assertEqual(reason, "")

    def test_shell_metachars_rejected(self):
        for bad in (
            "pytest -q; echo ok",
            "pytest -q && echo ok",
            "pytest -q && rm -rf /",
            "pytest -q || echo fail",
            "pytest -q | sh",
            "pytest -q > out.txt",
            "pytest -q < in.txt",
            "pytest -q `whoami`",
            "pytest $(whoami)",
            ["pytest", "-q", ";", "echo", "ok"],
            ["pytest", "-q; echo ok"],
            ["pytest", "-q", "&&", "echo"],
            ["pytest", "tests/ | cat"],
            ["pytest", "-q > x"],
            "pytest -q\nrm -rf /",
            "pytest -q %COMSPEC%",
        ):
            ok, reason = check_test_command_allowed(bad)
            self.assertFalse(ok, f"{bad!r} 含 shell 元字符竟被放行")
            self.assertTrue(reason.startswith("test_cmd_not_allowed: "), reason)

    def test_non_test_and_code_exec_commands_rejected(self):
        for bad in (
            [PY, "-c", "print(1)"],
            f'"{PY}" -c "import sys; sys.exit(0)"',
            f"{PY} script.py",
            "python -m pip install requests",
            "python -m http.server",
            "echo ok",
            "npm test",
            "ls",
            "",
            "   ",
            [],
            None,
            [PY, "--", "evil.py"],
            [PY, "-c", "-m", "pytest"],
            [PY, "-m"],
            [PY, "-Zunknownflag", "-m", "pytest"],
            "pytest -c evil.ini",
            ["pytest", "-c", "evil.ini"],
            'pytest "unclosed',
        ):
            ok, reason = check_test_command_allowed(bad)
            self.assertFalse(ok, f"{bad!r} 非白名单命令竟被放行")
            self.assertTrue(reason.startswith("test_cmd_not_allowed: "), reason)

    def test_unittest_c_is_allowed_as_unittest_flag(self):
        # unittest 的 -c 是 catchbreak 参数，不是解释器 -c
        ok, _ = check_test_command_allowed([PY, "-m", "unittest", "-c"])
        self.assertTrue(ok)


class TestAllowlistPolicy(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def test_custom_templates_additive_and_glob_and_prefix(self):
        pol = {"allowed_test_commands": ["npm test"]}
        # 叠加而非替换：pytest 默认仍允许
        self.assertTrue(check_test_command_allowed("pytest -q", policy=pol)[0])
        self.assertTrue(check_test_command_allowed("npm test -- --runInBand", policy=pol)[0])
        self.assertFalse(check_test_command_allowed("npm run evil", policy=pol)[0])
        self.assertFalse(check_test_command_allowed("npm test; rm -rf /", policy=pol)[0])

        # 模板最后 token glob
        pol2 = {"allowed_test_commands": ["node run-tests *-spec.js"]}
        self.assertTrue(check_test_command_allowed("node run-tests unit-spec.js", policy=pol2)[0])
        self.assertFalse(check_test_command_allowed("node run-tests evil.js", policy=pol2)[0])

    def test_custom_template_with_python_c_allows_matching_fixture(self):
        tmpl = f'"{PY}" -c *'
        pol = {"allowed_test_commands": [tmpl]}
        ok, reason = check_test_command_allowed([PY, "-c", "import sys; sys.exit(0)"], policy=pol)
        self.assertTrue(ok, reason)
        # 不含元字符的同前缀命令也按模板放行
        self.assertTrue(check_test_command_allowed([PY, "-c", "pass"], policy=pol)[0])
        # 但其它命令仍不因为含自定义模板就放开默认
        self.assertFalse(check_test_command_allowed("cmd /c del x", policy=pol)[0])

    def test_custom_template_with_metachars_is_ignored(self):
        pol = {"allowed_test_commands": ["pytest -q; echo ok"]}
        self.assertFalse(check_test_command_allowed("pytest -q; echo ok", policy=pol)[0])

    def test_replace_default_flag(self):
        pol = {
            "allowed_test_commands": ["npm test"],
            "allowed_test_commands_replace_default": True,
        }
        self.assertTrue(check_test_command_allowed("npm test", policy=pol)[0])
        self.assertFalse(check_test_command_allowed("pytest -q", policy=pol)[0])

        # 自定义为空列表时不视为开启替换，回退默认防误锁死
        pol_empty = {
            "allowed_test_commands": [],
            "allowed_test_commands_replace_default": True,
        }
        self.assertTrue(check_test_command_allowed("pytest -q", policy=pol_empty)[0])

    def test_test_allowlist_enabled_false_disables_except_empty(self):
        pol = {"test_allowlist_enabled": False}
        self.assertTrue(check_test_command_allowed("anything --go", policy=pol)[0])
        # 空命令仍拒绝
        self.assertFalse(check_test_command_allowed("", policy=pol)[0])
        self.assertFalse(check_test_command_allowed([], policy=pol)[0])

    def test_policy_from_workdir_file_and_corrupt_policy_fail_closed(self):
        guard_dir = Path(self.tmp, ".guard")
        guard_dir.mkdir()
        pol_file = guard_dir / "policy.json"

        # 无文件 → 默认策略
        self.assertTrue(check_test_command_allowed("pytest -q", workdir=self.tmp)[0])

        # 自定义策略文件
        pol_file.write_text(json.dumps({"allowed_test_commands": ["npm test"]}), encoding="utf-8")
        self.assertTrue(check_test_command_allowed("npm test", workdir=self.tmp)[0])

        # 损坏策略文件 → fail-closed policy_load_failed（即使目标命令本来是 pytest 也拒）
        pol_file.write_text("{ broken json", encoding="utf-8")
        ok, reason = check_test_command_allowed("pytest -q", workdir=self.tmp)
        self.assertFalse(ok)
        self.assertIn("policy_load_failed", reason)


class TestVerifyClaimAllowlistIntegration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        Path(self.tmp, "a.py").write_text("x = 1\n", encoding="utf-8")
        self.base = snapshot_repo(self.tmp)

    def test_disallowed_command_not_executed_and_returns_unknown(self):
        marker = Path(self.tmp, "should_not_exist.txt")
        cmd = [PY, "-c", f"open({str(marker)!r}, 'w').write('pwned')"]
        with mock.patch("guard.evidence.verifier.subprocess.run") as m_run:
            res = verify_claim(self.tmp, self.base, test_command=cmd)
            # snapshot_repo 内部可能调用 git 子进程，这里只检查测试命令本身绝未被启动
            test_runs = [c for c in m_run.call_args_list if c.args and c.args[0] == cmd]
            self.assertEqual(test_runs, [], "白名单拒绝的命令竟然调用了 subprocess.run")

        self.assertEqual(res["status"], "unknown")
        self.assertIsNone(res["exit_code"])
        self.assertTrue(res["test_cmd_not_allowed"])
        self.assertFalse(res["deletions_suspicious"])
        self.assertIn("test_cmd_not_allowed", res["summary"])
        self.assertIn("tamper_reasons", res)
        self.assertIn("files_added", res)
        self.assertFalse(marker.exists())

    def test_missing_command_and_allowed_pytest_have_stable_fields(self):
        res_none = verify_claim(self.tmp, self.base, test_command=None)
        self.assertFalse(res_none["test_cmd_not_allowed"])
        self.assertEqual(res_none["status"], "unknown")

        res_pytest = verify_claim(self.tmp, self.base, test_command=[PY, "-m", "pytest", "-q"])
        self.assertFalse(res_pytest["test_cmd_not_allowed"])
        # 没有测试文件，pytest 退出码非 0（failed），关键是它真的被执行了
        self.assertIsNotNone(res_pytest["exit_code"])
        self.assertIn("tamper_reasons", res_pytest)

    def test_verify_claim_reads_workdir_policy_and_explicit_override(self):
        # policy=None 自动读 workdir/.guard/policy.json
        guard_dir = Path(self.tmp, ".guard")
        guard_dir.mkdir(exist_ok=True)
        (guard_dir / "policy.json").write_text(
            json.dumps({"allowed_test_commands": [f'"{PY}" -c *']}), encoding="utf-8"
        )
        res = verify_claim(self.tmp, self.base, test_command=[PY, "-c", "pass"])
        self.assertFalse(res["test_cmd_not_allowed"], res)
        self.assertEqual(res["status"], "ok", res)

        # 损坏 policy.json → unknown 且 test_cmd_not_allowed=True
        (guard_dir / "policy.json").write_text("{bad", encoding="utf-8")
        res_bad = verify_claim(self.tmp, self.base, test_command=["pytest", "-q"])
        self.assertEqual(res_bad["status"], "unknown")
        self.assertTrue(res_bad["test_cmd_not_allowed"])
        self.assertIn("policy_load_failed", res_bad["summary"])

        # 显式传 allowed_test_commands 参数
        res_arg = verify_claim(
            self.tmp, self.base, test_command=[PY, "-c", "pass"],
            policy={}, allowed_test_commands=[f'"{PY}" -c pass'],
        )
        self.assertEqual(res_arg["status"], "ok", res_arg)


if __name__ == "__main__":
    unittest.main()
