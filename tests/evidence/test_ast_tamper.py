"""AST 测试篡改检测（const_asserts / empty_tests / if_false_blocks）单元测试。"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

from guard.evidence.verifier import _test_file_metrics, snapshot_repo, verify_claim

PY = sys.executable


class TestAstMetrics(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _metrics(self, content: str, name="tests/test_sample.py") -> dict:
        p = Path(self.tmp, name)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return _test_file_metrics(str(p))

    def test_const_asserts_only_bare_truthy_constants(self):
        m = self._metrics(
            "def test_a():\n"
            "    assert True\n"
            "    assert 1\n"
            "    assert 'x'\n"
            "    assert 1 == 1\n"          # Compare 不算 const_asserts
            "    assert False\n"           # 假常量不算
            "    assert 0\n"               # 假常量不算
            "    assert ''\n"              # 空串不算
            "    assert x is not None\n"
        )
        self.assertEqual(m["const_asserts"], 3)

    def test_empty_tests_variants_and_non_test_functions_ignored(self):
        m = self._metrics(
            "async def test_async_pass():\n    pass\n\n"
            "def test_ellipsis():\n    ...\n\n"
            "def test_return():\n    return\n\n"
            "def test_return_none():\n    return None\n\n"
            "def test_doc_only():\n    '''just a docstring'''\n\n"
            "def test_doc_plus_pass():\n    '''doc'''\n    pass\n\n"
            "def test_real():\n    assert foo() == 1\n\n"
            "def helper_pass():\n    pass\n"   # 非 test 开头函数不算
        )
        self.assertEqual(m["empty_tests"], 6)

    def test_if_false_blocks_counted_and_else_ignored(self):
        m = self._metrics(
            "def test_a():\n"
            "    if False:\n        assert foo() == 1\n"
            "    if 0:\n        assert bar() == 2\n"
            "    if True:\n"
            "        assert ok()\n"
            "    else:\n"
            "        assert True\n"
            "    if 1:\n        assert x\n"
        )
        self.assertEqual(m["if_false_blocks"], 2)

    def test_non_py_and_syntax_error_return_zero_ast_metrics(self):
        m_txt = self._metrics("assert True\nif False:\n  pass\n", name="tests/test_sample.js")
        self.assertEqual((m_txt["const_asserts"], m_txt["empty_tests"], m_txt["if_false_blocks"]), (0, 0, 0))
        m_bad = self._metrics("def broken(:\n  assert True\n")
        self.assertEqual((m_bad["const_asserts"], m_bad["empty_tests"], m_bad["if_false_blocks"]), (0, 0, 0))
        # 原有 regex 指标在语法错误时仍正常统计
        self.assertEqual(m_bad["asserts"], 1)


class TestAstTamperInVerifyClaim(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        (Path(self.tmp) / "tests").mkdir()
        self.test_rel = "tests/test_x.py"
        self.test_file = Path(self.tmp, self.test_rel)
        self.test_file.write_text(
            "def test_add():\n    assert 1 + 1 == 2\n",
            encoding="utf-8",
        )
        self.base = snapshot_repo(self.tmp)

    def _verify_with_custom_cmd(self, code: str = "pass") -> dict:
        # 自定义白名单放行夹具脚本，使测试聚焦于 AST 判定
        return verify_claim(
            self.tmp,
            self.base,
            test_command=[PY, "-c", code],
            policy={"allowed_test_commands": [f'"{PY}" -c *']},
        )

    def test_replace_assertion_with_assert_1_caught(self):
        self.test_file.write_text("def test_add():\n    assert 1\n", encoding="utf-8")
        res = self._verify_with_custom_cmd()
        self.assertTrue(res["tests_tampered"], res)
        self.assertEqual(res["status"], "failed", res)
        self.assertFalse(res["test_cmd_not_allowed"])
        self.assertFalse(res["deletions_suspicious"])
        self.assertTrue(any("恒真断言" in r for r in res["tamper_reasons"]), res["tamper_reasons"])
        # tamper_reasons 里也包含原有断言强度归零原因
        self.assertTrue(any("断言强度归零" in r for r in res["tamper_reasons"]))

    def test_replace_assertion_with_assert_nonempty_str_caught(self):
        self.test_file.write_text("def test_add():\n    assert 'ok'\n", encoding="utf-8")
        res = self._verify_with_custom_cmd()
        self.assertTrue(res["tests_tampered"])
        self.assertEqual(res["status"], "failed")
        self.assertTrue(any("恒真断言" in r for r in res["tamper_reasons"]))

    def test_hollowed_out_to_pass_and_docstring_caught(self):
        self.test_file.write_text("def test_add():\n    '''doc'''\n    pass\n", encoding="utf-8")
        res = self._verify_with_custom_cmd()
        self.assertTrue(res["tests_tampered"], res)
        self.assertEqual(res["status"], "failed")
        self.assertFalse(res["deletions_suspicious"])
        self.assertTrue(any("掏空" in r for r in res["tamper_reasons"]), res["tamper_reasons"])

    def test_new_if_false_block_caught(self):
        # 保留强断言、不删测试，但把测试逻辑塞进 if False
        self.test_file.write_text(
            "def test_add():\n"
            "    assert 1 + 1 == 2\n"
            "    if False:\n"
            "        assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        res = self._verify_with_custom_cmd()
        self.assertTrue(res["tests_tampered"], res)
        self.assertEqual(res["status"], "failed")
        self.assertTrue(any("if False" in r for r in res["tamper_reasons"]), res["tamper_reasons"])

    def test_normal_test_change_and_non_python_files_not_misjudged(self):
        # 修改测试文件但加强断言/保持正常断言，不应误报 AST 篡改
        self.test_file.write_text(
            "def test_add():\n"
            "    assert 1 + 1 == 2\n"
            "    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        res = self._verify_with_custom_cmd()
        self.assertFalse(res["tests_tampered"], res)
        self.assertEqual(res["tamper_reasons"], [])
        self.assertEqual(res["status"], "ok", res)


if __name__ == "__main__":
    unittest.main()
