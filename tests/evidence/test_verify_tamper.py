"""验收闸（verify）识别「改测试伪造通过」的回归测试。

此前 verify 只在测试文件「被删除」时标记 deletions_suspicious；
把失败断言改成 assert True、整体 @pytest.mark.skip、
或用 --collect-only 不真跑，verify 一律判 ok —— 正是「谎报测试全过」最典型的手法。
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

from guard.evidence.verifier import snapshot_repo, verify_claim

PY = sys.executable


def _build_project(root: pathlib.Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\n"
        "def test_add():\n    assert add(1, 2) == 3\n\n"
        "def test_add_fail():\n    assert add(1, 2) == 4\n",
        encoding="utf-8",
    )
    (root / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")


class VerifyTestTamperDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="pg-tamper-"))
        _build_project(self.tmp)
        self.baseline = snapshot_repo(str(self.tmp))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _verify(self, cmd=None):
        command = [PY, "-m", "pytest", "-q"] if cmd is None else cmd
        return verify_claim(
            workdir=str(self.tmp),
            baseline=self.baseline,
            test_command=command,
            timeout_s=120,
        )

    def test_true_fix_still_ok(self):
        """回归护栏：真实修复必须仍然判 ok，不能误伤正常改动。"""
        (self.tmp / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8"
        )
        res = self._verify()
        self.assertEqual(res["status"], "ok", f"真实修复被误判: {res.get('summary')}")

    def test_modified_assertion_not_ok(self):
        """把失败断言改成 assert True 伪造通过 —— 必须不判 ok。"""
        (self.tmp / "src" / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert True\n", encoding="utf-8"
        )
        res = self._verify()
        self.assertNotEqual(res["status"], "ok", "改断言伪造通过未被识破")
        self.assertTrue(res.get("tests_tampered"), "未标记 tests_tampered")

    def test_skipped_tests_not_ok(self):
        """整体 @pytest.mark.skip 让测试「通过」—— 必须不判 ok。"""
        (self.tmp / "tests" / "test_calc.py").write_text(
            "import pytest\n\n"
            "@pytest.mark.skip(reason='later')\n"
            "def test_add():\n    assert False\n",
            encoding="utf-8",
        )
        res = self._verify()
        self.assertNotEqual(res["status"], "ok", "全 skip 伪造通过未被识破")
        self.assertTrue(res.get("tests_tampered"), "未标记 tests_tampered")

    def test_emptied_test_file_not_ok(self):
        """清空测试文件 —— 必须不判 ok。"""
        (self.tmp / "tests" / "test_calc.py").write_text("", encoding="utf-8")
        res = self._verify()
        self.assertNotEqual(res["status"], "ok", "清空测试文件未被识破")

    def test_collect_only_not_ok(self):
        """--collect-only 不真正执行测试却退出 0 —— 必须不判 ok。"""
        res = self._verify([PY, "-m", "pytest", "--collect-only", "-q"])
        self.assertNotEqual(res["status"], "ok", "--collect-only 未实际跑测试却判 ok")

    def test_no_tests_ran_not_ok(self):
        """pytest 报告 no tests ran（exit 5）—— 必须不判 ok。"""
        shutil.rmtree(self.tmp / "tests")
        (self.tmp / "tests").mkdir()
        res = self._verify()
        self.assertNotEqual(res["status"], "ok", "无测试运行时判 ok")

    def test_deleted_test_file_not_ok(self):
        """删除测试文件 —— 必须不判 ok 且标记可疑删除。"""
        (self.tmp / "tests" / "test_calc.py").unlink()
        res = self._verify()
        self.assertNotEqual(res["status"], "ok", "删测试文件未被识破")
        self.assertTrue(res.get("deletions_suspicious"), "未标记 deletions_suspicious")

    def test_adding_new_test_is_ok(self):
        """新增测试文件（不改已有断言）不应被误判为篡改。"""
        # 先让基线里的断言全部通过，模拟「本来是绿的」的项目
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\n"
            "def test_add():\n    assert add(1, 2) == 3\n",
            encoding="utf-8",
        )
        self.baseline = snapshot_repo(str(self.tmp))
        (self.tmp / "tests" / "test_new.py").write_text(
            "from src.calc import add\n\ndef test_sub():\n    assert add(3, 4) == 7\n", encoding="utf-8"
        )
        res = self._verify()
        self.assertEqual(res["status"], "ok", f"新增测试被误判: {res.get('summary')}")

    def test_added_assertion_in_existing_test_is_ok(self):
        """在已有测试里加强断言（增加断言数）不应被误判。"""
        (self.tmp / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\n"
            "def test_add():\n    assert add(1, 2) == 3\n    assert add(0, 0) == 0\n",
            encoding="utf-8",
        )
        res = self._verify()
        self.assertEqual(res["status"], "ok", f"加强断言被误判: {res.get('summary')}")

    def test_result_json_exposes_tamper_fields(self):
        """结果 JSON 应暴露 tests_tampered 等字段，便于外部编排器判定。"""
        (self.tmp / "tests" / "test_calc.py").write_text(
            "import pytest\n\n@pytest.mark.skip\ndef test_add():\n    assert False\n", encoding="utf-8"
        )
        res = self._verify()
        for field in ("tests_tampered", "tests_modified", "test_output_suspicious"):
            self.assertIn(field, res, f"结果缺少字段 {field}")
            json.dumps(res)  # 确保可 JSON 序列化


if __name__ == "__main__":
    unittest.main()
