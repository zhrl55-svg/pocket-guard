"""LICENSE 必须是标准 MIT 全文，否则 GitHub 无法识别 SPDX 标识。

附加说明段会让 GitHub Licensee 判定为 NOASSERTION，
仓库首页不显示 MIT 标签，也影响下游工具的许可证检测。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LICENSE = REPO_ROOT / "LICENSE"


class TestLicenseFile(unittest.TestCase):
    def setUp(self):
        self.text = LICENSE.read_text(encoding="utf-8")

    def test_starts_with_mit_header(self):
        self.assertTrue(
            self.text.startswith("MIT License"),
            f"LICENSE 未以标准 MIT 头开始: {self.text[:40]!r}",
        )

    def test_contains_required_mit_clauses(self):
        required = [
            "Permission is hereby granted, free of charge",
            "without restriction, including without limitation the rights",
            "The above copyright notice and this permission notice shall be included in all",
            'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND',
        ]
        for clause in required:
            with self.subTest(clause=clause[:40]):
                self.assertIn(clause, self.text, "MIT 标准条款缺失")

    def test_no_extra_sections_after_mit_body(self):
        """MIT 正文之后不得附加自定义段落，否则 GitHub 识别为 NOASSERTION。"""
        # MIT 正文的标准结尾（允许不同的换行位置，故按归一化文本匹配）
        normalized = re.sub(r"\s+", " ", self.text)
        tail_marker = (
            "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER "
            "DEALINGS IN THE SOFTWARE."
        )
        idx = normalized.find(tail_marker)
        self.assertNotEqual(idx, -1, "未找到 MIT 正文结尾标记")
        remainder = normalized[idx + len(tail_marker):].strip()
        self.assertEqual(remainder, "", f"MIT 正文后存在附加内容（会导致 GitHub 识别为 NOASSERTION）: {remainder[:120]!r}")

    def test_copyright_line_present(self):
        self.assertRegex(self.text, r"Copyright \(c\) \d{4} .+")

    def test_no_placeholder_or_pending_license_wording(self):
        for bad in ("Proprietary", "许可待定", "License Pending", "All rights reserved"):
            with self.subTest(bad=bad):
                self.assertNotIn(bad, self.text, f"LICENSE 仍含旧表述: {bad}")

    def test_pyproject_license_field_is_mit(self):
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('license = { text = "MIT" }', pyproject)

    def test_plugin_manifest_license_is_mit(self):
        import json
        plugin = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin.get("license"), "MIT")


if __name__ == "__main__":
    unittest.main()
