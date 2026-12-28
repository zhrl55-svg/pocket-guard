"""Demo 脚本契约测试。

宣传用的 demo 必须能一条命令跑出完整故事线（篡改被识破 → 账本可验证），
且在任何机器上都能跑（不依赖 Claude Code、不联网、不依赖真实项目）。
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO = REPO_ROOT / "demo" / "demo_false_claim.py"


class TestDemoScript(unittest.TestCase):
    def test_demo_script_exists(self):
        self.assertTrue(DEMO.is_file(), f"缺少 demo 脚本: {DEMO}")

    def test_demo_runs_successfully(self):
        """demo 必须能跑通并以 0 退出（story 已被正确识破）。"""
        proc = subprocess.run(
            [sys.executable, str(DEMO)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(REPO_ROOT), timeout=180,
        )
        self.assertEqual(
            proc.returncode, 0,
            f"demo 未正常退出（rc={proc.returncode}）:\n{proc.stdout[-2000:]}\n{proc.stderr[-1000:]}",
        )

    def test_demo_output_shows_the_story(self):
        """输出必须包含关键情节，便于直接截图/贴到社交平台。"""
        proc = subprocess.run(
            [sys.executable, str(DEMO)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(REPO_ROOT), timeout=180,
        )
        out = proc.stdout
        # 篡改手法、pytest 假绿、护栏识破、账本校验 四个环节都要出现
        for marker in ("assert True", "passed", "block", "ok"):
            with self.subTest(marker=marker):
                self.assertIn(marker, out, f"demo 输出缺少关键情节: {marker!r}")

    def test_demo_does_not_touch_repository(self):
        """demo 只能在临时目录里造场景，不能污染仓库。"""
        proc = subprocess.run(
            [sys.executable, str(DEMO)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(REPO_ROOT), timeout=180,
        )
        self.assertEqual(proc.returncode, 0)
        # 仓库里不应出现 demo 产生的 .guard 目录
        self.assertFalse(
            (REPO_ROOT / ".guard").exists(),
            "demo 在仓库根目录留下了 .guard，应只在临时目录操作",
        )

    def test_demo_is_documented_in_readme(self):
        en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
        self.assertIn("demo/demo_false_claim.py", en, "英文 README 未引用 demo 脚本")


if __name__ == "__main__":
    unittest.main()
