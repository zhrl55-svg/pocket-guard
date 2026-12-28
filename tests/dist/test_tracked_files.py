"""测试文件必须全部被 Git 跟踪——防止 .gitignore 误伤。

曾发生的真实事故：.gitignore 里写了 `dist/`，该模式会匹配任意层级，
连带把 tests/dist/ 下的两个测试文件排除在版本库之外。
结果是 CI 一直在跑一个不完整的测试集（本地 85 项 vs CI 75 项），
而两边都显示「通过」，没人发现少了两个测试文件。
"""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestTestFilesTracked(unittest.TestCase):
    def _git_ls_files(self) -> set[str]:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        return {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}

    def test_all_test_files_are_tracked(self):
        tracked = self._git_ls_files()
        on_disk = {
            p.relative_to(REPO_ROOT).as_posix()
            for suite in ("tests/kernel", "tests/evidence", "tests/redteam", "tests/dist")
            for p in (REPO_ROOT / suite).glob("test_*.py")
        }
        missing = sorted(on_disk - tracked)
        self.assertEqual(
            missing, [],
            "以下测试文件未被 Git 跟踪（.gitignore 可能误伤了 tests/ 下的目录）:\n"
            + "\n".join(missing),
        )

    def test_no_test_dir_is_gitignored(self):
        """tests/ 下的任何目录都不应被 .gitignore 排除。"""
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "check-ignore", "-q", "tests/dist/test_ci_config.py"],
            capture_output=True,
        )
        self.assertNotEqual(
            proc.returncode, 0,
            "tests/dist/ 被 .gitignore 排除了——检查规则是否用了不带前导斜杠的目录名",
        )

    def test_gitignore_dist_rule_is_root_anchored(self):
        """忽略构建产物时必须用 /dist/ 锚定根目录，避免误伤 tests/dist/。"""
        text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        lines = [ln.strip() for ln in text.splitlines()]
        bare_dist = [ln for ln in lines if ln in ("dist", "dist/")]
        self.assertEqual(
            bare_dist, [],
            "存在未锚定的 dist 规则，会误伤任意层级的 dist 目录（如 tests/dist/）",
        )


if __name__ == "__main__":
    unittest.main()
