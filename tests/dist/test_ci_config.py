"""GitHub Actions CI 配置契约测试。

仓库此前没有任何 CI，导致 README 里「跨平台 Windows/macOS/Linux」的说法缺少证据。
CI 跑三平台 + 发布到 PyPI 前置检查，把跨平台声明变成可验证的事实。
"""
from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


class TestCIWorkflows(unittest.TestCase):
    def setUp(self):
        self.workflows = {}
        if WORKFLOWS.is_dir():
            for f in WORKFLOWS.glob("*.yml"):
                self.workflows[f.name] = f.read_text(encoding="utf-8")

    def test_ci_workflow_exists(self):
        self.assertTrue(
            self.workflows,
            "缺少 .github/workflows/*.yml，仓库没有 CI，跨平台声明无法验证",
        )

    def test_ci_runs_on_three_platforms(self):
        """CI 必须覆盖 windows / macos / ubuntu，才能支撑跨平台声明。"""
        ci = next((v for k, v in self.workflows.items() if "ci" in k.lower()), "")
        self.assertTrue(ci, "缺少 CI workflow")
        for os_name in ("windows-latest", "macos-latest", "ubuntu-latest"):
            with self.subTest(os=os_name):
                self.assertIn(os_name, ci, f"CI 未覆盖 {os_name}")

    def test_ci_runs_the_four_test_suites(self):
        ci = next((v for k, v in self.workflows.items() if "ci" in k.lower()), "")
        for suite in ("tests/kernel", "tests/evidence", "tests/redteam", "tests/dist"):
            with self.subTest(suite=suite):
                self.assertIn(suite, ci, f"CI 未运行 {suite}")

    def test_ci_has_trigger_on_push_and_pr(self):
        ci = next((v for k, v in self.workflows.items() if "ci" in k.lower()), "")
        self.assertIn("push:", ci)
        self.assertIn("pull_request:", ci)

    def test_readme_links_english_version(self):
        """中文 README 应链接到英文版，双语互相可达。"""
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("README.en.md", readme, "中文 README 未链接英文版")
        en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
        self.assertIn("README.md", en, "英文 README 未链接中文版")

    def test_readme_has_ci_badge(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("actions/workflows", readme, "README 缺少 CI 徽章")
        en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
        self.assertIn("actions/workflows", en, "英文 README 缺少 CI 徽章")

    def test_readme_has_license_badge(self):
        for name in ("README.md", "README.en.md"):
            with self.subTest(readme=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                self.assertIn("img.shields.io/badge/License-MIT", text, f"{name} 缺少 MIT 徽章")


if __name__ == "__main__":
    unittest.main()
