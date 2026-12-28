"""README 必须给出 PyPI 安装方式。

包已发布到 PyPI（https://pypi.org/project/pocket-guard/），
README 若仍只写「pip install <本地目录>」，陌生人第一步就会卡在 clone 上。
"""
from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestReadmeInstallInstructions(unittest.TestCase):
    def test_readme_shows_pypi_install(self):
        for name in ("README.md", "README.en.md"):
            with self.subTest(readme=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                self.assertIn(
                    "pip install pocket-guard",
                    text,
                    f"{name} 未给出 PyPI 安装命令 `pip install pocket-guard`",
                )

    def test_readme_links_pypi_project_page(self):
        for name in ("README.md", "README.en.md"):
            with self.subTest(readme=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                self.assertIn(
                    "pypi.org/project/pocket-guard",
                    text,
                    f"{name} 未链接 PyPI 项目页",
                )

    def test_readme_mentions_local_install_as_alternative(self):
        """从源码安装仍需保留（插件模式与 sdist 场景要用）。"""
        for name in ("README.md", "README.en.md"):
            with self.subTest(readme=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                self.assertIn("install-claude-hook.py", text, f"{name} 缺少安装脚本说明")


if __name__ == "__main__":
    unittest.main()
