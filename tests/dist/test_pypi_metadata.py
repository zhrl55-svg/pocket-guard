"""PyPI 发布元数据契约测试。

pyproject.toml 若不声明 classifiers / project-urls / 英文长描述，
PyPI 页面会缺少关键信息（项目主页、许可证标识、渲染正常的说明），
安装 `pip install pocket-guard` 后在 PyPI 上几乎看不到内容。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = REPO_ROOT / "pyproject.toml"


class TestPyPIMetadata(unittest.TestCase):
    def setUp(self):
        self.text = PYPROJECT.read_text(encoding="utf-8")

    def test_has_readme_and_description(self):
        self.assertIn('readme = ', self.text, "缺少 readme 字段")
        # 长描述应为英文版，便于 PyPI 国际化页面与搜索
        self.assertIn('README.en.md', self.text, "长描述应指向英文 README")

    def test_has_classifiers(self):
        self.assertIn("classifiers = [", self.text, "缺少 classifiers，PyPI 页面无许可证/编程语言标识")
        for needed in ("License :: OSI Approved :: MIT License",
                       "Programming Language :: Python :: 3",
                       "Topic :: Security",
                       "Intended Audience :: Developers"):
            with self.subTest(classifier=needed):
                self.assertIn(needed, self.text, f"缺少 classifier: {needed}")

    def test_has_project_urls(self):
        self.assertIn("[project.urls]", self.text, "缺少 project.urls，PyPI 页面无主页链接")
        self.assertIn("Homepage", self.text)
        self.assertIn("Repository", self.text)
        self.assertIn("Issues", self.text)

    def test_keywords_cover_discovery(self):
        m = re.search(r"keywords = \[(.*?)\]", self.text, re.S)
        self.assertIsNotNone(m, "缺少 keywords")
        kws = m.group(1).lower()
        for kw in ("claude-code", "guardrails", "security", "agent"):
            with self.subTest(keyword=kw):
                self.assertIn(kw, kws, f"keywords 缺少 {kw}")

    def test_author_and_license_declared(self):
        self.assertIn('license = { text = "MIT" }', self.text)
        self.assertRegex(self.text, r'authors = \[\{ name = "zhrl55-svg"')

    def test_english_readme_exists(self):
        en = REPO_ROOT / "README.en.md"
        self.assertTrue(en.is_file(), "缺少英文 README")
        self.assertIn("assert True", en.read_text(encoding="utf-8"), "英文 README 缺少核心演示")

    def test_pyproject_has_no_invalid_setuptools_keys(self):
        """非法键会让 setuptools 直接拒绝构建，发布流程会当场失败。"""
        import tomllib
        with open(PYPROJECT, "rb") as f:
            data = tomllib.load(f)
        st = data.get("tool", {}).get("setuptools", {})
        valid = {
            "packages", "package-data", "package-dir", "py-modules", "data-files",
            "scripts", "eager-resources", "zip-safe", "include-package-data",
            "exclude-package-data", "namespace-packages", "provides", "dynamic",
            "platforms", "ext-modules", "cmdclass", "license-files", "optimization",
        }
        for key in st:
            with self.subTest(key=key):
                self.assertIn(key, valid, f"非法 setuptools 配置键: [tool.setuptools.{key}]")

    def test_manifest_includes_demo_and_docs(self):
        """sdist 需带上 demo 与双语文档，否则 pip 下载源码包后跑不了 demo。"""
        manifest = REPO_ROOT / "MANIFEST.in"
        self.assertTrue(manifest.is_file(), "缺少 MANIFEST.in")
        text = manifest.read_text(encoding="utf-8")
        for needed in ("demo/", "README.en.md", "LICENSE", "hooks/"):
            with self.subTest(item=needed):
                self.assertIn(needed, text, f"MANIFEST.in 缺少 {needed}")


if __name__ == "__main__":
    unittest.main()
