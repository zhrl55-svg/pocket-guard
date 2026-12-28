"""PyPI 发布 workflow 契约测试。

PyPI 的 Trusted Publishing（OIDC）方式要求 workflow 使用
pypa/gh-action-pypi-publish，并在 release 发布时触发；
不需要也不应该有长期 token。
"""
from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


class TestPublishWorkflow(unittest.TestCase):
    def setUp(self):
        self.publish_files = list(WORKFLOWS.glob("publish*.yml")) + list(WORKFLOWS.glob("release*.yml"))
        self.text = ""
        for f in self.publish_files:
            self.text += f.read_text(encoding="utf-8")

    def test_publish_workflow_exists(self):
        self.assertTrue(self.publish_files, "缺少 PyPI 发布 workflow")

    def test_uses_pypi_publish_action(self):
        self.assertIn("pypa/gh-action-pypi-publish", self.text, "未使用官方 PyPI 发布 action")

    def test_triggers_on_release(self):
        self.assertIn("release:", self.text, "发布 workflow 应在 release 发布时触发")
        self.assertIn("types: [published]", self.text, "应监听 release published 事件")

    def test_has_pypi_permission(self):
        self.assertIn("id-token: write", self.text, "OIDC 发布需要 id-token: write 权限")

    def test_uses_environment(self):
        self.assertIn("environment:", self.text, "应绑定 PyPI environment")

    def test_no_long_lived_token_in_workflow(self):
        """Trusted Publishing 不应在 workflow 里出现明文 token。"""
        for forbidden in ("password:", "PYPI_API_TOKEN", "TWINE_PASSWORD"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, self.text, f"workflow 中不应出现明文凭证: {forbidden}")

    def test_builds_wheel_before_upload(self):
        self.assertIn("python -m build", self.text, "发布前应构建 wheel/sdist")


if __name__ == "__main__":
    unittest.main()
