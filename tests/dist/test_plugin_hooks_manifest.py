"""插件挂载契约测试：hooks.json 的 matcher 必须覆盖受保护的读取工具。

插件模式（claude --plugin-dir）依赖 hooks.json 的 matcher 决定哪些工具
会触发 PreToolUse 钩子。此前 matcher 只含 Bash|Write|Edit|MultiEdit|NotebookEdit，
不含 Read，导致「读取 .env 拦截」在插件模式下对 Read 工具完全失效。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_JSON = REPO_ROOT / "hooks" / "hooks.json"


class TestPluginHooksManifest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))

    def _matchers(self) -> list[str]:
        out = []
        for entry in self.manifest["hooks"]["PreToolUse"]:
            out.extend(str(entry.get("matcher", "")).split("|"))
        return [m.strip() for m in out if m.strip()]

    def test_matcher_covers_read_tools(self):
        matchers = self._matchers()
        for tool in ("Read", "Bash", "Write", "Edit"):
            with self.subTest(tool=tool):
                self.assertIn(tool, matchers, f"插件 matcher 未覆盖 {tool}，该工具将绕过 PreToolUse 钩子")

    def test_matcher_covers_all_read_tool_names(self):
        """与引擎的 READ_TOOL_NAMES 保持一致，避免只加 Read 漏掉其它别名。"""
        import sys
        sys.path.insert(0, str(REPO_ROOT))
        from guard.policy.rules import READ_TOOL_NAMES

        matchers = {m.lower() for m in self._matchers()}
        for tool in READ_TOOL_NAMES:
            with self.subTest(tool=tool):
                self.assertIn(tool.lower(), matchers, f"插件 matcher 未覆盖读取工具 {tool}")

    def test_hook_command_uses_plugin_root(self):
        """钩子命令必须用 ${CLAUDE_PLUGIN_ROOT}，才能在任意安装位置工作。"""
        for entry in self.manifest["hooks"]["PreToolUse"]:
            for hook in entry["hooks"]:
                with self.subTest():
                    self.assertIn("${CLAUDE_PLUGIN_ROOT}", hook["command"])
                    self.assertEqual(hook.get("type"), "command")


if __name__ == "__main__":
    unittest.main()
