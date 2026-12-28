"""插件模式必须挂载 Stop / SubagentStop 钩子。

插件 hooks.json 此前只声明了 PreToolUse，导致 --plugin-dir 模式下
防谎报 Stop 验收完全不生效（脚本安装路径才有 Stop）。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_JSON = REPO_ROOT / "hooks" / "hooks.json"


class TestPluginStopHookManifest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))

    def test_manifest_declares_stop_hook(self):
        self.assertIn("Stop", self.manifest["hooks"], "插件未挂载 Stop 钩子，防谎报验收在插件模式下失效")

    def test_manifest_declares_subagent_stop_hook(self):
        self.assertIn(
            "SubagentStop", self.manifest["hooks"],
            "插件未挂载 SubagentStop 钩子，子代理的完成声明无法独立验收",
        )

    def test_stop_hook_command_invokes_stop_mode(self):
        for entry in self.manifest["hooks"]["Stop"]:
            for hook in entry["hooks"]:
                with self.subTest():
                    cmd = hook["command"]
                    self.assertIn("run_guard_hook.py", cmd)
                    self.assertIn("stop", cmd)
                    self.assertIn("${CLAUDE_PLUGIN_ROOT}", cmd)

    def test_subagent_stop_hook_command_invokes_stop_mode(self):
        for entry in self.manifest["hooks"]["SubagentStop"]:
            for hook in entry["hooks"]:
                with self.subTest():
                    cmd = hook["command"]
                    self.assertIn("run_guard_hook.py", cmd)
                    self.assertIn("stop", cmd)
                    self.assertIn("${CLAUDE_PLUGIN_ROOT}", cmd)

    def test_stop_hooks_have_timeout(self):
        """Stop 钩子要跑真实测试，超时必须留足（默认 30s 太紧）。"""
        for event in ("Stop", "SubagentStop"):
            for entry in self.manifest["hooks"][event]:
                for hook in entry["hooks"]:
                    with self.subTest(event=event):
                        self.assertGreaterEqual(int(hook.get("timeout", 0)), 60)


if __name__ == "__main__":
    unittest.main()
