"""预算闸（budget）契约测试：窗口计数、子代理并发、会话时长、token 上限。

重点验证预算闸在真实钩子路径下能生效——
窗口工具调用数应能从审计账本尾部自动统计（跨 hook 进程累计），
token/并发字段则依赖 .guard/budget.json 外部供给。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_HOOK = REPO_ROOT / "hooks" / "run_guard_hook.py"
PY = sys.executable


class TestBudgetGate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pg-budget-"))
        (self.tmp / ".guard").mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _policy(self, **budget) -> None:
        pol = json.loads((REPO_ROOT / "config" / "guard-policy.example.json").read_text(encoding="utf-8"))
        pol["budget"] = {**pol.get("budget", {}), **budget}
        (self.tmp / ".guard" / "policy.json").write_text(json.dumps(pol, ensure_ascii=False), encoding="utf-8")

    def _hook(self, tool_name: str, tool_input: dict) -> tuple[int, dict]:
        payload = {"tool_name": tool_name, "tool_input": tool_input, "cwd": str(self.tmp)}
        proc = subprocess.run(
            [PY, "-B", str(RUN_HOOK), "pretool"],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(self.tmp),
        )
        try:
            out = json.loads(proc.stdout or "{}")
        except Exception:
            out = {}
        return proc.returncode, out

    def _decision(self, tool_name: str, tool_input: dict) -> str:
        """返回判定结果。allow 时钩子按 Claude Code 约定输出空 stdout。"""
        _, out = self._hook(tool_name, tool_input)
        dec = out.get("hookSpecificOutput", {}).get("permissionDecision", "")
        if dec:
            return dec
        # 空输出 = 放行（Claude Code 钩子协议）
        return "allow" if not out else "unknown"

    def test_budget_disabled_allows(self):
        self._policy(enabled=False)
        self.assertEqual(self._decision("Bash", {"command": "ls"}), "allow")

    def test_window_tool_call_limit_blocks(self):
        """窗口内工具调用数超上限必须拦截（防循环空转）。"""
        self._policy(enabled=True, window_seconds=300, max_tool_calls_per_window=3)
        # 预置 3 条近期账本记录 -> 本次调用即为第 4 次
        ledger = self.tmp / ".guard" / "audit.jsonl"
        lines = []
        for i in range(3):
            lines.append(json.dumps({
                "kind": "pretool", "tool_name": "Bash", "decision": "allow",
                "now_ts": 9999999999.0, "ts_epoch": 9999999999.0, "seq": i + 1,
            }, ensure_ascii=False))
        ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        d = self._decision("Bash", {"command": "ls"})
        self.assertIn(d, ("deny", "ask"), f"窗口调用数超限未拦截，decision={d}")

    def test_window_calls_under_limit_allowed(self):
        self._policy(enabled=True, window_seconds=300, max_tool_calls_per_window=100)
        self.assertEqual(self._decision("Bash", {"command": "ls"}), "allow")

    def test_concurrent_subagent_limit_blocks(self):
        """活跃子代理数超上限必须拦截（防多代理并发失控）。"""
        self._policy(enabled=True, max_concurrent_subagents=2)
        (self.tmp / ".guard" / "budget.json").write_text(
            json.dumps({"active_subagents": 5}), encoding="utf-8"
        )
        d = self._decision("Task", {"prompt": "do something"})
        self.assertIn(d, ("deny", "ask"), f"子代理并发超限未拦截，decision={d}")

    def test_total_tokens_limit_blocks(self):
        """累计 token 超上限必须拦截（防额度失控）。"""
        self._policy(enabled=True, max_total_tokens=1000)
        (self.tmp / ".guard" / "budget.json").write_text(
            json.dumps({"total_tokens": 999999}), encoding="utf-8"
        )
        d = self._decision("Bash", {"command": "ls"})
        self.assertIn(d, ("deny", "ask"), f"token 超限未拦截，decision={d}")

    def test_session_duration_limit_blocks(self):
        """会话时长超上限必须拦截。"""
        self._policy(enabled=True, max_session_duration_seconds=60)
        (self.tmp / ".guard" / "budget.json").write_text(
            json.dumps({"session_start_ts": 1000.0}), encoding="utf-8"
        )
        d = self._decision("Bash", {"command": "ls"})
        self.assertIn(d, ("deny", "ask"), f"会话时长超限未拦截，decision={d}")

    def test_corrupt_budget_file_fails_closed(self):
        """预算状态文件损坏必须 fail-closed，不得静默放行。"""
        self._policy(enabled=True, max_total_tokens=1000)
        (self.tmp / ".guard" / "budget.json").write_text("{ broken", encoding="utf-8")
        d = self._decision("Bash", {"command": "ls"})
        self.assertEqual(d, "deny", f"预算文件损坏应 fail-closed deny，实际 {d}")

    def test_corrupt_policy_fails_closed(self):
        """策略文件损坏必须 fail-closed deny。"""
        (self.tmp / ".guard" / "policy.json").write_text("{ broken", encoding="utf-8")
        d = self._decision("Bash", {"command": "ls"})
        self.assertEqual(d, "deny", f"策略损坏应 fail-closed deny，实际 {d}")


if __name__ == "__main__":
    unittest.main()
