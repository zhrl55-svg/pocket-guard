"""A 包：transcript token 自动算账与预算闸单元测试。"""
from __future__ import annotations

import json
import multiprocessing
import os
import shutil
import tempfile
import time
import unittest

from guard.hooks.pretool import run_pretool_hook
from guard.policy.transcript_budget import accumulate_session_tokens


def _line(msg_id: str, inp=100, out=20, cc=0, cr=0, sid="s1", uuid=None) -> str:
    return json.dumps({
        "type": "assistant",
        "uuid": uuid or f"u-{msg_id}",
        "sessionId": sid,
        "message": {
            "id": msg_id,
            "role": "assistant",
            "model": "claude-test",
            "usage": {
                "input_tokens": inp,
                "output_tokens": out,
                "cache_creation_input_tokens": cc,
                "cache_read_input_tokens": cr,
            },
        },
    }) + "\n"


def _worker_append(env_setup):
    cwd, tp = env_setup
    from guard.policy.transcript_budget import accumulate_session_tokens as fn
    r = fn(cwd, "s1", tp, {})
    return r["total_tokens"] if r else None


class TestTranscriptBudget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-tok-")
        self.tp = os.path.join(self.tmp, "transcript.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, text: str, mode: str = "w"):
        with open(self.tp, mode, encoding="utf-8", newline="") as f:
            f.write(text)

    def test_basic_and_default_fields_exclude_cache_read(self):
        self._write(_line("m1", 100, 20, 30, 500) + _line("m2", 10, 5, 0, 50))
        res = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertIsNotNone(res)
        # 默认 input + output + cache_creation = (100+20+30) + (10+5) = 165，不含 cache_read
        self.assertEqual(res["total_tokens"], 165)

    def test_dedup_repeated_message_id(self):
        # Claude Code 真实 transcript 同一 message.id 多行重复相同 usage
        line = _line("m1", 200, 50, 10, 0, uuid="u1")
        line2 = json.loads(line)
        line2["uuid"] = "u2"  # 不同 uuid、同 message.id
        line2 = json.dumps(line2) + "\n"
        self._write(line + line2 + line)
        res = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(res["total_tokens"], 260, "同一 message.id 被重复累加了")

    def test_incremental_read_and_half_line(self):
        self._write(_line("m1", 100, 10, 0, 0))
        r1 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r1["total_tokens"], 110)
        # 写入半行：offset 不推进
        half = _line("m2", 500, 50, 0, 0)
        self._write(half[:50], mode="a")
        r2 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r2["total_tokens"], 110)
        self.assertEqual(r2["offset"], r1["offset"])
        # 补全剩余半行
        self._write(half[50:], mode="a")
        r3 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r3["total_tokens"], 110 + 550)

    def test_truncation_resets_and_recomputes(self):
        self._write(_line("m1", 100, 10, 0, 0) + _line("m2", 200, 20, 0, 0))
        r1 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r1["total_tokens"], 330)
        # 文件被截断成全新内容（更小）
        self._write(_line("m3", 40, 5, 0, 0))
        r2 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r2["total_tokens"], 45)

    def test_cross_session_isolation_in_rows_and_state_files(self):
        self._write(_line("m1", 100, 0, 0, 0, sid="s1") + _line("mX", 9999, 0, 0, 0, sid="s2"))
        r1 = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r1["total_tokens"], 100, "串入了其它 sessionId 的行")
        # s2 会话读同一文件只算 s2 的行，且状态文件独立
        r2 = accumulate_session_tokens(self.tmp, "s2", self.tp)
        self.assertEqual(r2["total_tokens"], 9999)
        # s1 再来一条新消息，s1 累加正确且不受 s2 干扰
        self._write(_line("m2", 50, 0, 0, 0, sid="s1"), mode="a")
        r1b = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(r1b["total_tokens"], 150)

    def test_cache_read_configurable_and_custom_fields(self):
        self._write(_line("m1", 100, 20, 30, 500))
        cfg = {"include_cache_read_tokens": True}
        res = accumulate_session_tokens(self.tmp, "s1", self.tp, cfg)
        self.assertEqual(res["total_tokens"], 650)
        cfg2 = {"token_count_fields": ["output_tokens"]}
        res2 = accumulate_session_tokens(self.tmp, "s1", self.tp, cfg2)
        self.assertEqual(res2["total_tokens"], 20)

    def test_hook_budget_deny_via_transcript_and_fallback(self):
        policy_dir = os.path.join(self.tmp, ".guard")
        os.makedirs(policy_dir, exist_ok=True)
        pol = {
            "protected_paths": {".guard/": "deny"},
            "budget": {"enabled": True, "max_total_tokens": 300, "over_limit_action": "deny"},
        }
        with open(os.path.join(policy_dir, "policy.json"), "w", encoding="utf-8") as f:
            json.dump(pol, f)

        self._write(_line("m1", 150, 20, 10, 0, sid="sess-a"))

        def call(session_id="sess-a", tp=self.tp, cmd="echo hello"):
            p = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.tmp, "session_id": session_id, "transcript_path": tp}
            return run_pretool_hook(json.dumps(p))

        # 180 <= 300 放行
        self.assertIsNone(call())
        # 追加一条使总量超过 300：180 + 200 = 380 > 300
        self._write(_line("m2", 180, 20, 0, 0, sid="sess-a"), mode="a")
        out = call()
        self.assertIsNotNone(out)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("token", out["hookSpecificOutput"]["permissionDecisionReason"].lower())

        # 换另一个 session_id：状态隔离，未超限正常放行
        self.assertIsNone(call(session_id="sess-b"))

        # transcript_path 缺失或文件不存在：降级不抛异常，走 budget.json 逻辑
        self.assertIsNone(call(session_id="sess-c", tp=os.path.join(self.tmp, "missing.jsonl")))
        # 外部 budget.json 存在 total_tokens 超过上限时仍生效
        with open(os.path.join(policy_dir, "budget.json"), "w", encoding="utf-8") as f:
            json.dump({"total_tokens": 999}, f)
        out_fb = call(session_id="sess-c", tp=os.path.join(self.tmp, "missing.jsonl"))
        self.assertIsNotNone(out_fb)
        self.assertEqual(out_fb["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_corrupted_token_state_file_recovers_not_zero_wipe(self):
        self._write(_line("m1", 200, 50, 0, 0))
        accumulate_session_tokens(self.tmp, "s1", self.tp)
        sf = os.path.join(self.tmp, ".guard", "token_budget", "s1.json")
        self.assertTrue(os.path.isfile(sf))
        # 人为损坏状态 JSON：应从头重算 transcript，而不是当作 0
        with open(sf, "w", encoding="utf-8") as f:
            f.write("{bad json")
        res = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(res["total_tokens"], 250)

    def test_concurrent_accumulation_no_double_count(self):
        self._write("".join(_line(f"m{i}", 10, 2, 0, 0) for i in range(40)))
        procs = [multiprocessing.Process(target=_worker_append, args=((self.tmp, self.tp),)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=20)
        res = accumulate_session_tokens(self.tmp, "s1", self.tp)
        self.assertEqual(res["total_tokens"], 40 * 12)
        # 状态文件仍是合法 JSON
        sf = os.path.join(self.tmp, ".guard", "token_budget", "s1.json")
        with open(sf, encoding="utf-8") as f:
            json.load(f)


if __name__ == "__main__":
    unittest.main()
