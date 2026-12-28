"""SessionStart 锁基线（session_baseline.py）单元测试。"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from guard.evidence.ledger import verify_ledger
from guard.evidence.session_baseline import (
    baseline_path_for,
    lock_session_baseline,
    resolve_stop_baseline,
    safe_session_id,
)


class SessionBaselineTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.workdir = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(self.workdir, "tests"), exist_ok=True)
        Path(self.workdir, "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        Path(self.workdir, "tests", "test_app.py").write_text(
            "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8"
        )
        self.anchor_dir = os.path.join(self.tmp, "anchors")
        self._old_anchor_dir = os.environ.get("POCKET_GUARD_ANCHOR_DIR")
        os.environ["POCKET_GUARD_ANCHOR_DIR"] = self.anchor_dir

        def _restore():
            if self._old_anchor_dir is None:
                os.environ.pop("POCKET_GUARD_ANCHOR_DIR", None)
            else:
                os.environ["POCKET_GUARD_ANCHOR_DIR"] = self._old_anchor_dir

        self.addCleanup(_restore)


class TestSafeSessionId(SessionBaselineTestBase):
    def test_uuid_and_regular_ids_unchanged(self):
        for s in (
            "550e8400-e29b-41d4-a716-446655440000",
            "session_123.test-abc",
            "abc",
        ):
            self.assertEqual(safe_session_id(s), s)

    def test_invalid_ids_raise_value_error(self):
        for bad in ("", "   ", ".", "..", None, 123):
            with self.assertRaises(ValueError, msg=repr(bad)):
                safe_session_id(bad)

    def test_traversal_and_special_chars_sanitized(self):
        for bad in ("../../evil", "..\\..\\evil", "a/b\\c", "a b;c$(x)", "会话-甲"):
            s = safe_session_id(bad)
            self.assertTrue(s)
            self.assertNotIn("/", s)
            self.assertNotIn("\\", s)
            self.assertNotIn("..", s)
            self.assertLessEqual(len(s), 128)
            # 原始非白名单字符替换后带哈希后缀
            self.assertRegex(s, r"_[0-9a-f]{12}$")

    def test_collision_resistance_and_length_cap(self):
        self.assertNotEqual(safe_session_id("a/b"), safe_session_id("a_b"))
        self.assertEqual(safe_session_id("a/b"), safe_session_id("a/b"))
        long_id = "x" * 300
        s = safe_session_id(long_id)
        self.assertEqual(len(s), 128)
        self.assertTrue(s.endswith(hashlib.sha256(long_id.encode("utf-8")).hexdigest()[:12]))

    def test_baseline_path_inside_baselines_dir(self):
        base_dir = os.path.realpath(os.path.join(self.workdir, ".guard", "baselines"))
        p = os.path.realpath(baseline_path_for(self.workdir, "../../outside"))
        self.assertEqual(os.path.dirname(p), base_dir)
        p2 = baseline_path_for(self.workdir, "sess-1")
        self.assertEqual(p2, os.path.join(base_dir, "sess-1.json"))


class TestLockSessionBaseline(SessionBaselineTestBase):
    def _read_baseline_file(self, session_id="s-1"):
        with open(baseline_path_for(self.workdir, session_id), encoding="utf-8") as f:
            return json.load(f)

    def _audit_events(self):
        p = Path(self.workdir, ".guard", "audit.jsonl")
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def test_startup_creates_valid_baseline_with_matching_hash(self):
        r = lock_session_baseline(self.workdir, "sess-start")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["action"], "created")
        self.assertIsNone(r["audit_error"])
        data = self._read_baseline_file("sess-start")
        self.assertIn(data["kind"], ("git", "fs"))
        self.assertIsInstance(data["files"], dict)
        expected_hash = hashlib.sha256(json.dumps(data["files"], sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(r["baseline_hash"], expected_hash)
        self.assertEqual(data["baseline_hash"], expected_hash)
        self.assertEqual(data["session_id"], "sess-start")
        self.assertEqual(data["locked_source"], "startup")

        events = self._audit_events()
        self.assertTrue(events)
        last = events[-1]
        self.assertEqual(last["kind"], "session_baseline")
        self.assertEqual(last["action"], "created")
        self.assertEqual(last["decision"], "allow")
        self.assertTrue(verify_ledger(str(Path(self.workdir, ".guard", "audit.jsonl")))["ok"])

    def test_same_session_never_overwritten_on_startup_or_clear(self):
        lock_session_baseline(self.workdir, "sess-x", source="startup")
        before = self._read_baseline_file("sess-x")

        # 模拟 agent 把工作区改脏后再触发 clear / startup（仍用同一个 session_id）
        Path(self.workdir, "app.py").write_text("def add(a, b):\n    return 0\n", encoding="utf-8")
        for src in ("startup", "clear", "resume", "compact"):
            r = lock_session_baseline(self.workdir, "sess-x", source=src)
            self.assertTrue(r["ok"])
            self.assertEqual(r["action"], "kept_existing")
        after = self._read_baseline_file("sess-x")
        self.assertEqual(before["files"], after["files"])
        self.assertEqual(before["baseline_hash"], after["baseline_hash"])

    def test_resume_compact_without_baseline_rejected_and_audited(self):
        for src in ("RESUME", "compact"):
            r = lock_session_baseline(self.workdir, f"sess-{src}", source=src)
            self.assertFalse(r["ok"])
            self.assertEqual(r["action"], "rejected")
            self.assertIn("reason", r)
            self.assertFalse(os.path.exists(r["path"]))

        events = self._audit_events()
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e["decision"] == "deny" and e["action"] == "rejected" for e in events))
        self.assertTrue(all(e["source"] in ("resume", "compact") for e in events))

    def test_corrupt_existing_baseline_not_overwritten(self):
        path = baseline_path_for(self.workdir, "sess-bad")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text("{not json", encoding="utf-8")
        for src in ("startup", "clear", "resume", "compact"):
            r = lock_session_baseline(self.workdir, "sess-bad", source=src)
            self.assertFalse(r["ok"])
            self.assertEqual(r["action"], "rejected")
        self.assertEqual(Path(path).read_text(encoding="utf-8"), "{not json")

    def test_audit_failure_does_not_lose_baseline_result(self):
        # ledger_path 指向一个已存在的目录 → append_event 必失败
        bad_ledger = os.path.join(self.tmp, "ledger_dir")
        os.makedirs(bad_ledger)
        r = lock_session_baseline(self.workdir, "sess-audit-fail", ledger_path=bad_ledger)
        self.assertTrue(r["ok"])
        self.assertEqual(r["action"], "created")
        self.assertIsNotNone(r["audit_error"])
        self.assertTrue(os.path.isfile(r["path"]))

    def test_explicit_ledger_path_used_for_audit(self):
        custom_ledger = os.path.join(self.tmp, "custom_audit.jsonl")
        lock_session_baseline(self.workdir, "sess-cl", ledger_path=custom_ledger)
        self.assertTrue(os.path.isfile(custom_ledger))
        self.assertFalse(os.path.exists(os.path.join(self.workdir, ".guard", "audit.jsonl")))


class TestResolveStopBaseline(SessionBaselineTestBase):
    def test_priority_explicit_then_session_then_global_then_none(self):
        # 全都没有
        p, reason = resolve_stop_baseline(self.workdir, "s1", None, False)
        self.assertIsNone(p)
        self.assertTrue(reason)
        p_req, reason_req = resolve_stop_baseline(self.workdir, "s1", None, True)
        self.assertIsNone(p_req)
        self.assertIn("require_baseline", reason_req)

        # 全局默认
        default_bl = Path(self.workdir, ".guard", "baseline.json")
        default_bl.parent.mkdir(exist_ok=True)
        default_bl.write_text("{}", encoding="utf-8")
        p, _ = resolve_stop_baseline(self.workdir, "s1", ".guard/baseline.json", False)
        self.assertEqual(os.path.normcase(p), os.path.normcase(str(default_bl)))

        # 会话基线优先于全局
        r = lock_session_baseline(self.workdir, "s1")
        p2, _ = resolve_stop_baseline(self.workdir, "s1", None, False)
        self.assertEqual(os.path.normcase(p2), os.path.normcase(r["path"]))

        # 非默认显式基线优先于会话
        custom_bl = Path(self.workdir, "custom_bl.json")
        custom_bl.write_text("{}", encoding="utf-8")
        p3, _ = resolve_stop_baseline(self.workdir, "s1", "custom_bl.json", False)
        self.assertEqual(os.path.normcase(p3), os.path.normcase(str(custom_bl)))

        # 显式指定的非默认路径不存在 → 回退到会话基线
        p4, _ = resolve_stop_baseline(self.workdir, "s1", "nonexistent_custom.json", False)
        self.assertEqual(os.path.normcase(p4), os.path.normcase(r["path"]))

    def test_invalid_session_id_does_not_crash_resolve(self):
        default_bl = Path(self.workdir, ".guard", "baseline.json")
        default_bl.parent.mkdir(exist_ok=True)
        default_bl.write_text("{}", encoding="utf-8")
        p, _ = resolve_stop_baseline(self.workdir, "../..", None, True)
        self.assertEqual(os.path.normcase(p), os.path.normcase(str(default_bl)))


if __name__ == "__main__":
    unittest.main()
