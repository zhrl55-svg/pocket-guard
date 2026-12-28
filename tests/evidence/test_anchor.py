"""账本外部链头锚点（anchor.py / ledger.py）单元测试。

所有用例使用独立临时锚点目录（POCKET_GUARD_ANCHOR_DIR），绝不污染真实 home。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from guard.evidence.anchor import anchor_path_for, read_anchor
from guard.evidence.ledger import append_event, verify_ledger

REPO_ROOT = Path(__file__).resolve().parents[2]


class AnchorTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.anchor_dir = os.path.join(self.tmp, "anchors")
        self._old_env = {
            k: os.environ.get(k)
            for k in ("POCKET_GUARD_ANCHOR_DIR", "POCKET_GUARD_DISABLE_ANCHOR")
        }

        def _restore():
            for k, v in self._old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.addCleanup(_restore)
        os.environ["POCKET_GUARD_ANCHOR_DIR"] = self.anchor_dir
        os.environ.pop("POCKET_GUARD_DISABLE_ANCHOR", None)


class TestAnchorPath(AnchorTestBase):
    def test_priority_and_filename_format(self):
        ledger = os.path.join(self.tmp, "proj", ".guard", "audit.jsonl")
        explicit_dir = os.path.join(self.tmp, "explicit_anchors")
        p_explicit = anchor_path_for(ledger, explicit_dir)
        self.assertEqual(os.path.dirname(p_explicit), os.path.abspath(explicit_dir))

        p_env = anchor_path_for(ledger)
        self.assertEqual(os.path.dirname(p_env), os.path.abspath(self.anchor_dir))

        fname = os.path.basename(p_explicit)
        self.assertTrue(fname.endswith(".json"))
        stem = fname[:-5]
        self.assertEqual(len(stem), 32)
        int(stem, 16)  # 必须是合法 hex

        # 路径规范化：Windows 下大小写不敏感（正/反斜杠/大写等价）；
        # POSIX 文件系统大小写敏感（不同大小写属于不同账本，锚点也应隔离，防不同项目串锚）。
        if os.name == "nt":
            alt_sep = ledger.replace("/", "\\")
            self.assertEqual(
                anchor_path_for(ledger, explicit_dir),
                anchor_path_for(alt_sep, explicit_dir),
            )
            self.assertEqual(
                anchor_path_for(ledger, explicit_dir),
                anchor_path_for(ledger.upper(), explicit_dir),
            )
        else:
            self.assertNotEqual(
                anchor_path_for(ledger, explicit_dir),
                anchor_path_for(ledger.upper(), explicit_dir),
            )

    def test_default_home_dir_when_no_param_or_env(self):
        os.environ.pop("POCKET_GUARD_ANCHOR_DIR", None)
        p = anchor_path_for(os.path.join(self.tmp, "x.jsonl"))
        expected_dir = os.path.abspath(os.path.join(os.path.expanduser("~"), ".pocket-guard", "anchors"))
        self.assertEqual(os.path.dirname(p), expected_dir)


class TestAnchorLedger(AnchorTestBase):
    def test_append_writes_anchor_and_verify_ok(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        r1 = append_event(ledger, {"kind": "a"})
        r2 = append_event(ledger, {"kind": "b"})
        anchor, err = read_anchor(ledger)
        self.assertIsNone(err)
        self.assertIsNotNone(anchor)
        self.assertEqual(anchor["version"], 1)
        self.assertEqual(anchor["seq"], 2)
        self.assertEqual(anchor["entry_hash"], r2["entry_hash"])
        self.assertIn("updated_at", anchor)
        self.assertIsInstance(anchor["ts_epoch"], float)

        v = verify_ledger(ledger)
        self.assertTrue(v["ok"], v)
        self.assertTrue(v["anchor_ok"])
        self.assertEqual(v["count"], 2)
        self.assertNotEqual(r1["entry_hash"], r2["entry_hash"])

    def test_delete_ledger_and_recreate_rejected_and_verify_false(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        for i in range(3):
            append_event(ledger, {"i": i})
        old_anchor, _ = read_anchor(ledger)

        os.remove(ledger)
        # 账本被删：verify 文件不存在判 False
        self.assertFalse(verify_ledger(ledger)["ok"])

        # 尝试重建 seq=1 账本 → append_event 抛 RuntimeError 拒绝洗白
        with self.assertRaises(RuntimeError):
            append_event(ledger, {"evil": "rebuilt"})

        # 攻击者手工写一条合法哈希链 seq=1 的新账本 → verify_ledger 因链头与锚点不符判 False
        fake_rec = {"seq": 1, "ts": "2026-01-01T00:00:00Z", "prev_hash": "", "kind": "fake"}
        from guard.evidence.ledger import compute_entry_hash
        fake_rec["entry_hash"] = compute_entry_hash(fake_rec)
        Path(ledger).write_text(json.dumps(fake_rec) + "\n", encoding="utf-8")
        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertFalse(v["anchor_ok"])
        self.assertIn("anchor_mismatch", v["reason"])
        # 锚点未被覆盖
        anchor_now, _ = read_anchor(ledger)
        self.assertEqual(anchor_now["entry_hash"], old_anchor["entry_hash"])

    def test_truncate_empty_ledger_fails_verify_and_append(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        append_event(ledger, {"i": 1})
        append_event(ledger, {"i": 2})
        open(ledger, "w", encoding="utf-8").close()  # 清空为 0 字节

        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertFalse(v["anchor_ok"])
        self.assertIn("清空", v["reason"])

        with self.assertRaises(RuntimeError):
            append_event(ledger, {"i": 3})

    def test_tail_truncation_detected_as_anchor_mismatch(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        for i in range(5):
            append_event(ledger, {"i": i})
        lines = Path(ledger).read_text(encoding="utf-8").splitlines()
        # 只保留前 3 条（完整合法子链，单靠链内哈希发现不了尾部被裁）
        Path(ledger).write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertFalse(v["anchor_ok"])
        self.assertIn("anchor_mismatch", v["reason"])

        # 也拒绝在截断账本上续写
        with self.assertRaises(RuntimeError):
            append_event(ledger, {"i": 99})

    def test_missing_anchor_on_nonempty_ledger_fails_verify(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        append_event(ledger, {"i": 1})
        os.remove(anchor_path_for(ledger))
        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertFalse(v["anchor_ok"])
        self.assertIn("anchor_missing", v["reason"])
        # check_anchor=False 跳过
        v2 = verify_ledger(ledger, check_anchor=False)
        self.assertTrue(v2["ok"])
        self.assertIsNone(v2["anchor_ok"])

    def test_preexisting_ledger_without_anchor_upgrades_on_append(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        append_event(ledger, {"i": 1})
        append_event(ledger, {"i": 2})
        os.remove(anchor_path_for(ledger))  # 模拟升级前的存量账本
        append_event(ledger, {"i": 3})
        anchor, err = read_anchor(ledger)
        self.assertIsNone(err)
        self.assertEqual(anchor["seq"], 3)
        self.assertTrue(verify_ledger(ledger)["ok"])

    def test_crash_window_anchor_behind_ledger_recovers(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        append_event(ledger, {"i": 1})
        r2 = append_event(ledger, {"i": 2})
        a1_hash = verify_ledger(ledger) and json.loads(Path(ledger).read_text(encoding="utf-8").splitlines()[0])["entry_hash"]

        from guard.evidence.anchor import write_anchor
        # 模拟崩溃：锚点停留在 seq=1，但账本已写到 seq=2
        write_anchor(ledger, 1, a1_hash)
        v = verify_ledger(ledger)
        self.assertTrue(v["ok"], v)
        self.assertTrue(v["anchor_ok"])

        # 续写允许追平锚点
        r3 = append_event(ledger, {"i": 3})
        self.assertEqual(r3["seq"], 3)
        anchor, _ = read_anchor(ledger)
        self.assertEqual(anchor["seq"], 3)
        self.assertEqual(anchor["entry_hash"], r3["entry_hash"])
        self.assertNotEqual(a1_hash, r2["entry_hash"])

    def test_tamper_middle_line_still_reports_chain_error(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        for i in range(4):
            append_event(ledger, {"i": i})
        lines = Path(ledger).read_text(encoding="utf-8").splitlines()
        del lines[1]
        Path(ledger).write_text("\n".join(lines) + "\n", encoding="utf-8")
        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertEqual(v["first_bad_seq"], 2)
        self.assertIsNone(v["anchor_ok"])

    def test_corrupt_anchor_fail_closed(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        append_event(ledger, {"i": 1})
        ap = anchor_path_for(ledger)
        Path(ap).write_text("{ broken", encoding="utf-8")
        v = verify_ledger(ledger)
        self.assertFalse(v["ok"])
        self.assertFalse(v["anchor_ok"])
        self.assertIn("anchor_corrupt", v["reason"])
        with self.assertRaises(RuntimeError):
            append_event(ledger, {"i": 2})

    def test_disable_anchor_env_skips_anchor(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        os.environ["POCKET_GUARD_DISABLE_ANCHOR"] = "1"
        append_event(ledger, {"i": 1})
        self.assertFalse(os.path.exists(anchor_path_for(ledger)))
        v = verify_ledger(ledger)
        self.assertTrue(v["ok"])
        self.assertIsNone(v["anchor_ok"])

    def test_explicit_anchor_dir_param_overrides_env(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        custom_dir = os.path.join(self.tmp, "custom_anchor_dir")
        append_event(ledger, {"i": 1}, anchor_dir=custom_dir)
        self.assertTrue(os.path.isfile(anchor_path_for(ledger, custom_dir)))
        # 默认 env 目录下没有该锚点
        self.assertFalse(os.path.exists(anchor_path_for(ledger)))
        self.assertTrue(verify_ledger(ledger, anchor_dir=custom_dir)["ok"])

    def test_multiprocess_concurrent_with_anchor(self):
        ledger = os.path.join(self.tmp, "proj", "audit.jsonl")
        code = (
            "import sys\n"
            "from guard.evidence.ledger import append_event\n"
            "for j in range(6):\n"
            "    append_event(sys.argv[1], {'proc': sys.argv[2], 'j': j})\n"
        )
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
        procs = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", code, ledger, str(p)],
                cwd=str(REPO_ROOT), env=env,
            )
            for p in range(3)
        ]
        for p in procs:
            self.assertEqual(p.wait(timeout=60), 0)
        v = verify_ledger(ledger)
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["count"], 18)
        anchor, _ = read_anchor(ledger)
        self.assertEqual(anchor["seq"], 18)


if __name__ == "__main__":
    unittest.main()
