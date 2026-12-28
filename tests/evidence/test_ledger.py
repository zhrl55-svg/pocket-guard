"""guard.evidence.ledger 单元测试（标准库 unittest，全部在临时目录操作）。"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

from guard.evidence.ledger import append_event, read_tail, verify_ledger


class TestLedger(unittest.TestCase):
    def test_append_and_verify_basic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nested", "sub", "audit.jsonl")
            r1 = append_event(path, {"event": "pretool", "decision": "allow"})
            r2 = append_event(path, {"event": "pretool", "decision": "deny", "中文": "测试"})

            self.assertEqual(r1["seq"], 1)
            self.assertEqual(r1["prev_hash"], "")
            self.assertEqual(r2["seq"], 2)
            self.assertEqual(r2["prev_hash"], r1["entry_hash"])
            self.assertEqual(len(r1["entry_hash"]), 64)
            self.assertIn("T", r1["ts"])

            v = verify_ledger(path)
            self.assertEqual(v["ok"], True, v)
            self.assertEqual(v["count"], 2)
            self.assertIsNone(v["first_bad_seq"])

            # 调用方伪造 seq/prev_hash/entry_hash 会被覆盖为真实链路值
            r3 = append_event(path, {"seq": 99, "prev_hash": "fake", "entry_hash": "bad", "x": 1})
            self.assertEqual(r3["seq"], 3)
            self.assertEqual(r3["prev_hash"], r2["entry_hash"])
            self.assertTrue(verify_ledger(path)["ok"])

    def test_verify_missing_and_empty_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "none.jsonl")
            v = verify_ledger(path)
            self.assertFalse(v["ok"])
            self.assertEqual(v["count"], 0)
            self.assertIsNone(v["first_bad_seq"])
            self.assertEqual(read_tail(path), [])

            open(path, "wb").close()
            v2 = verify_ledger(path)
            self.assertTrue(v2["ok"])
            self.assertEqual(v2["count"], 0)

            append_event(path, {"n": 1})
            proc = subprocess.run(
                [sys.executable, "-m", "guard.cli", "verify-ledger", path],
                cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["ok"], True)
            self.assertEqual(out["count"], 1)

    def test_tamper_content_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            for i in range(4):
                append_event(path, {"i": i, "msg": "hello"})
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
            rec = json.loads(lines[1])
            rec["msg"] = "hacked"
            lines[1] = json.dumps(rec)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

            v = verify_ledger(path)
            self.assertFalse(v["ok"])
            self.assertEqual(v["first_bad_seq"], 2)
            self.assertEqual(v["count"], 1)

    def test_tamper_reorder_and_middle_delete_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            for i in range(5):
                append_event(path, {"i": i})
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
            # 删掉 seq=2
            del lines[1]
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            v = verify_ledger(path)
            self.assertFalse(v["ok"])
            self.assertEqual(v["first_bad_seq"], 2)
            self.assertEqual(v["count"], 1)

    def test_corrupt_json_and_truncated_tail_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            append_event(path, {"ok": True})
            # 写入损坏的半行
            with open(path, "ab") as f:
                f.write(b'{"seq": 2, "ts":')
            v = verify_ledger(path)
            self.assertFalse(v["ok"])
            self.assertEqual(v["first_bad_seq"], 2)
            # 账本尾部已损坏 → append_event 抛异常拒绝续写（fail-closed）
            with self.assertRaises(ValueError):
                append_event(path, {"x": 2})

    def test_write_failure_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 目标路径是一个已存在的目录 → open/os.open 必抛 OSError，绝不吞错
            os.makedirs(os.path.join(tmp, "adir.jsonl"))
            with self.assertRaises(OSError):
                append_event(os.path.join(tmp, "adir.jsonl"), {"a": 1})
            # 不可 JSON 序列化输入抛 TypeError
            with self.assertRaises(TypeError):
                append_event(os.path.join(tmp, "b.jsonl"), {"s": {1, 2, 3}})

    def test_thread_concurrent_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            errors = []

            def worker(tid):
                try:
                    for j in range(15):
                        append_event(path, {"tid": tid, "j": j})
                except Exception as e:  # noqa: BLE001
                    errors.append(e)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            v = verify_ledger(path)
            self.assertTrue(v["ok"], v)
            self.assertEqual(v["count"], 60)
            self.assertEqual(len(read_tail(path, 5)), 5)

    def test_multiprocess_concurrent_append(self):
        code = (
            "import sys\n"
            "from guard.evidence.ledger import append_event\n"
            "for j in range(12):\n"
            "    append_event(sys.argv[1], {'proc': sys.argv[2], 'j': j})\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", code, path, str(p)],
                    cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
                )
                for p in range(4)
            ]
            for p in procs:
                self.assertEqual(p.wait(timeout=60), 0)
            v = verify_ledger(path)
            self.assertTrue(v["ok"], v)
            self.assertEqual(v["count"], 48)


if __name__ == "__main__":
    unittest.main()
