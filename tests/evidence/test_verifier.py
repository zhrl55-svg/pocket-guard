"""guard.evidence.verifier 单元测试（临时目录造 git 仓库与非 git 目录）。"""
import os
import subprocess
import sys
import tempfile
import time
import unittest

from guard.evidence.verifier import snapshot_repo, verify_claim


def _init_git_repo(path: str) -> None:
    subprocess.run(["git", "init"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=path, check=True, capture_output=True)


def _git_commit_all(path: str, msg: str = "init") -> None:
    subprocess.run(["git", "add", "."], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=path, check=True, capture_output=True)


class TestVerifierGit(unittest.TestCase):
    def _write_unittest_case(self, tmp, body: str) -> list[str]:
        """在噪音目录 build/ 下写入真实 unittest 文件（不计入基线文件列表），返回白名单内命令。"""
        build_dir = os.path.join(tmp, "build")
        os.makedirs(build_dir, exist_ok=True)
        with open(os.path.join(build_dir, "ut_sample.py"), "w", encoding="utf-8") as f:
            f.write("import sys, unittest\n" + body)
        return [sys.executable, "-m", "unittest", "discover", "-s", "build", "-p", "ut_sample.py", "-t", "build"]

    def test_git_snapshot_and_real_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_git_repo(tmp)
            for name, content in [
                ("a.txt", "v1"),
                ("keep.txt", "same"),
                ("test_math.py", "assert 1 + 1 == 2\n"),
            ]:
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                    f.write(content)
            _git_commit_all(tmp)

            base = snapshot_repo(tmp)
            self.assertEqual(base["kind"], "git")
            self.assertTrue(base["head"])
            self.assertEqual(len(base["files"]), 3)

            # 改动 a.txt，新增 b.txt 与未跟踪目录文件，删除 test_math.py 与一个 keep.txt
            with open(os.path.join(tmp, "a.txt"), "w", encoding="utf-8") as f:
                f.write("v2-changed")
            with open(os.path.join(tmp, "b.txt"), "w", encoding="utf-8") as f:
                f.write("new untracked")
            os.remove(os.path.join(tmp, "test_math.py"))

            cmd = self._write_unittest_case(tmp, "class T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n")
            res = verify_claim(tmp, base, cmd)
            self.assertEqual(res["status"], "ok", res)
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["files_added"], ["b.txt"])
            self.assertEqual(res["files_modified"], ["a.txt"])
            self.assertEqual(res["files_deleted"], ["test_math.py"])
            self.assertTrue(res["deletions_suspicious"])  # 删了测试文件

    def test_failing_test_is_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = snapshot_repo(tmp)
            cmd = self._write_unittest_case(tmp, "class T(unittest.TestCase):\n    def test_fail(self):\n        sys.stderr.write('boom\\n')\n        self.fail('boom')\n")
            res = verify_claim(tmp, base, cmd)
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["exit_code"], 1)
            self.assertIn("FAILED", res["summary"])

    def test_no_command_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = snapshot_repo(tmp)
            with open(os.path.join(tmp, "model_says_done.txt"), "w", encoding="utf-8") as f:
                f.write("我做完了")  # 模型写了文件但没给验证命令
            res = verify_claim(tmp, base, None)
            self.assertEqual(res["status"], "unknown")
            self.assertIsNone(res["exit_code"])
            self.assertEqual(res["files_added"], ["model_says_done.txt"])
            self.assertFalse(res["deletions_suspicious"])

    def test_timeout_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = snapshot_repo(tmp)
            t0 = time.monotonic()
            cmd = self._write_unittest_case(tmp, "import time\nclass T(unittest.TestCase):\n    def test_sleep(self):\n        time.sleep(30)\n")
            res = verify_claim(tmp, base, cmd, timeout_s=1)
            elapsed = time.monotonic() - t0
            self.assertEqual(res["status"], "unknown")
            self.assertIsNone(res["exit_code"])
            self.assertLess(elapsed, 10)

    def test_missing_command_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = snapshot_repo(tmp)
            res = verify_claim(tmp, base, ["definitely-not-exist-cmd-9f8a7b6c"])
            self.assertEqual(res["status"], "unknown")
            self.assertIsNone(res["exit_code"])

    def test_three_deletions_suspicious_and_wipeout_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = ["f1.txt", "f2.txt", "f3.txt", "test_a.py"]
            for n in names:
                with open(os.path.join(tmp, n), "w", encoding="utf-8") as f:
                    f.write("x")
            base = snapshot_repo(tmp)
            for n in ["f1.txt", "f2.txt", "f3.txt"]:
                os.remove(os.path.join(tmp, n))
            # 用放在噪音目录 build/ 下的真实 unittest 用例执行（build/ 不计入基线快照文件列表）
            os.makedirs(os.path.join(tmp, "build"), exist_ok=True)
            with open(os.path.join(tmp, "build", "ut_ext.py"), "w", encoding="utf-8") as f:
                f.write("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n")
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "build", "-p", "ut_ext.py", "-t", "build"]
            res = verify_claim(tmp, base, cmd)
            self.assertEqual(res["status"], "ok", res)
            self.assertTrue(res["deletions_suspicious"])

            # 全删（wipeout）：基线文件 f1/f2/f3/test_a 全被删，测试在 build/ 下依然真实通过（exit 0），也必须判 failed
            os.remove(os.path.join(tmp, "test_a.py"))
            res2 = verify_claim(tmp, base, cmd)
            self.assertEqual(res2["status"], "failed", res2)

    def test_noise_dirs_ignored_and_non_git_fs(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".guard"))
            os.makedirs(os.path.join(tmp, "build"))
            os.makedirs(os.path.join(tmp, "__pycache__"))
            with open(os.path.join(tmp, "src.py"), "w", encoding="utf-8") as f:
                f.write("print(1)\n")
            with open(os.path.join(tmp, ".guard", "audit.jsonl"), "w", encoding="utf-8") as f:
                f.write("log1\n")
            with open(os.path.join(tmp, "build", "out.bin"), "w", encoding="utf-8") as f:
                f.write("bin")

            base = snapshot_repo(tmp)
            self.assertEqual(base["kind"], "fs")
            self.assertEqual(list(base["files"].keys()), ["src.py"])

            with open(os.path.join(tmp, ".guard", "audit.jsonl"), "a", encoding="utf-8") as f:
                f.write("log2\n")
            with open(os.path.join(tmp, "build", "out.bin"), "w", encoding="utf-8") as f:
                f.write("changed")

            # 不带 test_command → 噪音目录写入不应产生 files_modified/added
            res = verify_claim(tmp, base)
            self.assertEqual(res["files_added"], [])
            self.assertEqual(res["files_modified"], [])
            self.assertEqual(res["files_deleted"], [])
            self.assertEqual(res["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
