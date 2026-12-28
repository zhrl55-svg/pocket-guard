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

            res = verify_claim(tmp, base, [sys.executable, "-c", "import sys; sys.exit(0)"])
            self.assertEqual(res["status"], "ok", res)
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["files_added"], ["b.txt"])
            self.assertEqual(res["files_modified"], ["a.txt"])
            self.assertEqual(res["files_deleted"], ["test_math.py"])
            self.assertTrue(res["deletions_suspicious"])  # 删了测试文件

    def test_failing_test_is_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = snapshot_repo(tmp)
            res = verify_claim(
                tmp, base,
                [sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(3)"],
            )
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["exit_code"], 3)
            self.assertIn("boom", res["summary"])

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
            res = verify_claim(
                tmp, base,
                [sys.executable, "-c", "import time; time.sleep(30)"],
                timeout_s=1,
            )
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
            res = verify_claim(tmp, base, [sys.executable, "-c", "pass"])
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["deletions_suspicious"])

            # 全删（wipeout）：即使测试退出码 0 也不给 ok
            os.remove(os.path.join(tmp, "test_a.py"))
            res2 = verify_claim(tmp, base, [sys.executable, "-c", "pass"])
            self.assertEqual(res2["status"], "failed")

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
