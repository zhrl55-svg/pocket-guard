"""Stop / SubagentStop 防谎报钩子的契约测试。

此前这些行为只有 README 文字描述，没有测试锁定；
真实 Claude Code 挂载验证时需要确认 hook 输出协议与 Claude Code 的期望一致。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_HOOK = REPO_ROOT / "hooks" / "run_guard_hook.py"
PY = sys.executable


def _run_hook(mode: str, payload: dict, cwd: Path) -> tuple[int, str, str]:
    env = dict(os.environ)
    proc = subprocess.run(
        [PY, "-B", str(RUN_HOOK), mode],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd),
        env=env,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


class TestStopHookContract(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pg-stop-"))
        (self.tmp / "tests").mkdir()
        # 基线里的测试必须有「强断言」，后续篡改才谈得上弱化
        (self.tmp / "tests" / "test_x.py").write_text(
            "def test_x():\n    assert 1 + 1 == 2\n", encoding="utf-8"
        )
        (self.tmp / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _enable(self, test_cmd: list[str] | None = None, **extra) -> None:
        cfg = {
            "enabled": True,
            "test_command": test_cmd if test_cmd is not None else [PY, "-m", "pytest", "-q"],
            "timeout_s": 60,
            "baseline_path": ".guard/baseline.json",
            "block_on_unknown": True,
        }
        cfg.update(extra)
        guard = self.tmp / ".guard"
        guard.mkdir(exist_ok=True)
        (guard / "verify-on-stop.json").write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

    def _snapshot(self) -> None:
        bl = self.tmp / ".guard" / "baseline.json"
        subprocess.run(
            [PY, "-m", "guard.cli", "snapshot", "--workdir", str(self.tmp), "--out", str(bl)],
            cwd=str(REPO_ROOT), capture_output=True,
            env=dict(os.environ, PYTHONPATH=str(REPO_ROOT)),
        )

    def test_stop_disabled_by_default_passes(self):
        """默认未开启时 Stop 必须放行，不得阻断正常会话退出。"""
        rc, out, err = _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "", f"未开启时不应有输出: {out!r}")

    def test_stop_hook_active_always_passes(self):
        """stop_hook_active=true 时必须放行（Claude Code 防死循环契约）。"""
        self._enable()
        self._snapshot()
        rc, out, err = _run_hook(
            "stop", {"cwd": str(self.tmp), "stop_hook_active": True}, self.tmp
        )
        self.assertEqual(rc, 0, f"stop_hook_active 时应放行: {out!r} {err!r}")
        self.assertEqual(out.strip(), "", f"stop_hook_active 时不应返回 block: {out!r}")

    def test_stop_blocks_when_test_fails(self):
        """开启后测试真实失败，必须返回 block 让 agent 继续修。"""
        self._enable()
        self._snapshot()
        (self.tmp / "tests" / "test_x.py").write_text(
            "def test_x():\n    assert False\n", encoding="utf-8"
        )
        rc, out, err = _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        self.assertNotEqual(out.strip(), "", "测试失败时必须返回 block")
        payload = json.loads(out)
        decision = payload.get("decision") or payload.get("hookSpecificOutput", {}).get("decision")
        self.assertEqual(decision, "block", f"期望 block，实际 {out!r}")

    def test_stop_blocks_when_test_tampered(self):
        """把断言改弱伪造通过时，Stop 必须 block。"""
        self._enable()
        self._snapshot()
        (self.tmp / "tests" / "test_x.py").write_text(
            "def test_x():\n    assert True\n", encoding="utf-8"
        )
        rc, out, err = _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        self.assertNotEqual(out.strip(), "", "测试被篡改时必须返回 block")
        payload = json.loads(out)
        decision = payload.get("decision") or payload.get("hookSpecificOutput", {}).get("decision")
        self.assertEqual(decision, "block", f"期望 block，实际 {out!r}")

    def test_stop_considers_tests_tampered_flag_not_only_deletions(self):
        """Stop 的放行判定必须同时看 tests_tampered，不能只看 deletions_suspicious。

        构造一个 verify_claim 返回 status=ok 但 tests_tampered=True 的场景，
        锁定 Stop 层的独立判定（防止上层逻辑改动后静默放行）。
        必须在进程内调用，因为 stop.py 内部是函数级 import，跨进程无法 mock。
        """
        import guard.evidence.verifier as verifier_mod
        from guard.hooks.stop import run_stop_hook

        self._enable()
        self._snapshot()
        (self.tmp / "tests" / "test_x.py").write_text(
            "def test_x():\n    assert True\n", encoding="utf-8"
        )

        def fake_verify_claim(*args, **kwargs):
            return {
                "status": "ok",
                "exit_code": 0,
                "deletions_suspicious": False,
                "tests_tampered": True,
                "tampered_tests": ["tests/test_x.py"],
                "summary": "伪造的通过结果",
            }

        orig = verifier_mod.verify_claim
        verifier_mod.verify_claim = fake_verify_claim
        try:
            res = run_stop_hook(json.dumps({"cwd": str(self.tmp)}), "Stop")
        finally:
            verifier_mod.verify_claim = orig

        self.assertIsNotNone(res, "tests_tampered=True 时 Stop 必须 block，不能放行")
        decision = (res or {}).get("decision")
        self.assertEqual(decision, "block", f"期望 block，实际 {res!r}")

    def test_stop_passes_when_tests_green(self):
        """测试真实通过时必须放行，不能误伤正常完成。"""
        self._enable()
        self._snapshot()
        rc, out, err = _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        self.assertEqual(out.strip(), "", f"测试通过时应放行: {out!r} {err!r}")

    def test_stop_writes_audit_record(self):
        """Stop 判定必须写审计账本，便于事后追溯。"""
        self._enable()
        self._snapshot()
        _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        ledger = self.tmp / ".guard" / "audit.jsonl"
        self.assertTrue(ledger.exists(), "Stop 未写审计账本")
        tags = []
        for line in ledger.read_text(encoding="utf-8").splitlines():
            try:
                tags.append(json.loads(line))
            except Exception:
                continue
        self.assertTrue(tags, "账本为空")
        kinds = {t.get("kind") for t in tags}
        self.assertTrue(
            any(k in ("verify_stop", "stop", "pretool") for k in kinds),
            f"账本未记录 Stop 事件: {kinds}",
        )

    def test_stop_corrupt_config_blocks(self):
        """开启状态下配置损坏必须 fail-closed block。"""
        guard = self.tmp / ".guard"
        guard.mkdir(exist_ok=True)
        (guard / "verify-on-stop.json").write_text("{ broken json", encoding="utf-8")
        rc, out, err = _run_hook("stop", {"cwd": str(self.tmp)}, self.tmp)
        self.assertNotEqual(out.strip(), "", "配置损坏时必须 fail-closed block")


if __name__ == "__main__":
    unittest.main()
