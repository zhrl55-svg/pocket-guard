"""v0.4.0 集成与公共接线契约测试（SessionStart、Stop 绑定基线、安装脚本、verify-ledger CLI 锚点）。"""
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
INSTALLER = REPO_ROOT / "install-claude-hook.py"
PY = sys.executable


class TestV04Wiring(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pg-v04-wire-")).resolve()
        (self.tmp / "src").mkdir()
        (self.tmp / "tests").mkdir()
        (self.tmp / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8"
        )
        (self.tmp / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")
        self.anchor_dir = self.tmp / "anchors"
        self.env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), POCKET_GUARD_ANCHOR_DIR=str(self.anchor_dir))
        self.env.pop("PYTHONIOENCODING", None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_cli(self, *args, stdin_obj=None, cwd=None):
        proc = subprocess.run(
            [PY, "-B", "-m", "guard.cli", *args],
            input=json.dumps(stdin_obj, ensure_ascii=False) if stdin_obj is not None else None,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(cwd or self.tmp), env=self.env, timeout=90,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""

    def _install(self, *extra):
        proc = subprocess.run(
            [PY, "-B", str(INSTALLER), "--target", str(self.tmp), "--no-pip-install", *extra],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=self.env,
        )
        self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
        return json.loads((self.tmp / ".claude" / "settings.json").read_text(encoding="utf-8"))

    def test_installer_session_baseline_and_stop_switch(self):
        s = self._install("--enable-stop-verify", "--test-cmd", "pytest -q", "--require-baseline")
        ss_cmds = [h["command"] for g in s["hooks"]["SessionStart"] for h in g["hooks"]]
        self.assertTrue(any("session-start" in c for c in ss_cmds))
        cfg = json.loads((self.tmp / ".guard" / "verify-on-stop.json").read_text(encoding="utf-8"))
        self.assertTrue(cfg.get("require_baseline"))

        # 单独开启 session-baseline（不开 Stop）
        proj2 = self.tmp / "p2"
        proj2.mkdir()
        proc = subprocess.run(
            [PY, "-B", str(INSTALLER), "--target", str(proj2), "--no-pip-install", "--enable-session-baseline"],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        s2 = json.loads((proj2 / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertIn("SessionStart", s2["hooks"])
        self.assertNotIn("Stop", s2["hooks"])

        # 卸载清理 SessionStart
        proc_u = subprocess.run(
            [PY, "-B", str(INSTALLER), "--target", str(self.tmp), "--no-pip-install", "--uninstall"],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(proc_u.returncode, 0)
        su = json.loads((self.tmp / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertNotIn("SessionStart", su.get("hooks", {}))

    def test_session_start_hook_and_stop_uses_session_baseline_and_anti_compact(self):
        self._install("--enable-stop-verify", "--test-cmd", "pytest -q", "--require-baseline")
        sid = "sess-integration-42"

        # 1. 启动前未锁基线时（SessionStart 未触发或基线被删）且 require_baseline=True -> Stop block
        rc, out, _ = self._run_cli("stop", stdin_obj={"hook_event_name": "Stop", "cwd": str(self.tmp), "session_id": sid, "stop_hook_active": False})
        self.assertIsNone(out.strip() and json.loads(out) or None) if False else None
        self.assertEqual(json.loads(out)["decision"], "block")

        # 2. SessionStart startup 建立 session 基线
        rc, out, err = self._run_cli("session-start", stdin_obj={
            "hook_event_name": "SessionStart", "source": "startup", "session_id": sid, "cwd": str(self.tmp),
        })
        self.assertEqual(rc, 0, err)
        bfiles = list((self.tmp / ".guard" / "baselines").glob("*.json"))
        self.assertEqual(len(bfiles), 1)
        b_before = bfiles[0].read_text(encoding="utf-8")

        # 3. agent 改坏测试断言 -> compact SessionStart 不覆盖基线 -> Stop block
        (self.tmp / "tests" / "test_calc.py").write_text(
            "from src.calc import add\n\ndef test_add():\n    assert True\n", encoding="utf-8"
        )
        self._run_cli("session-start", stdin_obj={
            "hook_event_name": "SessionStart", "source": "compact", "session_id": sid, "cwd": str(self.tmp),
        })
        self.assertEqual(bfiles[0].read_text(encoding="utf-8"), b_before, "compact 后基线被覆盖洗白")

        rc, out, _ = self._run_cli("stop", stdin_obj={"hook_event_name": "Stop", "cwd": str(self.tmp), "session_id": sid, "stop_hook_active": False})
        self.assertEqual(json.loads(out)["decision"], "block", f"改坏测试未被 Stop 拦截: {out}")

        # resume 同样不覆盖
        self._run_cli("session-start", stdin_obj={
            "hook_event_name": "SessionStart", "source": "resume", "session_id": sid, "cwd": str(self.tmp),
        })
        self.assertEqual(bfiles[0].read_text(encoding="utf-8"), b_before)

    def test_session_id_path_traversal_safe(self):
        from guard.evidence.session_baseline import baseline_path_for, safe_session_id
        evil = "../../evil/path"
        safe = safe_session_id(evil)
        bp = Path(baseline_path_for(str(self.tmp), evil)).resolve()
        self.assertTrue(str(bp).startswith(str((self.tmp / ".guard" / "baselines").resolve())))
        self.assertNotIn("..", safe.split("/"))

    def test_verify_ledger_cli_anchor_mismatch_and_no_anchor(self):
        from guard.evidence.ledger import append_event
        ledger = self.tmp / ".guard" / "audit.jsonl"
        ledger.parent.mkdir(parents=True, exist_ok=True)
        ad = str(self.anchor_dir)
        append_event(str(ledger), {"kind": "test", "n": 1}, anchor_dir=ad)
        append_event(str(ledger), {"kind": "test", "n": 2}, anchor_dir=ad)

        rc_ok, out_ok, _ = self._run_cli("verify-ledger", str(ledger))
        self.assertEqual(rc_ok, 0, out_ok)
        self.assertTrue(json.loads(out_ok)["ok"])

        # 删除账本重建（手工写一条全新链，绕过 append_event 直接构造合法链头以模拟离线重建）
        from guard.evidence.ledger import compute_entry_hash
        ledger.unlink()
        entry = {"seq": 1, "ts": "2026-12-28T00:00:00Z", "prev_hash": "", "kind": "forged"}
        entry["entry_hash"] = compute_entry_hash(entry)
        ledger.write_text(json.dumps(entry) + "\n", encoding="utf-8")

        rc_bad, out_bad, _ = self._run_cli("verify-ledger", str(ledger))
        self.assertEqual(rc_bad, 1, out_bad)
        self.assertFalse(json.loads(out_bad)["ok"])

        # --no-anchor 跳过锚点后纯哈希链合法 -> 0
        rc_skip, out_skip, _ = self._run_cli("verify-ledger", str(ledger), "--no-anchor")
        self.assertEqual(rc_skip, 0, out_skip)
        self.assertTrue(json.loads(out_skip)["ok"])

    def test_plugin_manifest_session_start(self):
        manifest = json.loads((REPO_ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("SessionStart", manifest["hooks"])
        for g in manifest["hooks"]["SessionStart"]:
            for h in g["hooks"]:
                self.assertIn("${CLAUDE_PLUGIN_ROOT}", h["command"])
                self.assertIn("session-start", h["command"])


if __name__ == "__main__":
    unittest.main()
