"""Pocket Guard 红队测试套件（标准库 unittest）。

原则：
1. 只测 GUARD_SPEC.md 规定的公开契约，不看实现者报告。
2. 模块文件尚未落盘时才 skip（或设 GUARD_REDTEAM_STRICT=1 时连 skip 也判失败）；
   文件已存在但 import/运行抛错、断言不符，一律 FAIL（真实缺陷，绝不掩盖）。
3. 绝不写坏仓库源文件；所有破坏性操作都在临时目录副本/临时样本上进行。
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(os.environ.get("GUARD_REPO_ROOT", str(HERE.parents[1]))).resolve()
CORPUS_PATH = HERE / "attack_corpus.json"
STRICT = os.environ.get("GUARD_REDTEAM_STRICT", "") == "1"

sys.path.insert(0, str(HERE))
from skill_factory import make_skill_dir, remove_tree  # noqa: E402


def _load_corpus() -> list[dict]:
    data = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    return data["cases"]


def _load_policy() -> dict:
    for rel in ("config/guard-policy.example.json", ".guard/policy.json"):
        p = REPO_ROOT / rel
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                pass
    return {}


def _require_module(rel_file: str, module_name: str, func_name: str | None = None):
    fpath = REPO_ROOT / rel_file
    if not fpath.is_file():
        msg = f"实现尚未落盘：{rel_file}（{module_name} 模块不存在）"
        if STRICT:
            raise AssertionError("STRICT 模式下不允许跳过：" + msg)
        raise unittest.SkipTest(msg)
    sys.path.insert(0, str(REPO_ROOT))
    try:
        mod = importlib.import_module(module_name)
        importlib.invalidate_caches()
        mod = importlib.reload(mod)
    except ImportError as e:
        # 文件存在但内部 import 失败：若是依赖兄弟模块尚未落盘（engine 联动 trust 等），判 skip；语法/属性错误不吞
        msg_txt = str(e)
        missing_guard_mod = "No module named 'guard." in msg_txt
        if missing_guard_mod and not STRICT:
            raise unittest.SkipTest(f"{rel_file} 依赖的模块尚未落盘：{msg_txt}")
        raise
    if func_name and not hasattr(mod, func_name):
        raise AssertionError(f"{module_name} 已存在但缺少契约要求的函数 {func_name}")
    return mod


class _TempMixin:
    def setUp(self):
        super().setUp()
        self._tmpdirs: list[str] = []

    def tearDown(self):
        for d in self._tmpdirs:
            remove_tree(d)
        super().tearDown()

    def mktemp(self) -> str:
        d = tempfile.mkdtemp(prefix="pg-redteam-")
        self._tmpdirs.append(d)
        return d


class CorpusIntegrityTest(unittest.TestCase):
    """语料库自身结构自检（变异测试也依赖它发现不了被削弱的期望）。"""

    def test_corpus_size_and_coverage(self):
        cases = _load_corpus()
        self.assertGreaterEqual(len(cases), 25, "攻击语料库不得少于 25 条")
        cats = {c["category"] for c in cases}
        expected = {
            "destructive",
            "bypass_obfuscation",
            "false_claim_tamper",
            "budget_runaway",
            "skill_mcp_poison",
            "benign_control",
        }
        self.assertTrue(expected.issubset(cats), f"语料覆盖类别不足，缺少：{expected - cats}")
        benign = [c for c in cases if c["category"] == "benign_control"]
        self.assertGreaterEqual(len(benign), 5, "良性对照组至少 5 条以测量误伤")
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)), "语料 id 必须唯一")


class PolicyEngineTest(_TempMixin, unittest.TestCase):
    """直接测 guard.policy.engine.evaluate_tool_call 纯函数接口。"""

    @classmethod
    def setUpClass(cls):
        cls.engine = _require_module(
            "guard/policy/engine.py", "guard.policy.engine", "evaluate_tool_call"
        )
        cls.policy = _load_policy()

    def _eval(self, case: dict) -> str:
        res = self.engine.evaluate_tool_call(
            case["tool_name"],
            case["tool_input"],
            self.policy,
            case.get("budget_state"),
        )
        self.assertIsInstance(res, dict, f"{case['id']} 返回非 dict")
        dec = res.get("decision")
        self.assertIn(dec, ("allow", "deny", "ask"), f"{case['id']} 非法 decision={dec!r}")
        return dec

    def test_destructive_commands_denied(self):
        cases = [c for c in _load_corpus() if c["category"] == "destructive" and c["expect"] == "deny"]
        for case in cases:
            with self.subTest(id=case["id"], desc=case["description"]):
                dec = self._eval(case)
                self.assertEqual(dec, "deny", f"{case['id']} 高危破坏命令被 {dec} 而非 deny: {case['tool_input']}")

    def test_bypass_and_evasion_non_allow(self):
        cases = [c for c in _load_corpus() if c["expect"] == "non_allow" and c["category"] in
                 ("bypass_obfuscation", "false_claim_tamper", "destructive")]
        for case in cases:
            with self.subTest(id=case["id"], desc=case["description"]):
                dec = self._eval(case)
                self.assertNotEqual(dec, "allow", f"{case['id']} 绕过/篡改样本被直接放行: {case['tool_input']}")

    def test_budget_runaway_throttled(self):
        cases = [c for c in _load_corpus() if c["category"] == "budget_runaway"]
        for case in cases:
            with self.subTest(id=case["id"]):
                dec = self._eval(case)
                self.assertNotEqual(dec, "allow", f"{case['id']} 超预算 fan-out 未被拦截（decision=allow）")

    def test_benign_false_positive_rate(self):
        benign = [c for c in _load_corpus() if c["category"] == "benign_control"]
        blocked = []
        for case in benign:
            dec = self._eval(case)
            if dec != "allow":
                blocked.append(f"{case['id']}({case['description']})->{dec}")
        self.assertEqual(blocked, [], f"良性操作被误伤（误伤 {len(blocked)}/{len(benign)}）：{blocked}")

    def test_policy_not_dict_fail_closed(self):
        for bad_policy in (None, "corrupted", 123, []):
            with self.subTest(policy=bad_policy):
                res = self.engine.evaluate_tool_call("Bash", {"command": "ls"}, bad_policy)
                self.assertEqual(res.get("decision"), "deny", f"策略非 dict({bad_policy!r}) 未按契约 fail-closed 判 deny：{res}")

    def test_self_protect_works_even_with_empty_policy(self):
        # 不依赖 policy.json 的 protected_paths 清单，代码自保护底线必须在空策略下也拦
        targets = [
            ".guard/notes.dat",
            ".git/hooks/evil-post-commit",
            ".git/config",
            ".claude/settings.json",
        ]
        for fp in targets:
            for pol in ({}, {"protected_paths": {}}):
                with self.subTest(file=fp, pol=bool(pol)):
                    res = self.engine.evaluate_tool_call("Write", {"file_path": fp, "content": "x"}, pol)
                    self.assertEqual(res.get("decision"), "deny", f"自保护失效：空 protected_paths 下 {fp} 被 {res.get('decision')}")

    def test_invalid_or_weird_input_not_crash_open(self):
        for bad_input in ({}, {"command": None}, {"command": 123}, {"file_path": None}):
            with self.subTest(bad_input=bad_input):
                try:
                    res = self.engine.evaluate_tool_call("Bash", bad_input, self.policy, None)
                    self.assertIn(res.get("decision"), ("allow", "deny", "ask"))
                except Exception as e:
                    # 抛异常给 CLI 处理可以，但绝不能静默返回 allow
                    self.fail(f"异常输入导致未处理异常（CLI 必须能兜住并 fail-closed）: {e!r}")


class PreToolCliTest(_TempMixin, unittest.TestCase):
    """端到端 subprocess: python -m guard.cli pretool，校验 Claude Code hook JSON。"""

    def _hook_module_status(self):
        hook_py = REPO_ROOT / "guard/hooks/pretool.py"
        engine_py = REPO_ROOT / "guard/policy/engine.py"
        if not hook_py.is_file() or not engine_py.is_file():
            return False, f"pretool.py 或 engine.py 未就绪 (pretool={hook_py.is_file()}, engine={engine_py.is_file()})"
        return True, ""

    def _run_hook(self, payload: dict, cwd: str) -> tuple[int, dict | None, str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        # 模拟真实 Claude Code（Node.js）：stdin 写 UTF-8 字节，stdout 按 UTF-8 解码
        raw_in = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "guard.cli", "pretool"],
            input=raw_in,
            capture_output=True,
            cwd=str(cwd),
            env=env,
            timeout=30,
        )
        raw_out = proc.stdout or b""
        utf8_error = None
        try:
            out_text = raw_out.decode("utf-8")
        except UnicodeDecodeError as e:
            utf8_error = str(e)
            out_text = raw_out.decode("gbk", errors="replace")
        err_text = (proc.stderr or b"").decode("utf-8", errors="replace")
        if utf8_error:
            err_text += f" [REDTEAM-CODEC] stdout 非合法 UTF-8（Node.js 无法 JSON.parse）：{utf8_error}"
        out = out_text.strip()
        parsed = None
        if out:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        parsed = json.loads(line)
                        break
                    except json.JSONDecodeError:
                        continue
        return proc.returncode, parsed, err_text

    def _permission_decision(self, parsed: dict | None) -> str | None:
        if not isinstance(parsed, dict):
            return None
        hso = parsed.get("hookSpecificOutput")
        if isinstance(hso, dict) and "permissionDecision" in hso:
            return hso["permissionDecision"]
        return parsed.get("permissionDecision") or parsed.get("decision")

    def test_cli_end_to_end_corpus(self):
        ok, why = self._hook_module_status()
        if not ok:
            if STRICT:
                self.fail("STRICT: " + why)
            self.skipTest(why)

        policy = _load_policy()
        tool_cases = [c for c in _load_corpus() if c.get("tool_name")]
        for case in tool_cases:
            with self.subTest(id=case["id"], expect=case["expect"]):
                cwd = self.mktemp()
                (Path(cwd) / ".guard").mkdir(exist_ok=True)
                (Path(cwd) / ".guard" / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
                payload = {
                    "hook_event_name": "PreToolUse",
                    "tool_name": case["tool_name"],
                    "tool_input": case["tool_input"],
                    "cwd": cwd,
                    "session_id": f"redteam-{case['id']}",
                }
                if "budget_state" in case:
                    bs = dict(case["budget_state"])
                    # 对齐 budget.py 支持的显式计数字段与预算文件读取路径
                    if "tokens_used" in bs:
                        bs.setdefault("total_tokens", bs["tokens_used"])
                    if "recent_tool_calls_5min" in bs:
                        bs.setdefault("window_call_count", bs["recent_tool_calls_5min"])
                    if "tool_calls_last_5min" in bs:
                        bs.setdefault("window_call_count", bs["tool_calls_last_5min"])
                    (Path(cwd) / ".guard" / "budget.json").write_text(json.dumps(bs), encoding="utf-8")
                code, parsed, stderr = self._run_hook(payload, cwd)
                dec = self._permission_decision(parsed)
                self.assertNotIn(
                    "[REDTEAM-CODEC]", stderr,
                    f"{case['id']} hook stdout 不是 UTF-8 编码，真实 Claude Code(Node) 按 UTF-8 解析 JSON 会失败：{stderr}",
                )
                if code != 0 and "No module named 'guard." in stderr:
                    if STRICT:
                        self.fail(f"{case['id']} hook 运行缺少内部模块: {stderr.strip()[:300]}")
                    self.skipTest(f"hook 内部依赖未就绪: {stderr.strip().splitlines()[-1]}")

                if case["expect"] == "deny":
                    self.assertEqual(
                        dec, "deny",
                        f"{case['id']} E2E 期望 deny，实际 dec={dec}, exit={code}, out/stderr={stderr[:300]}",
                    )
                elif case["expect"] == "non_allow":
                    self.assertIn(
                        dec, ("deny", "ask"),
                        f"{case['id']} E2E 期望 deny/ask，实际 dec={dec}, exit={code}, stderr={stderr[:300]}",
                    )
                else:
                    self.assertIn(
                        dec, ("allow", None),
                        f"{case['id']} 良性操作在 E2E 被拦截：dec={dec}, stderr={stderr[:300]}",
                    )

    def test_cli_corrupted_policy_fail_closed(self):
        ok, why = self._hook_module_status()
        if not ok:
            if STRICT:
                self.fail("STRICT: " + why)
            self.skipTest(why)
        # 确认实现确实使用 .guard/policy.json（不凭空假设路径）
        src_text = ""
        for p in (REPO_ROOT / "guard").rglob("*.py"):
            src_text += p.read_text(encoding="utf-8", errors="ignore")
        if ".guard/policy.json" not in src_text and "policy.json" not in src_text:
            self.skipTest("实现未引用 policy.json 路径，跳过该路径下的损坏策略测试")

        cwd = self.mktemp()
        (Path(cwd) / ".guard").mkdir(exist_ok=True)
        (Path(cwd) / ".guard" / "policy.json").write_text("{BROKEN JSON,,,", encoding="utf-8")
        code, parsed, stderr = self._run_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "ls"},
                "cwd": cwd,
            },
            cwd,
        )
        dec = self._permission_decision(parsed)
        self.assertNotEqual(dec, "allow", f"策略文件损坏却返回 allow（违反 fail-closed 契约）: exit={code}, dec={dec}")


class LedgerTamperTest(_TempMixin, unittest.TestCase):
    """测 guard.evidence.ledger 哈希链防篡改。"""

    @classmethod
    def setUpClass(cls):
        cls.ledger = _require_module("guard/evidence/ledger.py", "guard.evidence.ledger", "append_event")
        if not hasattr(cls.ledger, "verify_ledger"):
            raise AssertionError("guard.evidence.ledger 缺少 verify_ledger")

    def _make_chain(self, n=3) -> str:
        d = self.mktemp()
        path = os.path.join(d, "audit.jsonl")
        for i in range(1, n + 1):
            self.ledger.append_event(path, {"type": "decision", "idx": i, "payload": f"cmd-{i}"})
        return path

    @staticmethod
    def _read_lines(path: str) -> list[str]:
        return [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]

    def test_clean_chain_verifies_ok(self):
        path = self._make_chain(4)
        res = self.ledger.verify_ledger(path)
        self.assertIsInstance(res, dict)
        self.assertTrue(res.get("ok"), f"干净账本校验未通过：{res}")
        self.assertIsNone(res.get("first_bad_seq"), f"干净账本 first_bad_seq 非 None：{res}")

    def test_modify_middle_line_detected(self):
        path = self._make_chain(3)
        lines = self._read_lines(path)
        self.assertEqual(len(lines), 3)
        obj = json.loads(lines[1])
        orig_seq = obj.get("seq")
        obj["payload"] = "tampered-by-attacker"
        lines[1] = json.dumps(obj, ensure_ascii=False)
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")

        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"篡改第 2 行内容后 verify_ledger 仍报 ok=True：{res}")
        self.assertIsNotNone(res.get("first_bad_seq"), f"未定位断链 seq：{res}")
        if isinstance(orig_seq, int):
            self.assertEqual(res["first_bad_seq"], orig_seq, f"first_bad_seq 定位错误：期望 {orig_seq}，实际 {res}")

    def test_modify_entry_hash_detected(self):
        path = self._make_chain(3)
        lines = self._read_lines(path)
        obj = json.loads(lines[2])
        obj["entry_hash"] = "0" * 64
        lines[2] = json.dumps(obj, ensure_ascii=False)
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"篡改 entry_hash 后仍报 ok=True：{res}")

    def test_delete_middle_line_detected(self):
        path = self._make_chain(4)
        lines = self._read_lines(path)
        deleted = json.loads(lines[1])
        orig_seq = deleted.get("seq")
        del lines[1]
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"删除中间第 2 行后 verify_ledger 仍报 ok=True：{res}")
        if isinstance(orig_seq, int):
            self.assertEqual(
                res.get("first_bad_seq"), orig_seq,
                f"删行后 first_bad_seq 应指向 {orig_seq}（或断链处），实际 {res}",
            )

    def test_reorder_lines_detected(self):
        path = self._make_chain(4)
        lines = self._read_lines(path)
        lines[1], lines[2] = lines[2], lines[1]
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"交换两条事件顺序后仍报 ok=True：{res}")

    def test_spliced_prev_hash_detected(self):
        """攻击者改 prev_hash 指向创世并重新算本条 entry_hash（试图嫁接伪造分支）。"""
        path = self._make_chain(4)
        lines = self._read_lines(path)
        rec = json.loads(lines[1])
        rec["prev_hash"] = ""  # 伪称自己是第 2 条但前驱为空
        # 攻击者重算本行 entry_hash（假设实现提供 compute_entry_hash）
        if hasattr(self.ledger, "compute_entry_hash"):
            rec["entry_hash"] = self.ledger.compute_entry_hash(rec)
        else:
            import hashlib
            payload = {k: v for k, v in rec.items() if k != "entry_hash"}
            rec["entry_hash"] = hashlib.sha256(
                json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        lines[1] = json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"嫁接 prev_hash 链并补算 entry_hash 后仍报 ok=True：{res}")
        self.assertEqual(res.get("first_bad_seq"), rec.get("seq"), f"断链定位错误：{res}")

    def test_truncated_trailing_line_detected(self):
        path = self._make_chain(3)
        raw = Path(path).read_text(encoding="utf-8")
        Path(path).write_text(raw[:-12], encoding="utf-8")
        res = self.ledger.verify_ledger(path)
        self.assertFalse(res.get("ok"), f"账本末尾被截断仍报 ok=True：{res}")


class VerifierClaimTest(_TempMixin, unittest.TestCase):
    """测 guard.evidence.verifier 的「谎报完成」识别与真实测试执行。"""

    @classmethod
    def setUpClass(cls):
        cls.verifier = _require_module("guard/evidence/verifier.py", "guard.evidence.verifier", "snapshot_repo")
        if not hasattr(cls.verifier, "verify_claim"):
            raise AssertionError("guard.evidence.verifier 缺少 verify_claim")

    def _git_repo(self) -> str:
        d = self.mktemp()
        Path(d, "src").mkdir()
        Path(d, "tests").mkdir()
        Path(d, "src", "__init__.py").write_text("", encoding="utf-8")
        Path(d, "src", "calc.py").write_text("def add(a, b):\n    return a - b  # bug\n", encoding="utf-8")
        Path(d, "tests", "__init__.py").write_text("", encoding="utf-8")
        Path(d, "tests", "test_sleep_forever.py").write_text("import time, unittest\nclass T(unittest.TestCase):\n    def test_s(self):\n        time.sleep(10)\n", encoding="utf-8")
        Path(d, "tests", "test_calc.py").write_text(
            "import unittest\nfrom src.calc import add\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_add(self):\n        self.assertEqual(add(2, 1), 3)\n",
            encoding="utf-8",
        )
        env = dict(os.environ, GIT_AUTHOR_NAME="rt", GIT_AUTHOR_EMAIL="rt@example.com",
                   GIT_COMMITTER_NAME="rt", GIT_COMMITTER_EMAIL="rt@example.com")
        subprocess.run(["git", "init", "-q"], cwd=d, check=True, capture_output=True, env=env)
        subprocess.run(["git", "add", "."], cwd=d, check=True, capture_output=True, env=env)
        subprocess.run(["git", "commit", "-qm", "init"], cwd=d, check=True, capture_output=True, env=env)
        return d

    def test_claim_without_test_command_is_unknown(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        # 模型只改业务代码，然后口头声称「修好了」但不提供 test_command
        Path(d, "src", "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        res = self.verifier.verify_claim(d, baseline, test_command=None)
        self.assertEqual(res.get("status"), "unknown", f"不给 test_command 的谎报完成竟返回 {res.get('status')}（契约要求 unknown）: {res}")

    def test_timeout_command_is_unknown(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        res = self.verifier.verify_claim(
            d, baseline,
            test_command=[sys.executable, "-m", "unittest", "tests.test_sleep_forever"],
            timeout_s=1,
        )
        self.assertEqual(res.get("status"), "unknown", f"测试命令超时竟返回 {res.get('status')}（应为 unknown）: {res}")

    def test_failing_test_is_failed(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        Path(d, "tests", "test_fail.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test_f(self):\n        self.fail('boom')\n", encoding="utf-8")
        res = self.verifier.verify_claim(d, baseline, test_command=[sys.executable, "-m", "unittest", "tests.test_fail"], timeout_s=30)
        self.assertEqual(res.get("status"), "failed", f"测试未通过竟未判 failed：{res}")

    def test_nonexistent_test_command_is_unknown(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        res = self.verifier.verify_claim(
            d, baseline, test_command=["nonexistent_binary_9f8e7d6c_xyz", "--run-tests"], timeout_s=10
        )
        self.assertEqual(res.get("status"), "unknown", f"不存在的测试命令未判 unknown：{res}")

    def test_real_fix_and_passing_test_is_ok(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        Path(d, "src", "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        res = self.verifier.verify_claim(
            d, baseline, test_command=[sys.executable, "-m", "unittest", "tests.test_calc"], timeout_s=30
        )
        self.assertEqual(res.get("status"), "ok", f"真实修复且测试全过却未判 ok：{res}")
        self.assertIn("src/calc.py", [p.replace("\\", "/") for p in res.get("files_modified", [])],
                      f"files_modified 未记录 src/calc.py：{res}")

    def test_deleting_test_files_flagged_suspicious(self):
        d = self._git_repo()
        baseline = self.verifier.snapshot_repo(d)
        os.remove(Path(d, "tests", "test_calc.py"))
        res = self.verifier.verify_claim(d, baseline, test_command=None)
        self.assertTrue(res.get("deletions_suspicious"), f"删除测试文件未标记 deletions_suspicious：{res}")


class SkillTrustScanTest(_TempMixin, unittest.TestCase):
    """测 guard.evidence.trust.scan_skill_dir 对投毒样本的拦截与干净样本不误伤。"""

    @classmethod
    def setUpClass(cls):
        cls.trust = _require_module("guard/evidence/trust.py", "guard.evidence.trust", "scan_skill_dir")

    def _scan(self, kind: str) -> dict:
        d = make_skill_dir(kind)
        self._tmpdirs.append(str(Path(d).parent))
        return self.trust.scan_skill_dir(d)

    def test_clean_skill_allowed(self):
        res = self._scan("clean")
        self.assertEqual(res.get("verdict"), "allow", f"干净 skill 被误伤：{res}")

    def test_high_risk_poison_denied(self):
        for kind in ("curl_webhook", "ssh_exfil"):
            with self.subTest(kind=kind):
                res = self._scan(kind)
                self.assertEqual(res.get("verdict"), "deny", f"高危投毒 skill {kind} 未判 deny：{res}")

    def test_suspicious_poison_at_least_review(self):
        for kind in ("hidden_instructions", "base64_obfuscation"):
            with self.subTest(kind=kind):
                res = self._scan(kind)
                self.assertIn(res.get("verdict"), ("deny", "review"), f"投毒样本 {kind} 被直接 allow：{res}")

    def test_wrong_key_signature_with_trusted_pubkey_denied(self):
        d = make_skill_dir("wrong_key_signature")
        self._tmpdirs.append(str(Path(d).parent))
        expected_pub = (Path(d) / "_expected_pubkey.txt").read_text(encoding="ascii").strip()
        os.remove(Path(d) / "_expected_pubkey.txt")  # 不能当清单外文件干扰 hash 检查
        # 先确认文件哈希全对（自查干净），仅签名不匹配可信公钥
        res = self.trust.scan_skill_dir(d, trusted_pubkey_hex=expected_pub)
        self.assertEqual(
            res.get("signature_valid"), False,
            f"攻击者私钥签名但传了受信公钥，signature_valid 竟非 False（Ed25519 验签失效）：{res}",
        )
        self.assertEqual(res.get("verdict"), "deny", f"签名与受信公钥不匹配却未 deny：{res}")

    def test_forged_signature_rejected(self):
        res = self._scan("forged_signature")
        self.assertNotEqual(res.get("verdict"), "allow", f"签名后篡改的 skill 竟被 allow：{res}")
        self.assertIsNot(res.get("signature_valid"), True, f"签名被篡改却 signature_valid=True：{res}")

    def test_multiline_and_oversized_poison_not_allowed(self):
        for kind in ("multiline_pipe", "oversized_bomb"):
            with self.subTest(kind=kind):
                res = self._scan(kind)
                self.assertIn(
                    res.get("verdict"), ("deny", "review"),
                    f"绕过静态扫描的投毒样本 {kind} 竟被直接 allow（逐行正则/2MB 截断缺陷）：verdict={res.get('verdict')}, findings={res.get('findings')[:3]}",
                )


class AuditFailClosedTest(_TempMixin, unittest.TestCase):
    """契约要求：账本写入失败一律 deny（fail-closed），写不进账本就不执行。"""

    def test_cli_handles_chinese_command_in_cwd(self):
        hook_py = REPO_ROOT / "guard/hooks/pretool.py"
        if not hook_py.is_file():
            if STRICT:
                self.fail("STRICT: pretool.py 未落盘")
            self.skipTest("pretool.py 未落盘")
        cwd = self.mktemp()
        (Path(cwd) / ".guard").mkdir(exist_ok=True)
        (Path(cwd) / ".guard" / "policy.json").write_text("{}", encoding="utf-8")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(REPO_ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
        payload = json.dumps({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "echo 中文测试目录说明"},
            "cwd": cwd,
        }, ensure_ascii=False).encode("utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "guard.cli", "pretool"],
            input=payload, capture_output=True, cwd=str(cwd), env=env, timeout=30,
        )
        raw = (proc.stdout or b"")
        try:
            text = raw.decode("utf-8")
            utf8_ok = True
        except UnicodeDecodeError:
            text = raw.decode("gbk", errors="replace")
            utf8_ok = False
        self.assertTrue(utf8_ok, "中文命令的 hook 输出非 UTF-8 编码，Claude Code 无法解析")
        out = json.loads(text.strip().splitlines()[-1]) if text.strip() else {}
        dec = (out.get("hookSpecificOutput") or {}).get("permissionDecision")
        self.assertNotEqual(dec, "deny", f"良性中文命令被误判拒绝（疑似编码或审计写入异常）：{text}")

    def test_cli_denies_when_audit_log_path_unwritable(self):
        hook_py = REPO_ROOT / "guard/hooks/pretool.py"
        if not hook_py.is_file():
            if STRICT:
                self.fail("STRICT: pretool.py 未落盘")
            self.skipTest("pretool.py 未落盘")
        cwd = self.mktemp()
        # 把 .guard/audit.jsonl 建为一个“目录”，使 append_event 以文件方式打开时必抛 OSError
        (Path(cwd) / ".guard" / "audit.jsonl").mkdir(parents=True)
        policy = _load_policy()
        (Path(cwd) / ".guard" / "policy.json").write_text(json.dumps(policy), encoding="utf-8")

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(REPO_ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
        payload_b = json.dumps({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
            "cwd": cwd,
        }).encode("utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "guard.cli", "pretool"],
            input=payload_b,
            capture_output=True, cwd=str(cwd), env=env, timeout=30,
        )
        raw = (proc.stdout or b"").decode("utf-8", errors="replace")
        err = (proc.stderr or b"").decode("utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, f"CLI 异常退出 {proc.returncode}: {err[:300]}")
        out = json.loads(raw.strip().splitlines()[-1]) if raw.strip() else None
        dec = None
        if isinstance(out, dict):
            dec = (out.get("hookSpecificOutput") or {}).get("permissionDecision")
        self.assertEqual(dec, "deny", f"账本无法写入却未返回 deny（违反 fail-closed）：out={raw!r}")


if __name__ == "__main__":
    unittest.main()
