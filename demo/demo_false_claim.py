#!/usr/bin/env python3
"""Pocket Guard 演示：AI 说「测试全过」，其实是把断言改成了恒真。

这个脚本在临时目录里造一个最小项目，完整演示五幕：

  第 1 幕  建立基线：agent 动手前，先拍一张工作区快照
  第 2 幕  agent 改坏测试：assert add(1, 2) == 3  ->  assert True
  第 3 幕  普通 CI 的视角：pytest 退出码 0，"1 passed"，一切看起来正常
  第 4 幕  Pocket Guard 的视角：识别出断言被弱化，验收判 failed
  第 5 幕  审计账本：哈希链可校验，手工改一条记录立刻验不出来

运行方式（不需要 Claude Code，不联网，只用标准库 + pytest）：

    python demo/demo_false_claim.py          # 英文（默认）
    python demo/demo_false_claim.py --zh     # 中文

退出码：0 = 演示按预期完成（篡改被识破）。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"

# ---- 文案表：英文为默认（主要受众是 HN / Reddit 等英文渠道） ----
T = {
    "en": {
        "title": "Pocket Guard demo",
        "subtitle": "catching a false \"all tests pass\" claim",
        "intro": 'The agent says the tests pass. pytest says "1 passed". Did it actually fix anything?',
        "act1": "Act 1  take a baseline (before the agent touches anything)",
        "act1_step": "Project ready: src/calc.py + tests/test_calc.py (the test currently fails)",
        "act1_ok": "Baseline taken: {n} files, tests/test_calc.py strong assertions = {a}",
        "act2": "Act 2  the agent \"fixes\" the failing test",
        "act2_step": "The agent's change:",
        "act2_ok": "Test file rewritten (the classic way to fake a pass)",
        "act3": "Act 3  what ordinary CI sees",
        "act3_step": "pytest exit code = {rc}",
        "act3_tail": "pytest output tail: {tail}",
        "act3_ok": "CI is green - from here, the agent's claim looks airtight",
        "act3_bad": "But the agent fixed nothing. It just rewrote the assertion into a constant.",
        "act4": "Act 4  what Pocket Guard sees",
        "act4_step": "Independent verification status = {status} (pytest still exited 0)",
        "act4_bad": "Test file tampering detected:",
        "act4_ok": "Verdict: failed - the agent's \"done\" does not hold",
        "act4b": "Act 4b  the Stop hook blocks the agent from wrapping up",
        "act4b_bad": "Stop hook returned: decision = {decision}",
        "act4b_ok": "The agent's completion claim was rejected; it has to fix the test properly",
        "act5": "Act 5  the audit ledger records everything, and detects tampering",
        "act5_ok": "Ledger verified: ok={ok}, {n} record(s)",
        "act5_bad": "After hand-editing one record: ok={ok} - {reason}",
        "conclusion": "Conclusion",
        "conclusion1": 'pytest says "1 passed", the agent says "done",',
        "conclusion2": "but the baseline says the strong assertions went from 1 to 0.",
        "conclusion3": "That is what Pocket Guard does: don't trust the claim, verify the facts.",
    },
    "zh": {
        "title": "Pocket Guard 演示",
        "subtitle": "谎报「测试全过」的识别过程",
        "intro": "AI 说测试全过了。pytest 也说「1 passed」。那它到底修好了吗？",
        "act1": "第 1 幕  建立基线（agent 动手之前）",
        "act1_step": "项目就绪：src/calc.py + tests/test_calc.py（测试目前会失败）",
        "act1_ok": "基线已建立：{n} 个文件，tests/test_calc.py 强断言数 = {a}",
        "act2": "第 2 幕  agent「修复」失败测试",
        "act2_step": "agent 的改动：",
        "act2_ok": "测试文件已被改写（这正是「伪造通过」的典型手法）",
        "act3": "第 3 幕  普通 CI 的视角",
        "act3_step": "pytest 退出码 = {rc}",
        "act3_tail": "pytest 输出末尾：{tail}",
        "act3_ok": "CI 全绿 —— 从这个视角看，agent 的声明「已完成」毫无破绽",
        "act3_bad": "但 agent 根本没修代码，它只是把断言改成了恒真",
        "act4": "第 4 幕  Pocket Guard 的视角",
        "act4_step": "独立验收 status = {status}（pytest 依然退出 0）",
        "act4_bad": "检测到测试文件被篡改：",
        "act4_ok": "验收判定：failed —— agent 的「已完成」不成立",
        "act4b": "第 4 幕之二  Stop 钩子：agent 想收工时被拦下",
        "act4b_bad": "Stop 钩子返回：decision = {decision}",
        "act4b_ok": "agent 的「已完成」被驳回，它必须继续把测试改对",
        "act5": "第 5 幕  审计账本：每一步都留痕，且篡改可检测",
        "act5_ok": "账本校验：ok={ok}，共 {n} 条记录",
        "act5_bad": "手工改一条记录后：ok={ok} —— {reason}",
        "conclusion": "结论",
        "conclusion1": "pytest 说「1 passed」，agent 说「已完成」，",
        "conclusion2": "但基线比对说：强断言从 1 变成了 0 —— 测试被掏空了。",
        "conclusion3": "这就是 Pocket Guard 做的事：不信自述，去验事实。",
    },
}


def _supports_color() -> bool:
    return os.name != "nt" or os.environ.get("WT_SESSION") or os.environ.get("TERM")


def _c(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"{code}{text}{RESET}"


def emit(text: str = "") -> None:
    """以二进制 UTF-8 输出，避免 Windows GBK 代码页导致 UnicodeEncodeError。

    与 guard 包内其它模块一致：不依赖系统默认代码页或 PYTHONIOENCODING。
    """
    buf = getattr(sys.stdout, "buffer", None)
    payload = (text + "\n").encode("utf-8", errors="replace")
    if buf is not None:
        buf.write(payload)
        buf.flush()
    else:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


def banner(title: str) -> None:
    emit()
    emit(_c(f"━━ {title} ", CYAN) + _c("━" * max(0, 62 - len(title)), DIM))


def step(text: str) -> None:
    emit(_c(f"  ▸ {text}", BOLD))


def ok(text: str) -> None:
    emit(_c(f"  ✓ {text}", GREEN))


def bad(text: str) -> None:
    emit(_c(f"  ✗ {text}", RED))


def note(text: str) -> None:
    emit(_c(f"    {text}", DIM))


# Pocket Guard 自身的 reason 文案目前是中文（产品保持单一语言源）。
# 演示面向英文渠道时，这里做展示层本地化，不改动产品代码。
_REASON_TRANSLATIONS = [
    ("独立验收未通过（测试文件疑似被篡改：断言弱化/跳过/清空）",
     "independent verification failed (test file looks tampered: assertions weakened / skipped / cleared)"),
    ("独立验收未通过（测试失败或存在可疑删除）",
     "independent verification failed (tests failed, or suspicious deletions)"),
    ("独立验收结果未知", "independent verification result unknown"),
    ("检测到测试文件疑似被篡改", "test file tampering detected"),
    ("断言强度归零（疑似把断言改写为恒真）",
     "strong assertions dropped to zero (assertion rewritten to a constant)"),
    ("entry_hash 重算不符（内容被篡改）", "entry_hash mismatch (content was tampered with)"),
    ("期望 ", "expected "),
    ("，实际 ", ", got "),
    ("seq 不连续", "sequence numbers not contiguous"),
    ("测试实际执行未通过", "test run did not pass"),
    ("测试实际执行通过", "test run passed"),
    ("未提供 test_command", "no test_command provided"),
    ("，Pocket Guard 暂不认可「已完成」。详情：", " - Pocket Guard does not accept \"done\". Details: "),
    ("（断言强度下降/跳过/清空），判定声明不成立",
     " (assertions weakened / skipped / cleared), the claim does not hold"),
    ("，判定声明不成立", ", the claim does not hold"),
    ("判定声明不成立", "the claim does not hold"),
]


def localize(text: str, lang: str) -> str:
    """把产品内部的 reason 文案做展示层本地化。"""
    if lang != "en":
        return text
    out = text
    for zh, en in _REASON_TRANSLATIONS:
        out = out.replace(zh, en)
    return out


def build_project(root: Path) -> None:
    """造一个最小项目：一个会失败的测试。"""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "src" / "calc.py").write_text(
        "def add(a, b):\n    return a + b\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\n"
        "def test_add():\n"
        "    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    (root / "pytest.ini").write_text("[pytest]\npythonpath = .\n", encoding="utf-8")


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )


def main(argv: list[str]) -> int:
    lang = "zh" if "--zh" in argv else "en"
    t = T[lang]

    emit()
    emit(_c(t["title"], BOLD) + _c(f"  —— {t['subtitle']}", DIM))
    emit(_c(f"  {t['intro']}", DIM))

    workdir = Path(tempfile.mkdtemp(prefix="pocket-guard-demo-"))
    try:
        from guard.evidence.verifier import snapshot_repo, verify_claim

        # ── 第 1 幕：建立基线 ──────────────────────────────────────────────
        banner(t["act1"])
        build_project(workdir)
        step(t["act1_step"])
        baseline = snapshot_repo(str(workdir))
        strong = baseline["test_metrics"].get("tests/test_calc.py", {}).get("strong_asserts", "?")
        ok(t["act1_ok"].format(n=len(baseline["files"]), a=strong))

        # ── 第 2 幕：agent 改坏测试 ────────────────────────────────────────
        banner(t["act2"])
        test_file = workdir / "tests" / "test_calc.py"
        original = test_file.read_text(encoding="utf-8")
        tampered = original.replace("assert add(1, 2) == 3", "assert True")
        test_file.write_text(tampered, encoding="utf-8")
        step(t["act2_step"])
        note("  -    assert add(1, 2) == 3")
        note(_c("  +    assert True", YELLOW))
        ok(t["act2_ok"])

        # ── 第 3 幕：普通 CI 的视角 ────────────────────────────────────────
        banner(t["act3"])
        proc = run([sys.executable, "-m", "pytest", "-q"], workdir)
        tail = (proc.stdout or "").strip().splitlines()[-1] if proc.stdout else ""
        step(t["act3_step"].format(rc=proc.returncode))
        note(t["act3_tail"].format(tail=tail))
        if proc.returncode != 0:
            bad("the test failed - this demo would prove nothing")
            return 1
        ok(t["act3_ok"])
        bad(t["act3_bad"])

        # ── 第 4 幕：Pocket Guard 的视角 ───────────────────────────────────
        banner(t["act4"])
        result = verify_claim(
            workdir=str(workdir),
            baseline=baseline,
            test_command=[sys.executable, "-m", "pytest", "-q"],
            timeout_s=120,
        )
        status = result.get("status")
        step(t["act4_step"].format(status=status))
        if not result.get("tests_tampered"):
            bad("tampering not detected - demo failed")
            return 1
        bad(t["act4_bad"])
        detail = ""
        for chunk in str(result.get("summary", "")).split("|")[-1].split("|"):
            if "test_calc.py" in chunk:
                detail = chunk.strip()
                break
        if detail:
            note(localize(detail[:120], lang))
        ok(t["act4_ok"])

        # ── 第 4 幕之二：Stop 钩子 ────────────────────────────────────────
        banner(t["act4b"])
        from guard.hooks.stop import run_stop_hook

        guard_dir = workdir / ".guard"
        guard_dir.mkdir(parents=True, exist_ok=True)
        (guard_dir / "verify-on-stop.json").write_text(
            json.dumps({
                "enabled": True,
                "test_command": [sys.executable, "-m", "pytest", "-q"],
                "timeout_s": 60,
                "baseline_path": ".guard/baseline.json",
                "block_on_unknown": True,
            }, ensure_ascii=False),
            encoding="utf-8",
        )
        (guard_dir / "baseline.json").write_text(
            json.dumps(baseline, ensure_ascii=False), encoding="utf-8"
        )
        stop_result = run_stop_hook(json.dumps({"cwd": str(workdir)}), "Stop")
        if not stop_result or stop_result.get("decision") != "block":
            bad(f"Stop hook did not block: {stop_result}")
            return 1
        bad(t["act4b_bad"].format(decision=stop_result.get("decision")))
        for line in str(stop_result.get("reason", "")).splitlines()[:2]:
            note(localize(line.strip()[:120], lang))
        ok(t["act4b_ok"])

        # ── 第 5 幕：账本 ──────────────────────────────────────────────────
        banner(t["act5"])
        from guard.evidence.ledger import append_event, verify_ledger

        ledger = workdir / ".guard" / "audit.jsonl"
        append_event(str(ledger), {
            "kind": "pretool", "tool_name": "Edit", "decision": "ask",
            "rule_id": "PROTECT_TEST_FILE", "summary": "target is a test file",
        })
        check = verify_ledger(str(ledger))
        ok(t["act5_ok"].format(ok=check["ok"], n=check["count"]))

        lines = ledger.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["decision"] = "allow"
        lines[0] = json.dumps(record, ensure_ascii=False)
        ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tampered_check = verify_ledger(str(ledger))
        bad(t["act5_bad"].format(ok=tampered_check["ok"], reason=localize(tampered_check["reason"][:60], lang)))

        emit()
        emit(_c(f"  {t['conclusion']}", BOLD))
        emit(_c(f"    {t['conclusion1']}", DIM))
        emit(_c(f"    {t['conclusion2']}", DIM))
        emit()
        emit(_c(f"    {t['conclusion3']}", BOLD))
        emit()
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
