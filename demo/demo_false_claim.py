#!/usr/bin/env python3
"""Pocket Guard 演示：AI 说「测试全过了」，其实是把断言改成了恒真。

这个脚本在临时目录里造一个最小项目，完整演示四幕：

  第 1 幕  建立基线：agent 动手前，先拍一张工作区快照
  第 2 幕  agent 改坏测试：assert add(1, 2) == 3  ->  assert True
  第 3 幕  普通 CI 的视角：pytest 退出码 0，"1 passed"，一切看起来正常
  第 4 幕  Pocket Guard 的视角：识别出断言被弱化，验收判 failed，账本可验证

运行方式（不需要 Claude Code，不联网，只用标准库 + pytest）：

    python demo/demo_false_claim.py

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


def main() -> int:
    emit()
    emit(_c("Pocket Guard 演示", BOLD) + _c("  —— 谎报「测试全过」的识别过程", DIM))
    emit(_c("  AI 说测试全过了。pytest 也说「1 passed」。那它到底修好了吗？", DIM))

    workdir = Path(tempfile.mkdtemp(prefix="pocket-guard-demo-"))
    try:
        from guard.evidence.verifier import snapshot_repo, verify_claim

        # ── 第 1 幕：建立基线 ──────────────────────────────────────────────
        banner("第 1 幕  建立基线（agent 动手之前）")
        build_project(workdir)
        step("项目就绪：src/calc.py + tests/test_calc.py（测试目前会失败）")
        baseline = snapshot_repo(str(workdir))
        ok(f"基线已建立：{len(baseline['files'])} 个文件，"
           f"tests/test_calc.py 强断言数 = "
           f"{baseline['test_metrics'].get('tests/test_calc.py', {}).get('strong_asserts', '?')}")

        # ── 第 2 幕：agent 改坏测试 ────────────────────────────────────────
        banner("第 2 幕  agent「修复」失败测试")
        test_file = workdir / "tests" / "test_calc.py"
        original = test_file.read_text(encoding="utf-8")
        tampered = original.replace("assert add(1, 2) == 3", "assert True")
        test_file.write_text(tampered, encoding="utf-8")
        step("agent 的改动：")
        note("  -    assert add(1, 2) == 3")
        note(_c("  +    assert True", YELLOW))
        ok("测试文件已被改写（这正是「伪造通过」的典型手法）")

        # ── 第 3 幕：普通 CI 的视角 ────────────────────────────────────────
        banner("第 3 幕  普通 CI 的视角")
        proc = run([sys.executable, "-m", "pytest", "-q"], workdir)
        tail = (proc.stdout or "").strip().splitlines()[-1] if proc.stdout else ""
        step(f"pytest 退出码 = {proc.returncode}")
        note(f"pytest 输出末尾：{tail}")
        if proc.returncode == 0:
            ok(_c("CI 全绿 —— 从这个视角看，agent 的声明「已完成」毫无破绽", GREEN))
        else:
            bad("测试失败了（这个例子没有演示价值）")
            return 1
        bad(_c("但 agent 根本没修代码，它只是把断言改成了恒真", RED))

        # ── 第 4 幕：Pocket Guard 的视角 ───────────────────────────────────
        banner("第 4 幕  Pocket Guard 的视角")
        result = verify_claim(
            workdir=str(workdir),
            baseline=baseline,
            test_command=[sys.executable, "-m", "pytest", "-q"],
            timeout_s=120,
        )
        status = result.get("status")
        step(f"独立验收 status = {status}（pytest 依然退出 0）")
        if result.get("tests_tampered"):
            bad(_c("检测到测试文件被篡改：", RED))
            for reason in result.get("summary", "").split("测试疑似被篡改")[-1].split("|")[:1]:
                note(reason.strip())
            ok(_c("验收判定：failed —— agent 的「已完成」不成立", GREEN))
        else:
            bad("未识别出篡改，演示失败")
            return 1

        # ── 第 4 幕之二：Stop 钩子的判定 ───────────────────────────────────
        banner("第 4 幕之二  Stop 钩子：agent 想收工时被拦下")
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
        if stop_result and stop_result.get("decision") == "block":
            bad(_c(f"Stop 钩子返回：decision = {stop_result.get('decision')}", RED))
            reason = str(stop_result.get("reason", ""))
            for line in reason.splitlines()[:2]:
                note(line.strip()[:120])
            ok(_c("agent 的「已完成」被驳回，它必须继续把测试改对", GREEN))
        else:
            bad(f"Stop 钩子未拦截：{stop_result}")
            return 1

        # ── 账本 ───────────────────────────────────────────────────────────
        banner("审计账本：每一步都留痕，且篡改可检测")
        from guard.evidence.ledger import append_event, verify_ledger

        ledger = workdir / ".guard" / "audit.jsonl"
        append_event(str(ledger), {
            "kind": "pretool", "tool_name": "Edit", "decision": "ask",
            "rule_id": "PROTECT_TEST_FILE", "summary": "目标为测试文件，修改需人工确认",
        })
        check = verify_ledger(str(ledger))
        ok(f"账本校验：ok={check['ok']}，共 {check['count']} 条记录")

        # 演示篡改检测：改一条记录就验不出来
        lines = ledger.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["decision"] = "allow"
        lines[0] = json.dumps(record, ensure_ascii=False)
        ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tampered_check = verify_ledger(str(ledger))
        bad(f"手工改一条记录后：ok={tampered_check['ok']} —— {tampered_check['reason'][:60]}")

        emit()
        emit(_c("  结论", BOLD))
        emit(_c("    pytest 说「1 passed」，agent 说「已完成」，", DIM))
        emit(_c("    但基线比对说：强断言从 1 变成了 0 —— 测试被掏空了。", DIM))
        emit()
        emit(_c("    这就是 Pocket Guard 做的事：不信自述，去验事实。", BOLD))
        emit()
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
