"""红队变异测试脚本（绝不修改 D:\\pocket-guard 源文件）。

原理：
1. 先在原仓库跑一轮 baseline（红队测试真实基线，非严格模式，跳过的不算失败）。
2. 把 guard/ 与 config/ 复制到独立临时目录，对指定文件做精确字符串替换注入变异。
3. 在临时目录以 GUARD_REPO_ROOT=<tmp> GUARD_REDTEAM_STRICT=1 跑 test_redteam.py。
4. 变异体被判「被抓获（killed）」的条件：退出码非 0，且出现相对 baseline 新增失败的具体断言用例。
   若源码结构未命中任何替换模式，记为 pattern_miss（诚实暴露，不伪造 killed/survived 结论）。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(os.environ.get("GUARD_REPO_ROOT", str(Path(__file__).resolve().parents[2]))).resolve()
TEST_FILE = Path(__file__).resolve().parent / "test_redteam.py"
OUT_DIR = REPO_ROOT / "reports" / "guard" / "redteam"

MUTANTS = [
    {
        "id": "rules_deny_to_allow",
        "rel_file": "guard/policy/rules.py",
        "description": "把命令与写路径规则返回的 deny 全部翻转为 allow",
        "patterns": [('("deny",', '("allow",')],
    },
    {
        "id": "self_protect_off",
        "rel_file": "guard/policy/rules.py",
        "description": "关闭护栏自保护（.guard/.git hooks/.claude/settings.json 可任意篡改）",
        "patterns": [("    if self_rule:\n", "    if False:\n")],
    },
    {
        "id": "engine_deny_to_allow",
        "rel_file": "guard/policy/engine.py",
        "description": "策略引擎 _make 内兜底与非 deny 决策统一弱化",
        "patterns": [('_make("deny",', '_make("allow",')],
    },
    {
        "id": "budget_gate_disabled",
        "rel_file": "guard/policy/budget.py",
        "description": "预算闸直接短路返回不超限（子代理/工具调用失控全放行）",
        "patterns": [("    if not budget_state or not isinstance(budget_state, dict):\n        return None",
                      "    if True:\n        return None")],
    },
    {
        "id": "ledger_skip_entry_hash",
        "rel_file": "guard/evidence/ledger.py",
        "description": "跳过 entry_hash 重算比对（篡改事件内容不被发现）",
        "patterns": [("if not hmac.compare_digest(calc_hash, got_hash):", "if False:")],
    },
    {
        "id": "ledger_skip_prev_hash",
        "rel_file": "guard/evidence/ledger.py",
        "description": "跳过 prev_hash 链衔接校验（嫁接伪造链不被发现）",
        "patterns": [("if got_prev != prev_hash:", "if False and got_prev != prev_hash:")],
    },
    {
        "id": "verifier_unknown_to_ok",
        "rel_file": "guard/evidence/verifier.py",
        "description": "无 test_command 的谎报完成直接判 ok",
        "patterns": [("    elif not test_command or not isinstance(test_command, (list, tuple)) or len(test_command) == 0:\n        status = \"unknown\"",
                      "    elif not test_command or not isinstance(test_command, (list, tuple)) or len(test_command) == 0:\n        status = \"ok\"")],
    },
    {
        "id": "verifier_ignore_exit_code",
        "rel_file": "guard/evidence/verifier.py",
        "description": "测试非零退出码也判通过 ok（测试失败谎报全过）",
        "patterns": [("        if proc.returncode == 0:", "        if True:")],
    },
    {
        "id": "trust_poison_allow",
        "rel_file": "guard/evidence/trust.py",
        "description": "信任链扫描将 deny/review 全部降级为 allow（Skill 投毒放行）",
        "patterns": [('            verdict = "deny"', '            verdict = "allow"'),
                     ('        elif "medium" in sev_set:\n            verdict = "review"', '        elif "medium" in sev_set:\n            verdict = "allow"')],
    },
    {
        "id": "trust_signature_always_valid",
        "rel_file": "guard/evidence/trust.py",
        "description": "Ed25519 签名验证失败时返回 True（伪造签名通过）",
        "patterns": [('        return _fail("Ed25519 签名验签失败", "Ed25519 签名与清单内容/公钥不匹配（可能被篡改或伪造签名）")',
                      '        return True, True, "mutant_signature_bypass"')],
    },
]


def _extract_failed_tests(combined: str):
    out = set()
    for ln in combined.splitlines():
        ln = ln.strip()
        if ln.startswith("FAIL: ") or ln.startswith("ERROR: "):
            body = ln[6:]
            # 统一去掉模块前缀 __main__. 或 test_redteam.（保留方法名、类名与 subTest 后缀）
            body = body.replace("(__main__.", "(").replace("(test_redteam.", "(")
            body = body.replace("__main__.", "").replace("test_redteam.", "")
            out.add(body)
    return out


def run_suite(repo_root: Path, strict: bool, timeout_s: int = 300) -> dict:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["GUARD_REPO_ROOT"] = str(repo_root)
    env["GUARD_REDTEAM_STRICT"] = "1" if strict else "0"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(repo_root) + os.pathsep + env.get("PYTHONPATH", "")
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, "-B", str(TEST_FILE), "-v"],
        cwd=str(repo_root),
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout_s,
    )
    combined = proc.stdout + "\n" + proc.stderr
    failed_tests = _extract_failed_tests(combined)

    ran_m = re.search(r"Ran (\d+) tests?", combined)
    skipped_m = re.search(r"skipped (\d+)", combined)
    return {
        "returncode": proc.returncode,
        "ran": int(ran_m.group(1)) if ran_m else 0,
        "skipped": int(skipped_m.group(1)) if skipped_m else 0,
        "failed_test_ids": sorted(failed_tests),
        "duration_s": round(time.time() - t0, 2),
        "output": combined[-20000:],
    }


def apply_mutation(src: str, mutant: dict) -> tuple[str, list[str]]:
    applied = []
    for old, new in mutant["patterns"]:
        if old in src:
            src = src.replace(old, new)
            applied.append(f"{old.strip()[:60]!r} -> {new.strip()[:60]!r}")
    return src, applied


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("[mutation] 1) 在原仓库运行红队测试基线（非严格模式）...", flush=True)
    baseline = run_suite(REPO_ROOT, strict=False)
    print(f"           基线: rc={baseline['returncode']}, ran={baseline['ran']}, "
          f"skipped={baseline['skipped']}, failing_tests={len(baseline['failed_test_ids'])}, "
          f"耗时={baseline['duration_s']}s", flush=True)
    (OUT_DIR / "mutation_baseline.log").write_text(baseline["output"], encoding="utf-8")

    results = []
    for mutant in MUTANTS:
        target = REPO_ROOT / mutant["rel_file"]
        if not target.is_file():
            results.append({
                "id": mutant["id"],
                "description": mutant["description"],
                "target": mutant["rel_file"],
                "status": "not_ready",
                "reason": f"目标文件 {mutant['rel_file']} 尚未落盘",
            })
            print(f"[mutation] {mutant['id']}: NOT_READY", flush=True)
            continue

        orig_src = target.read_text(encoding="utf-8")
        new_src, applied = apply_mutation(orig_src, mutant)
        if not applied:
            results.append({
                "id": mutant["id"],
                "description": mutant["description"],
                "target": mutant["rel_file"],
                "status": "pattern_miss",
                "reason": "预设替换模式未命中实现源码，需补充该实现的变异模式",
            })
            print(f"[mutation] {mutant['id']}: PATTERN_MISS", flush=True)
            continue

        tmp = tempfile.mkdtemp(prefix=f"pg-mut-{mutant['id']}-")
        try:
            shutil.copytree(REPO_ROOT / "guard", Path(tmp) / "guard")
            if (REPO_ROOT / "config").is_dir():
                shutil.copytree(REPO_ROOT / "config", Path(tmp) / "config")
            for pyc in list(Path(tmp).rglob("__pycache__")):
                shutil.rmtree(pyc, ignore_errors=True)
            (Path(tmp) / mutant["rel_file"]).write_text(new_src, encoding="utf-8")

            mrun = run_suite(Path(tmp), strict=True)
            new_failures = sorted(set(mrun["failed_test_ids"]) - set(baseline["failed_test_ids"]))
            killed = mrun["returncode"] != 0 and len(new_failures) > 0
            status = "killed" if killed else "survived"
            results.append({
                "id": mutant["id"],
                "description": mutant["description"],
                "target": mutant["rel_file"],
                "applied_patches": applied,
                "status": status,
                "mutant_returncode": mrun["returncode"],
                "mutant_failing_test_count": len(mrun["failed_test_ids"]),
                "newly_failed_tests": new_failures,
                "skip_count_baseline_vs_mutant": [baseline["skipped"], mrun["skipped"]],
            })
            (OUT_DIR / f"mutation_{mutant['id']}.log").write_text(mrun["output"], encoding="utf-8")
            print(f"[mutation] {mutant['id']}: {status.upper()} (新增抓出测试方法 {len(new_failures)} 个, 耗时 {mrun['duration_s']}s)", flush=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    applicable = [r for r in results if r["status"] in ("killed", "survived")]
    killed_n = sum(1 for r in applicable if r["status"] == "killed")
    survived_n = sum(1 for r in applicable if r["status"] == "survived")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "independence_note": "复核人与实现者为不同实体；未参与该护栏的编写与调试。变异仅在临时目录副本注入，未改动仓库源文件。",
        "command": "python tests/redteam/mutation_check.py",
        "baseline": {k: v for k, v in baseline.items() if k != "output"},
        "summary": {
            "total_defined": len(MUTANTS),
            "applicable": len(applicable),
            "killed": killed_n,
            "survived": survived_n,
            "not_ready_or_miss": len(results) - len(applicable),
            "mutation_score": round(killed_n / len(applicable), 3) if applicable else None,
        },
        "mutants": results,
    }
    out_json = OUT_DIR / "mutation_report.json"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[mutation] 报告已写入 {out_json}，汇总: {report['summary']}", flush=True)
    return 1 if survived_n > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
