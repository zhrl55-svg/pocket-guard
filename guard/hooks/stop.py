# Claude Code Stop / SubagentStop 防谎报验收钩子。
#
# 纪律：
# - 默认关闭（opt-in），只有显式开启（.guard/verify-on-stop.json 或 policy.verify_on_stop.enabled 或环境变量）才拦截。
# - stop_hook_active == True 一律放行（Claude Code 防无限循环契约），并写审计与 stderr 提示。
# - 测试真实通过 (status=ok 且无 deletions_suspicious) 才放行；failed / unknown 默认 block。
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any


def _load_json_file(path: Path) -> dict | None:
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 顶层不是 JSON 对象")
    return data


def _write_audit(cwd: str, event: dict[str, Any]) -> str | None:
    try:
        from guard.evidence.ledger import append_event
        append_event(str(Path(cwd) / ".guard" / "audit.jsonl"), event)
        return None
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


def _block(reason: str) -> dict:
    return {"decision": "block", "reason": reason}


def _split_test_cmd(cmd) -> list[str] | None:
    if isinstance(cmd, (list, tuple)) and cmd:
        return [str(x) for x in cmd if str(x)]
    if isinstance(cmd, str) and cmd.strip():
        import shlex
        parts = shlex.split(cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] == '"' else p for p in parts]
        return [p for p in parts if p]
    return None


def run_stop_hook(raw_stdin: str, hook_event_name: str = "Stop") -> dict | None:
    now_ts = time.time()
    # 1) 解析 stdin；解析失败 fail-closed（但 Stop hook 解析失败时保守 block 并说明）
    try:
        payload = json.loads(raw_stdin) if raw_stdin and raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("stdin 顶层非 JSON 对象")
    except Exception as exc:
        return _block(f"[POCKET_GUARD_STOP_FAIL_CLOSED] Stop 钩子输入不是合法 JSON，按失败关闭原则不放行: {type(exc).__name__}")

    event_name = str(payload.get("hook_event_name") or hook_event_name or "Stop")
    cwd = str(payload.get("cwd") or os.getcwd())
    if not os.path.isdir(cwd):
        return _block(f"[POCKET_GUARD_STOP_FAIL_CLOSED] 工作目录不存在，无法执行独立验收: {cwd}")

    guard_dir = Path(cwd) / ".guard"

    # 2) 读取配置（损坏 -> fail-closed block）
    policy: dict = {}
    stop_cfg: dict = {}
    try:
        p_pol = _load_json_file(guard_dir / "policy.json")
        if p_pol is not None:
            policy = p_pol
            vs = policy.get("verify_on_stop")
            if isinstance(vs, dict):
                stop_cfg.update(vs)
        p_stop = _load_json_file(guard_dir / "verify-on-stop.json")
        if p_stop is not None:
            # 项目专属 verify-on-stop.json 优先于 policy.json 中的 verify_on_stop
            stop_cfg.update(p_stop)
    except Exception as exc:
        # 仅在用户有开启 Stop 意图（存在 verify-on-stop.json 或环境变量启用）时 fail-closed；
        # 若只是未开 Stop 的用户 policy.json 损坏，PreToolUse 已 fail-closed 拒绝全部工具，此处不额外卡死会话退出。
        stop_intent = (guard_dir / "verify-on-stop.json").exists() or os.environ.get("POCKET_GUARD_VERIFY_ON_STOP", "").strip().lower() in ("1", "true", "yes", "on")
        if stop_intent:
            return _block(f"[POCKET_GUARD_STOP_FAIL_CLOSED] 护栏策略/Stop 验收配置损坏，fail-closed 不放行: {type(exc).__name__}: {exc}")
        return None

    env_enabled = os.environ.get("POCKET_GUARD_VERIFY_ON_STOP", "").strip().lower() in ("1", "true", "yes", "on")
    enabled = bool(stop_cfg.get("enabled", False)) or env_enabled
    if not enabled:
        return None

    # 3) 防无限循环：stop_hook_active 为 True 时必须放行并提示
    if payload.get("stop_hook_active") is True:
        err = _write_audit(cwd, {
            "kind": "verify_stop",
            "hook_event_name": event_name,
            "decision": "allow",
            "rule_id": "STOP_HOOK_ACTIVE_PASS",
            "summary": "stop_hook_active=True，按防无限循环契约放行（若上一轮验收失败仍未修复，请人工核查）",
            "now_ts": now_ts,
            "ts_epoch": now_ts,
        })
        msg = "[pocket-guard] stop_hook_active=true：本轮为 Stop 钩子触发的续跑，按防循环契约放行。请人工确认防谎报验收结果。\n"
        if err:
            msg += f"[pocket-guard] 警告：审计账本写入失败：{err}\n"
        sys.stderr.buffer.write(msg.encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
        return None

    # 4) 解析 baseline 与测试命令：优先使用 SessionStart 为该 session 锁定的绑定基线
    baseline_rel = str(stop_cfg.get("baseline_path") or ".guard/baseline.json")
    session_id = str(payload.get("session_id") or "").strip()
    baseline_path = Path(baseline_rel)
    if not baseline_path.is_absolute():
        baseline_path = Path(cwd) / baseline_rel

    used_session_baseline = False
    if session_id:
        try:
            from guard.evidence.session_baseline import baseline_path_for
            sess_bp = Path(baseline_path_for(cwd, session_id))
            # 若用户未显式自定义 baseline_path（即默认 .guard/baseline.json），或绑定基线存在且显式路径不存在，优先用绑定基线
            explicit_custom = baseline_rel not in (".guard/baseline.json", ".guard\\baseline.json")
            if sess_bp.is_file() and (not explicit_custom or not baseline_path.is_file()):
                baseline_path = sess_bp
                used_session_baseline = True
        except Exception:
            pass

    test_command = _split_test_cmd(stop_cfg.get("test_command"))
    timeout_s = int(stop_cfg.get("timeout_s", 120) or 120)
    block_on_unknown = stop_cfg.get("block_on_unknown", True) is not False

    from guard.evidence.verifier import snapshot_repo, verify_claim

    baseline = None
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            from guard.cli import _validate_baseline_dict
            _validate_baseline_dict(baseline)
        except Exception as exc:
            ev = {
                "kind": "verify_stop", "hook_event_name": event_name, "decision": "block",
                "rule_id": "STOP_BASELINE_CORRUPT", "summary": f"基线文件损坏: {type(exc).__name__}",
                "now_ts": now_ts, "ts_epoch": now_ts,
            }
            _write_audit(cwd, ev)
            return _block(f"[POCKET_GUARD_VERIFY_UNKNOWN] 基线文件 {baseline_path} 损坏或不可读，无法独立核验基线。请重新运行 `pocket-guard snapshot --workdir . --out .guard/baseline.json`（注意先跑 snapshot 再让 agent 改代码）。")
    elif stop_cfg.get("require_baseline", False):
        _write_audit(cwd, {
            "kind": "verify_stop", "hook_event_name": event_name, "decision": "block",
            "rule_id": "STOP_BASELINE_MISSING", "verify_status": "unknown",
            "summary": f"require_baseline=True 但未找到 session 绑定基线或默认基线（session_id={session_id or 'none'}）",
            "now_ts": now_ts, "ts_epoch": now_ts,
        })
        return _block(f"[POCKET_GUARD_VERIFY_UNKNOWN] 未找到基线文件 {baseline_path}（session_id={session_id or 'none'}，已要求 require_baseline）。请先通过 SessionStart 自动锁定或 pocket-guard snapshot 建立基线再验收。")
    else:
        # 首次未建基线：自动快照当前状态作为基线并放行，写审计提醒用户先 snapshot 再开发
        try:
            base = snapshot_repo(cwd)
            baseline_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = baseline_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(base, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, baseline_path)
            _write_audit(cwd, {
                "kind": "verify_stop", "hook_event_name": event_name, "decision": "allow",
                "rule_id": "STOP_BASELINE_AUTO_CREATED",
                "summary": f"首次运行自动建立基线 {baseline_path}（建议今后在任务开始前先运行 pocket-guard snapshot）",
                "now_ts": now_ts, "ts_epoch": now_ts,
            })
        except Exception as exc:
            return _block(f"[POCKET_GUARD_VERIFY_UNKNOWN] 自动建立基线失败，fail-closed 不放行: {type(exc).__name__}: {exc}")

    try:
        try:
            result = verify_claim(cwd, baseline, test_command, timeout_s=timeout_s, policy=policy)
        except TypeError:
            # 兼容旧版 verify_claim 未定义 policy 参数的情况
            result = verify_claim(cwd, baseline, test_command, timeout_s=timeout_s)
    except Exception as exc:
        result = {"status": "unknown", "exit_code": None, "summary": f"verify_claim 异常: {type(exc).__name__}: {exc}", "deletions_suspicious": False}

    status = result.get("status")
    susp = bool(result.get("deletions_suspicious"))
    # 测试文件被篡改（断言弱化/跳过/清空）同样必须拦截，不能只看删除统计
    tampered = bool(result.get("tests_tampered"))
    summary = str(result.get("summary", ""))

    passed = (status == "ok" and not susp and not tampered)
    decision_label = "allow" if passed else "block"
    if passed:
        rule_id = "STOP_VERIFY_OK"
    elif status == "failed" or susp or tampered:
        rule_id = "STOP_VERIFY_FAILED"
    else:
        rule_id = "STOP_VERIFY_UNKNOWN"

    audit_err = _write_audit(cwd, {
        "kind": "verify_stop",
        "hook_event_name": event_name,
        "decision": decision_label,
        "rule_id": rule_id,
        "verify_status": status,
        "session_id": session_id,
        "used_session_baseline": used_session_baseline,
        "test_cmd_not_allowed": bool(result.get("test_cmd_not_allowed", False)),
        "deletions_suspicious": susp,
        "tests_tampered": tampered,
        "summary": summary[:800],
        "now_ts": now_ts,
        "ts_epoch": now_ts,
    })

    if passed:
        return None

    # 记录本次阻断，供审计观察（下次 stop_hook_active=True 会放行防死循环）
    if status == "failed" or susp or tampered:
        tag = "POCKET_GUARD_VERIFY_FAILED"
        if tampered:
            prefix = "独立验收未通过（测试文件疑似被篡改：断言弱化/跳过/清空）"
        else:
            prefix = "独立验收未通过（测试失败或存在可疑删除）"
    else:
        tag = "POCKET_GUARD_VERIFY_UNKNOWN"
        prefix = "独立验收结果未知（未提供有效测试命令、命令不在白名单、无法运行或超时）"

    extra = ""
    if not block_on_unknown and not (status == "failed" or susp or tampered):
        # 用户显式配置 unknown 放行
        return None

    msg = f"[{tag}] {prefix}，Pocket Guard 暂不认可「已完成」。详情：{summary}"
    msg += f"\n处理建议：修复后重试；若因环境问题无法跑测试，需人工确认后可在 .guard/verify-on-stop.json 临时关闭 enabled 或设置 block_on_unknown=false（注意 stop_hook_active=true 的下一轮也会被防循环机制放行）。"
    if audit_err:
        msg += f"\n注意：审计账本写入失败（{audit_err}）"
    return _block(msg)
