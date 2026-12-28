# Claude Code SessionStart 钩子：会话启动/compact/resume 时自动锁定会话独立基线。
#
# 防洗白纪律：
# - startup / clear：首次为该 session_id 建立基线（同 session_id 已有基线绝不覆盖）。
# - resume / compact：只保留既有基线；若无既有基线绝不 snapshot 当前已改状态冒充干净基线。
# - SessionStart 输出仅使用 Claude Code 支持的 hookSpecificOutput（不返回 PretoolUse 专有字段），
#   基线锁定失败时不抛崩会话，而是写审计并在 stderr 明确提示（fail-safe 提示由 Stop require_baseline 兜底拦截）。
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def run_session_start_hook(raw_stdin: str) -> dict | None:
    """处理 SessionStart 钩子输入，返回供 stdout 输出的 dict 或 None。"""
    try:
        payload = json.loads(raw_stdin) if raw_stdin and raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("stdin 顶层非 JSON 对象")
    except Exception as exc:
        sys.stderr.write(f"[pocket-guard] SessionStart 输入非合法 JSON: {type(exc).__name__}\n")
        return None

    cwd = str(payload.get("cwd") or os.getcwd())
    session_id = str(payload.get("session_id") or "").strip()
    source = str(payload.get("source") or "startup").strip().lower()
    if not session_id or not os.path.isdir(cwd):
        return None
    if os.environ.get("POCKET_GUARD_DISABLE_SESSION_BASELINE", "").strip().lower() in ("1", "true", "yes", "on"):
        return None
    # 项目策略支持显式关闭 SessionStart 自动基线
    try:
        p_pol = Path(cwd) / ".guard" / "policy.json"
        if p_pol.is_file():
            pdata = json.loads(p_pol.read_text(encoding="utf-8"))
            if isinstance(pdata, dict) and isinstance(pdata.get("session_baseline"), dict):
                if pdata["session_baseline"].get("enabled") is False:
                    return None
    except Exception:
        pass

    from guard.evidence.session_baseline import lock_session_baseline

    try:
        res = lock_session_baseline(cwd=cwd, session_id=session_id, source=source)
    except Exception as exc:
        res = {"ok": False, "action": "error", "reason": f"{type(exc).__name__}: {exc}"}

    action = res.get("action", "unknown")
    ok = bool(res.get("ok"))
    if not ok:
        msg = f"[pocket-guard] SessionStart 基线未新建（source={source}, action={action}）：{res.get('reason', '')}\n"
        sys.stderr.buffer.write(msg.encode("utf-8", errors="replace")) if hasattr(sys.stderr, "buffer") else sys.stderr.write(msg)
        sys.stderr.flush()

    # 仅在确有新建立基线时输出简短上下文说明（Claude Code 支持 additionalContext），
    # 其余情况保持静默不干扰会话上下文。
    out: dict[str, Any] = {"hookSpecificOutput": {"hookEventName": "SessionStart"}}
    if ok and action == "created":
        out["hookSpecificOutput"]["additionalContext"] = (
            f"Pocket Guard 已为会话 {session_id} 锁定干净基线（.guard/baselines/，SHA-256 指纹 {str(res.get('baseline_hash', ''))[:16]}），"
            "后续 Stop/verify 将以此基线核验代码与测试是否被篡改。"
        )
    return out if ok and action == "created" else None
