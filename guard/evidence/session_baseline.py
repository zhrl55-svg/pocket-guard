"""SessionStart 会话级基线锁定。

防洗白纪律：
- 同一 session_id 一旦锁定基线，任何 source（含 startup/clear/resume/compact）都绝不覆盖。
- resume / compact 时若没有既有合法基线，拒绝新建（绝不用当前可能已脏的工作区 snapshot 冒充干净基线）。
- 基线文件已存在但损坏：拒绝覆盖已锁文件（fail-closed），交由用户人工处理。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone

from guard.evidence.ledger import append_event
from guard.evidence.verifier import snapshot_repo

_SAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]")
_MAX_SESSION_LEN = 128
_SAFE_ID_FULL_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def safe_session_id(session_id: str) -> str:
    """将 session_id 规范化为安全文件名（仅 [A-Za-z0-9._-]，非 . / ..，长度 <= 128）。

    原串含白名单外字符或发生截断时，追加 _<sha256(原始utf8)[:12]> 防止碰撞/串号。
    """
    if not isinstance(session_id, str):
        raise ValueError(f"session_id 必须是字符串，收到 {type(session_id).__name__}")
    stripped = session_id.strip()
    if not stripped or stripped in (".", ".."):
        raise ValueError(f"非法 session_id（为空或 '.'/'..'）: {session_id!r}")
    cleaned = _SAFE_CHARS_RE.sub("_", stripped)
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    digest_suffix = "_" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:12]
    need_hash = cleaned != stripped or len(cleaned) > _MAX_SESSION_LEN
    if need_hash:
        keep = _MAX_SESSION_LEN - len(digest_suffix)
        out = cleaned[:keep] + digest_suffix
    else:
        out = cleaned
    if not out or out in (".", "..") or not _SAFE_ID_FULL_RE.match(out) or len(out) > _MAX_SESSION_LEN:
        raise ValueError(f"session_id 规范化后仍不合法: {out!r}")
    return out


def baseline_path_for(cwd: str, session_id: str) -> str:
    """返回 <cwd>/.guard/baselines/<safe_session_id>.json（确保不越出 baselines 目录）。"""
    base_dir = os.path.realpath(os.path.abspath(os.path.join(cwd, ".guard", "baselines")))
    candidate = os.path.realpath(os.path.join(base_dir, safe_session_id(session_id) + ".json"))
    if os.path.dirname(candidate) != base_dir:
        raise ValueError(f"基线路径越出 .guard/baselines 目录: {candidate}")
    return candidate


def _is_valid_baseline_dict(data: object) -> bool:
    if not isinstance(data, dict):
        return False
    if data.get("kind") not in ("git", "fs"):
        return False
    files = data.get("files")
    return isinstance(files, dict)


def _read_existing_baseline(path: str) -> tuple[dict | None, bool]:
    """读取已有基线，返回 (baseline_or_None, exists)。

    exists=True 且 baseline=None 表示文件已存在但损坏（拒绝覆盖）。
    """
    if not os.path.exists(path):
        return None, False
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None, True
    if _is_valid_baseline_dict(data):
        return data, True
    return None, True


def _files_hash(files: dict) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()


def _atomic_write_json(path: str, payload: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _write_audit_safe(
    ledger_path: str,
    *,
    session_id: str,
    source: str,
    action: str,
    baseline_hash: str,
    decision: str,
    reason: str,
) -> str | None:
    try:
        append_event(ledger_path, {
            "kind": "session_baseline",
            "session_id": session_id,
            "source": source,
            "action": action,
            "baseline_hash": baseline_hash,
            "decision": decision,
            "reason": reason,
        })
        return None
    except Exception as e:
        return f"{type(e).__name__}: {e}"


def lock_session_baseline(
    cwd: str,
    session_id: str,
    source: str = "startup",
    ledger_path: str | None = None,
) -> dict:
    """在 SessionStart 时锁定会话基线（幂等、不覆盖、拒绝 compact/resume 洗白）。"""
    norm_source = str(source or "startup").strip().lower() or "startup"
    path = baseline_path_for(cwd, session_id)  # session_id 非法时在此抛 ValueError
    audit_target = ledger_path or os.path.join(cwd, ".guard", "audit.jsonl")

    existing, exists = _read_existing_baseline(path)
    is_resume_like = norm_source in ("resume", "compact")

    if existing is not None:
        action = "kept_existing"
        reason = f"已有合法会话基线，保持不覆盖（source={norm_source}）"
        b_hash = str(existing.get("baseline_hash") or _files_hash(existing["files"]))
        ok = True
        decision = "allow"
    elif exists:
        action = "rejected"
        reason = f"会话基线文件已存在但损坏/非合法基线，拒绝覆盖已锁文件: {path}"
        b_hash = ""
        ok = False
        decision = "deny"
    elif is_resume_like:
        action = "rejected"
        reason = f"{norm_source} 事件无既有会话基线，拒绝新建 snapshot 洗白（请人工核查或开启新会话）"
        b_hash = ""
        ok = False
        decision = "deny"
    else:
        snap = snapshot_repo(cwd)
        b_hash = _files_hash(snap["files"])
        payload = dict(snap)
        payload.update({
            "session_id": session_id,
            "baseline_hash": b_hash,
            "locked_source": norm_source,
            "baseline_created_source": norm_source,
            "locked_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        })
        # 写前再查一次，防止并发锁基线窗口内其它进程刚写入后被覆盖
        recheck, recheck_exists = _read_existing_baseline(path)
        if recheck is not None:
            action = "kept_existing"
            reason = "并发窗口内已有合法会话基线，保持不覆盖"
            b_hash = str(recheck.get("baseline_hash") or _files_hash(recheck["files"]))
            ok = True
            decision = "allow"
        elif recheck_exists:
            action = "rejected"
            reason = f"并发窗口内会话基线文件损坏，拒绝覆盖: {path}"
            b_hash = ""
            ok = False
            decision = "deny"
        else:
            _atomic_write_json(path, payload)
            action = "created"
            reason = f"新建会话基线（source={norm_source}）"
            ok = True
            decision = "allow"

    audit_error = _write_audit_safe(
        audit_target,
        session_id=session_id,
        source=norm_source,
        action=action,
        baseline_hash=b_hash,
        decision=decision,
        reason=reason,
    )
    return {
        "ok": ok,
        "action": action,
        "path": path,
        "baseline_hash": b_hash,
        "reason": reason,
        "audit_error": audit_error,
    }


def resolve_stop_baseline(
    cwd: str,
    session_id: str | None,
    explicit_baseline: str | None,
    require_baseline: bool,
) -> tuple[str | None, str]:
    """为 Stop 钩子解析应使用的基线文件路径，返回 (path_or_None, reason)。

    优先级：非默认的显式 baseline（存在）> 会话绑定基线（存在）
    > 默认全局 .guard/baseline.json（存在）> (None, reason)。
    """
    default_baseline = os.path.normcase(os.path.abspath(os.path.join(cwd, ".guard", "baseline.json")))

    if explicit_baseline:
        exp_abs = explicit_baseline if os.path.isabs(explicit_baseline) else os.path.join(cwd, explicit_baseline)
        exp_abs = os.path.abspath(exp_abs)
        if os.path.normcase(exp_abs) != default_baseline and os.path.isfile(exp_abs):
            return exp_abs, "使用显式指定的非默认基线文件"

    if session_id and str(session_id).strip():
        try:
            spath = baseline_path_for(cwd, str(session_id))
            if os.path.isfile(spath):
                return spath, "使用当前 session_id 绑定的会话基线"
        except ValueError:
            pass

    if os.path.isfile(default_baseline):
        return default_baseline, "回退使用全局默认基线 .guard/baseline.json"

    if require_baseline:
        return None, "未找到任何可用基线文件（已要求 require_baseline=true）"
    return None, "未找到显式/会话/全局基线文件（未强制 require_baseline）"
