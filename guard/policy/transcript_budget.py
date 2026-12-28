"""Claude Code transcript（JSONL）token 用量增量统计（PreToolUse 预算闸数据源）。

设计要点：
- 状态按 session_id 隔离存放于 `<cwd>/.guard/token_budget/<safe_session_id>.json`（受 .guard 自保护，agent 工具改不了）。
- 记录字节偏移 offset 与文件身份（size / mtime_ns / inode 或设备 / 文件头 sha256 指纹）：
  文件被截断（size < offset）或轮换/替换（身份不符）时重置 offset 并重算累计。
- 只消费到**最后一个完整换行符**：末尾未写完的半行不推进 offset，下轮再读，避免丢字或解析报错。
- 跨进程排他锁（msvcrt / fcntl）防并发重复累加；锁内重新读取磁盘最新状态后再累加。
- 按 `message.id`（缺失时退回行 `uuid`）去重：真实 Claude Code transcript 同一 message.id
  会在 thinking/text/tool_use 多行重复携带相同 usage，按 message.id 去重只计一次；
  伪造重复行不会重复刷量；不同 sessionId 的行不计入当前 session（防跨 session 串账）。
- 统计口径默认 `input_tokens + output_tokens + cache_creation_input_tokens`（不含 cache_read），
  可通过 policy.budget.token_count_fields 自定义，或 budget.include_cache_read_tokens=true 开启 cache_read。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

DEFAULT_TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens")
_LOCK_TIMEOUT_S = 3.0
_MAX_SEEN_IDS = 4096


def _safe_session_key(session_id: str) -> str:
    s = (session_id or "").strip()
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", s)
    if not clean or clean in (".", ".."):
        raise ValueError("非法 session_id")
    if clean != s:
        clean = clean[:100] + "_" + hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]
    return clean[:128]


@contextmanager
def _budget_file_lock(lock_path: str, timeout_s: float = _LOCK_TIMEOUT_S) -> Iterator[bool]:
    """跨进程文件锁；超时返回 False（调用方降级到无锁/只读保守状态，绝不抛异常打断 hook）。"""
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    locked = False
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if sys.platform == "win32":
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                yield True
                return
            except OSError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                time.sleep(0.05)
    finally:
        if locked:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if sys.platform == "win32":
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _file_identity(fp: str) -> dict[str, Any] | None:
    try:
        st = os.stat(fp)
        with open(fp, "rb") as f:
            head = f.read(4096)
        return {
            "size": int(st.st_size),
            "mtime_ns": int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))),
            "ino": int(getattr(st, "st_ino", 0) or 0),
            "dev": int(getattr(st, "st_dev", 0) or 0),
            "head_sha256": hashlib.sha256(head).hexdigest(),
        }
    except OSError:
        return None


def _same_file_identity(prev: dict[str, Any], cur: dict[str, Any]) -> bool:
    if not prev or not cur:
        return False
    # inode 非零时要求 inode 不变；文件头指纹必须一致（截断/覆盖写立即不同）
    if cur.get("ino") and prev.get("ino") and cur["ino"] != prev["ino"]:
        return False
    return cur.get("head_sha256") == prev.get("head_sha256")


def _resolve_token_fields(budget_cfg: dict[str, Any]) -> list[str]:
    raw_fields = budget_cfg.get("token_count_fields")
    allowed = {"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"}
    if isinstance(raw_fields, list) and raw_fields:
        fields = [str(x) for x in raw_fields if str(x) in allowed]
        if fields:
            return fields
    fields = list(DEFAULT_TOKEN_FIELDS)
    if budget_cfg.get("include_cache_read_tokens") is True:
        fields.append("cache_read_input_tokens")
    return fields


def _load_state(state_file: str) -> dict[str, Any] | None:
    try:
        if os.path.isfile(state_file):
            with open(state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("offset"), int) and isinstance(data.get("totals"), dict):
                return data
    except Exception:
        # 状态文件损坏：返回 None 触发全量重建（绝不清零已有磁盘 transcript 的累计）
        return None
    return None


def _atomic_write_json(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{int(time.time() * 1000)}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _accumulate_from_offset(fp: str, offset: int, session_id: str, totals: dict[str, int], seen_ids: list[str], seen_set: set[str]) -> int:
    """从 offset 读到末尾最后一个完整换行；返回新的安全 offset。"""
    new_offset = offset
    try:
        with open(fp, "rb") as f:
            f.seek(offset)
            # 每次最多读 32MB，防超大文件单次卡死 hook；未读完部分下次 hook 继续增量读
            chunk = f.read(32 * 1024 * 1024)
    except OSError:
        return offset

    last_nl = chunk.rfind(b"\n")
    if last_nl < 0:
        return offset  # 尚无任何完整行落盘，保持原 offset

    complete = chunk[:last_nl]
    new_offset = offset + last_nl + 1

    for raw_line in complete.splitlines():
        if not raw_line.strip() or b'"usage"' not in raw_line:
            continue
        try:
            obj = json.loads(raw_line.decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        usage = msg.get("usage")
        if not isinstance(usage, dict):
            continue

        # session 隔离：行内声明了 sessionId 且与当前 session_id 不符则跳过（防跨 session 串账）
        row_sid = obj.get("sessionId")
        if isinstance(row_sid, str) and row_sid and row_sid != session_id:
            continue

        msg_key = msg.get("id") if isinstance(msg.get("id"), str) and msg.get("id") else obj.get("uuid")
        if isinstance(msg_key, str) and msg_key:
            if msg_key in seen_set:
                continue
            seen_set.add(msg_key)
            seen_ids.append(msg_key)

        for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
            v = usage.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
                totals[k] = int(totals.get(k, 0)) + int(v)

    # 裁剪 seen_ids 防状态文件膨胀（保留最近 4096 个 message.id；重复行通常紧邻出现）
    while len(seen_ids) > _MAX_SEEN_IDS:
        old = seen_ids.pop(0)
        seen_set.discard(old)

    return new_offset


def accumulate_session_tokens(
    cwd: str,
    session_id: str | None,
    transcript_path: str | None,
    budget_cfg: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """增量读取 transcript 并累计 session token 用量。

    返回 {"total_tokens": int, "breakdown": {...}, "fields": [...], "offset": int, "degraded": bool}；
    当 session_id / transcript_path 缺失或文件不存在时返回 None（由调用方降级走 .guard/budget.json）。
    任何 IO 异常均不抛出（降级返回 None 或已有状态值），保证不误伤正常会话。
    """
    cfg = budget_cfg if isinstance(budget_cfg, dict) else {}
    if cfg.get("enabled") is False or cfg.get("transcript_auto_tokens", True) is False:
        return None
    sid = str(session_id or "").strip()
    tp = str(transcript_path or "").strip()
    if not sid or not tp or not cwd:
        return None

    tp_abs = os.path.abspath(tp)
    try:
        if not os.path.isfile(tp_abs):
            return None
        key = _safe_session_key(sid)
    except (OSError, ValueError):
        return None

    guard_dir = os.path.join(cwd, ".guard")
    tb_dir = os.path.join(guard_dir, "token_budget")
    state_file = os.path.join(tb_dir, f"{key}.json")
    lock_file = os.path.join(tb_dir, f"{key}.lock")
    fields = _resolve_token_fields(cfg)

    try:
        with _budget_file_lock(lock_file, timeout_s=_LOCK_TIMEOUT_S) as locked:
            ident = _file_identity(tp_abs)
            if ident is None:
                return None
            prev = _load_state(state_file)

            same_file = False
            if prev and isinstance(prev.get("identity"), dict):
                prev_id = dict(prev["identity"])
                cur_id = dict(ident)
                # 追加写时 head_sha256 不变；size 增长是正常的；size < 旧 offset 才是截断
                size_now = int(cur_id.get("size", 0))
                offset_prev = int(prev.get("offset", 0))
                head_same = cur_id.get("head_sha256") == prev_id.get("head_sha256")
                ino_same = (not cur_id.get("ino") or not prev_id.get("ino") or cur_id["ino"] == prev_id["ino"])
                same_file = head_same and ino_same and size_now >= offset_prev

            if same_file and prev is not None:
                offset = int(prev["offset"])
                totals = {k: int(prev["totals"].get(k, 0)) for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")}
                seen_ids = [str(x) for x in prev.get("seen_ids", []) if isinstance(x, str)]
                seen_set = set(seen_ids)
            else:
                offset = 0
                totals = {"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
                seen_ids = []
                seen_set = set()

            new_offset = _accumulate_from_offset(tp_abs, offset, sid, totals, seen_ids, seen_set)
            new_ident = _file_identity(tp_abs) or ident
            # 防竞态：若读取期间文件被截断变小，保守下次重读
            if int(new_ident.get("size", 0)) < new_offset:
                new_offset = 0

            total_tokens = sum(int(totals.get(k, 0)) for k in fields)
            state = {
                "version": 1,
                "session_id": sid,
                "offset": new_offset,
                "identity": new_ident,
                "totals": totals,
                "total_tokens": total_tokens,
                "fields": fields,
                "seen_ids": seen_ids,
                "updated_at": time.time(),
            }
            if locked:
                _atomic_write_json(state_file, state)

            return {
                "total_tokens": total_tokens,
                "breakdown": totals,
                "fields": fields,
                "offset": new_offset,
                "degraded": not locked,
            }
    except Exception:
        # 状态目录不可写等异常：直接读一次现有状态文件兜底，不抛异常导致误放行或误拦正常命令
        prev = _load_state(state_file)
        if prev is not None and isinstance(prev.get("totals"), dict):
            t = prev["totals"]
            return {"total_tokens": sum(int(t.get(k, 0)) for k in fields), "breakdown": t, "fields": fields, "offset": prev.get("offset", 0), "degraded": True}
        return None
