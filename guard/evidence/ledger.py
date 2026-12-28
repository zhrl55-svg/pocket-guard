"""Append-only JSONL 哈希链审计账本。

纪律（沿用 pocket-agent AuditLedger）：
- 追加即写链：seq 从 1 单调递增，首条 prev_hash=""，其余 prev_hash=上一条 entry_hash。
- entry_hash = SHA-256(canonical_json(entry 去掉 entry_hash 字段))。
- 进程内按规范化路径加锁 + 跨进程 `.lock` 文件锁 + O_APPEND 写入 + fsync。
- 任何读尾/写盘/同步失败一律抛异常（fail-closed），绝不吞错或跳过坏行继续写。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

from guard.evidence.anchor import (
    anchor_disabled,
    anchor_path_for,
    read_anchor,
    write_anchor,
)

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

GENESIS_PREV_HASH = ""
_LOCK_TIMEOUT_S = 15.0
_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}


def _canonical_bytes(obj: dict) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def compute_entry_hash(entry: dict) -> str:
    """对排除 entry_hash 后的 entry 计算 SHA-256（与 verify_ledger 完全同一口径）。"""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _path_lock(abs_path: str) -> threading.RLock:
    with _LOCKS_GUARD:
        lock = _PATH_LOCKS.get(abs_path)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[abs_path] = lock
        return lock


class _FileLock:
    """跨进程排他文件锁（锁在独立 `<log>.lock` 文件上，不锁数据文件本身）。"""

    def __init__(self, log_path: str, timeout_s: float = _LOCK_TIMEOUT_S):
        self.lock_path = os.path.abspath(log_path) + ".lock"
        self.timeout_s = timeout_s
        self._fd: int | None = None

    def __enter__(self):
        os.makedirs(os.path.dirname(self.lock_path) or ".", exist_ok=True)
        self._fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o644)
        deadline = time.monotonic() + self.timeout_s
        try:
            while True:
                try:
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    if sys.platform == "win32":
                        msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return self
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"获取账本文件锁超时: {self.lock_path}")
                    time.sleep(0.05)
        except BaseException:
            os.close(self._fd)
            self._fd = None
            raise

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            try:
                os.lseek(self._fd, 0, os.SEEK_SET)
                if sys.platform == "win32":
                    msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None


def _read_last_record_unlocked(abs_path: str) -> dict | None:
    """在持锁状态下读取最后一条非空记录；文件尾不完整或末行损坏则抛异常（拒绝在坏尾上续写）。"""
    if not os.path.exists(abs_path):
        return None
    with open(abs_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return None
        window = min(size, 256 * 1024)
        f.seek(size - window)
        tail_bytes = f.read(window)
    if not tail_bytes.endswith(b"\n"):
        raise ValueError(f"账本尾部缺少换行（疑似半行写入），拒绝追加: {abs_path}")
    lines = [ln for ln in tail_bytes.splitlines() if ln.strip()]
    if not lines:
        # 文件只有空白字符
        return None
    try:
        last = json.loads(lines[-1].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"账本末行 JSON 损坏，拒绝追加: {abs_path}: {e}") from e
    if not isinstance(last, dict) or not isinstance(last.get("seq"), int) or isinstance(last.get("seq"), bool):
        raise ValueError(f"账本末行缺少合法 seq，拒绝追加: {abs_path}")
    if not isinstance(last.get("entry_hash"), str) or not last["entry_hash"]:
        raise ValueError(f"账本末行缺少 entry_hash，拒绝追加: {abs_path}")
    return last


def _entry_hash_at_seq_unlocked(abs_path: str, target_seq: int) -> str | None:
    """在持锁状态下读取第 target_seq 条记录的 entry_hash（用于核对落后于账本的锚点）。"""
    seq = 0
    with open(abs_path, "rb") as f:
        for raw_line in f:
            if not raw_line.strip():
                continue
            seq += 1
            if seq == target_seq:
                try:
                    rec = json.loads(raw_line.decode("utf-8"))
                    return rec.get("entry_hash") if isinstance(rec, dict) else None
                except Exception:
                    return None
            if seq > target_seq:
                break
    return None


def append_event(log_path: str, event: dict, anchor_dir: str | None = None) -> dict:
    """向 append-only JSONL 账本追加一条事件，计算 prev_hash 与 entry_hash (SHA-256)。
    返回写入后的完整 event（含 seq, ts, prev_hash, entry_hash）。
    写盘失败必须抛异常（绝不静默吞掉），调用方据此 fail-closed。
    持有账本锁期间同步校验并更新项目外链头锚点（防删账本重建洗白）。
    """
    if not isinstance(event, dict):
        raise TypeError(f"event 必须是 dict，收到 {type(event).__name__}")
    abs_path = os.path.abspath(log_path)
    # 先验证业务字段可 JSON 序列化（不含 NaN），再进入加锁写盘阶段
    json.dumps(event, ensure_ascii=False, allow_nan=False)

    os.makedirs(os.path.dirname(abs_path) or ".", exist_ok=True)
    with _path_lock(abs_path):
        with _FileLock(abs_path):
            last = _read_last_record_unlocked(abs_path)
            seq = 1 if last is None else int(last["seq"]) + 1
            prev_hash = GENESIS_PREV_HASH if last is None else last["entry_hash"]

            use_anchor = not anchor_disabled()
            if use_anchor:
                anchor, a_err = read_anchor(abs_path, anchor_dir)
                if a_err is not None:
                    raise RuntimeError(f"账本外部锚点损坏，fail-closed 拒绝追加: {a_err}")
                if anchor is not None:
                    a_seq = int(anchor["seq"])
                    a_hash = anchor["entry_hash"]
                    if last is None or seq == 1:
                        raise RuntimeError(
                            f"检测到账本被删除或清空重建（外部锚点已有 seq={a_seq} 链头），拒绝追加洗白: {abs_path}"
                        )
                    last_seq = int(last["seq"])
                    if a_seq > last_seq:
                        raise RuntimeError(
                            f"锚点链头（seq={a_seq}）超前于账本末尾（seq={last_seq}），账本疑似被回退/截断，拒绝追加"
                        )
                    if a_seq == last_seq:
                        if not hmac.compare_digest(a_hash, str(last["entry_hash"])):
                            raise RuntimeError(
                                f"账本末尾哈希与外部锚点不一致（seq={a_seq}），疑似账本被篡改重建，拒绝追加"
                            )
                    else:
                        # 崩溃恢复容忍：账本已落盘但锚点尚未更新，核对锚点位置记录哈希一致后允许追平
                        at_hash = _entry_hash_at_seq_unlocked(abs_path, a_seq)
                        if at_hash is None or not hmac.compare_digest(a_hash, at_hash):
                            raise RuntimeError(
                                f"账本第 {a_seq} 条哈希与外部锚点不符（疑似历史被改写），拒绝追加"
                            )

            entry = dict(event)
            # 系统字段以账本生成值为准，调用方伪造 seq/prev_hash/entry_hash 一律覆盖
            entry["seq"] = seq
            entry["ts"] = _utc_now_iso()
            entry["prev_hash"] = prev_hash
            entry["entry_hash"] = compute_entry_hash(entry)
            line = _canonical_bytes(entry) + b"\n"

            flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(abs_path, flags, 0o644)
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError(f"os.write 返回异常写入字节数 {written}")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)

            if use_anchor:
                write_anchor(abs_path, seq, entry["entry_hash"], anchor_dir)
            return dict(entry)


def verify_ledger(
    log_path: str,
    check_anchor: bool = True,
    anchor_dir: str | None = None,
) -> dict:
    """校验整条哈希链及外部链头锚点。

    返回 {"ok": bool, "count": int, "first_bad_seq": int | None, "reason": str, "anchor_ok": bool | None}。
    语义约定（详见 docs/guard/evidence-design.md）：
    - 文件不存在：ok=False, count=0, first_bad_seq=None。
    - 空文件（或仅空白行）：无有效锚点时 ok=True, count=0, first_bad_seq=None。
    - 断链时 count 为断点前已校验通过的条数，first_bad_seq 为断点处的物理预期序号（从 1 开始）。
    - check_anchor=False 或 POCKET_GUARD_DISABLE_ANCHOR=1 时跳过锚点校验（anchor_ok=None）。
    """
    abs_path = os.path.abspath(log_path)
    if not os.path.isfile(abs_path):
        return {
            "ok": False,
            "count": 0,
            "first_bad_seq": None,
            "reason": f"ledger file not found: {log_path}",
            "anchor_ok": None,
        }

    prev_hash = GENESIS_PREV_HASH
    expected_seq = 1
    valid_count = 0
    hashes: list[str] = []
    try:
        with open(abs_path, "rb") as f:
            for raw_line in f:
                if not raw_line.strip():
                    continue
                physical_no = expected_seq
                try:
                    line = raw_line.decode("utf-8")
                    rec = json.loads(line)
                except (UnicodeDecodeError, json.JSONDecodeError) as e:
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": physical_no,
                        "reason": f"第 {physical_no} 条记录不是合法 UTF-8 JSON: {e}",
                        "anchor_ok": None,
                    }
                if not isinstance(rec, dict):
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": physical_no,
                        "reason": f"第 {physical_no} 行不是 JSON 对象",
                        "anchor_ok": None,
                    }
                seq_val = rec.get("seq")
                if not isinstance(seq_val, int) or isinstance(seq_val, bool) or seq_val != expected_seq:
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": physical_no,
                        "reason": f"seq 不连续: 期望 {expected_seq}，实际 {seq_val!r}",
                        "anchor_ok": None,
                    }
                got_prev = rec.get("prev_hash")
                if got_prev != prev_hash:
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": expected_seq,
                        "reason": f"prev_hash 链接断裂 at seq {expected_seq}: 期望 {prev_hash!r}，实际 {got_prev!r}",
                        "anchor_ok": None,
                    }
                got_hash = rec.get("entry_hash")
                if not isinstance(got_hash, str):
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": expected_seq,
                        "reason": f"entry_hash 缺失或非字符串 at seq {expected_seq}",
                        "anchor_ok": None,
                    }
                try:
                    calc_hash = compute_entry_hash(rec)
                except (TypeError, ValueError) as e:
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": expected_seq,
                        "reason": f"entry 无法规范化序列化 at seq {expected_seq}: {e}",
                        "anchor_ok": None,
                    }
                if not hmac.compare_digest(calc_hash, got_hash):
                    return {
                        "ok": False,
                        "count": valid_count,
                        "first_bad_seq": expected_seq,
                        "reason": f"entry_hash 重算不符（内容被篡改）at seq {expected_seq}: 期望 {calc_hash}，实际 {got_hash}",
                        "anchor_ok": None,
                    }
                prev_hash = got_hash
                hashes.append(got_hash)
                expected_seq += 1
                valid_count += 1
    except OSError as e:
        return {
            "ok": False,
            "count": valid_count,
            "first_bad_seq": expected_seq,
            "reason": f"读取账本失败: {e}",
            "anchor_ok": None,
        }

    result = {
        "ok": True,
        "count": valid_count,
        "first_bad_seq": None,
        "reason": "ok" if valid_count else "ok (empty ledger)",
        "anchor_ok": None,
    }
    if not check_anchor or anchor_disabled():
        return result

    anchor, a_err = read_anchor(abs_path, anchor_dir)
    if a_err is not None:
        result.update(ok=False, anchor_ok=False, reason=f"anchor_corrupt: 外部锚点损坏或不可读: {a_err}")
        return result

    if valid_count == 0:
        if anchor is not None and int(anchor["seq"]) > 0:
            result.update(
                ok=False,
                anchor_ok=False,
                reason=f"外部锚点显示账本曾有 {anchor['seq']} 条记录，但当前账本为空（账本被清空重建）",
            )
            return result
        result["anchor_ok"] = True
        return result

    if anchor is None:
        result.update(
            ok=False,
            anchor_ok=False,
            reason="anchor_missing: 账本非空但外部锚点缺失，可能被整体替换/重建",
        )
        return result

    a_seq = int(anchor["seq"])
    if a_seq > valid_count or not hmac.compare_digest(anchor["entry_hash"], hashes[a_seq - 1]):
        result.update(
            ok=False,
            anchor_ok=False,
            reason=(
                f"anchor_mismatch: 外部锚点链头（seq={a_seq}）超出账本条数（count={valid_count}）"
                "或与账本对应位置哈希不符（疑似截断/回退/重建）"
            ),
        )
        return result

    # anchor.seq <= count 且对应位置哈希一致：兼容锚点落后账本的崩溃恢复窗口
    result["anchor_ok"] = True
    return result


def read_tail(log_path: str, n: int = 20) -> list[dict]:
    """读取账本最后 n 条非空记录（解析为 dict）。文件不存在返回 []；坏行抛 ValueError。"""
    if n <= 0:
        return []
    abs_path = os.path.abspath(log_path)
    if not os.path.isfile(abs_path):
        return []
    non_empty: list[bytes] = []
    with open(abs_path, "rb") as f:
        for raw_line in f:
            if raw_line.strip():
                non_empty.append(raw_line)
    out: list[dict] = []
    for raw_line in non_empty[-n:]:
        try:
            obj = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError(f"账本含损坏行: {e}") from e
        if not isinstance(obj, dict):
            raise ValueError("账本行不是 JSON 对象")
        out.append(obj)
    return out
