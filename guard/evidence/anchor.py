"""账本外部链头锚点（防删账本/清空重建洗白）。

锚点存放在项目目录之外（默认 ~/.pocket-guard/anchors，可用参数或
环境变量 POCKET_GUARD_ANCHOR_DIR 覆盖），记录某本账本最近一次已确认的
链头 seq 与 entry_hash。攻击者即便删除或清空项目内的 audit.jsonl，
外部锚点仍留有「曾经写到第 N 条」的铁证。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone


def anchor_disabled() -> bool:
    """环境变量 POCKET_GUARD_DISABLE_ANCHOR=1 时关闭锚定（测试/特殊兼容场景）。"""
    return os.environ.get("POCKET_GUARD_DISABLE_ANCHOR", "").strip() == "1"


def normalize_ledger_path(ledger_path: str) -> str:
    """规范化账本绝对路径（Windows 下统一小写与正斜杠，保证写法不同哈希一致）。"""
    p = os.path.normcase(os.path.abspath(str(ledger_path)))
    if os.name == "nt":
        p = p.replace("\\", "/")
    return p


def resolve_anchor_dir(anchor_dir: str | None = None) -> str:
    """优先级：显式参数 > 环境变量 POCKET_GUARD_ANCHOR_DIR > ~/.pocket-guard/anchors。"""
    d = anchor_dir or os.environ.get("POCKET_GUARD_ANCHOR_DIR") or os.path.join(
        os.path.expanduser("~"), ".pocket-guard", "anchors"
    )
    return os.path.abspath(os.path.expanduser(str(d)))


def anchor_path_for(ledger_path: str, anchor_dir: str | None = None) -> str:
    """返回该账本对应的锚点文件路径：<sha256(规范化路径)前32位>.json。"""
    norm = normalize_ledger_path(ledger_path)
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]
    return os.path.join(resolve_anchor_dir(anchor_dir), f"{digest}.json")


def read_anchor(ledger_path: str, anchor_dir: str | None = None) -> tuple[dict | None, str | None]:
    """读取锚点文件，返回 (anchor_dict_or_None, error_or_None)。

    文件不存在或内容为 seq==0 的空占位 → (None, None)；
    JSON 损坏或字段类型非法 → (None, 错误说明)。
    """
    path = anchor_path_for(ledger_path, anchor_dir)
    if not os.path.isfile(path):
        return None, None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"
    if not isinstance(data, dict):
        return None, "锚点顶层不是 JSON 对象"
    seq = data.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        return None, f"锚点 seq 非法: {seq!r}"
    if seq == 0:
        return None, None
    if not isinstance(data.get("entry_hash"), str) or not data["entry_hash"]:
        return None, "锚点缺少合法 entry_hash"
    return data, None


def write_anchor(
    ledger_path: str,
    seq: int,
    entry_hash: str,
    anchor_dir: str | None = None,
) -> str:
    """原子写入锚点（tmp + fsync + os.replace），返回锚点路径。

    调用方（append_event）已在账本跨进程锁内串行化同一账本的写操作；
    临时文件名带 pid 与线程 id，避免跨进程临时文件互相踩踏。
    """
    a_dir = resolve_anchor_dir(anchor_dir)
    os.makedirs(a_dir, exist_ok=True)
    path = anchor_path_for(ledger_path, anchor_dir)
    payload = {
        "version": 1,
        "ledger_path": normalize_ledger_path(ledger_path),
        "seq": int(seq),
        "entry_hash": str(entry_hash),
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "ts_epoch": time.time(),
    }
    tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, ensure_ascii=False, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    return path
