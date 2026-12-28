#!/usr/bin/env python3
# Pocket Guard 一键接入 / 卸载 Claude Code 钩子脚本（核心实现）。
# 幂等、保留用户其它 hooks、写前备份、路径统一正斜杠、支持 --uninstall 干净移除。
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _safe_write(text: str, stream) -> None:
    """编码安全地写 stdout/stderr。

    英文 Windows 控制台默认编码是 cp1252，直接 print 中文会抛
    `UnicodeEncodeError: 'charmap' codec can't encode characters`，导致脚本崩溃。
    CI 实测（windows-latest cp1252）证实这一缺陷。这里优先走 UTF-8 buffer，
    若 stdout 无 buffer（如被重定向为 StringIO）则退化为按目标编码容错替换。
    """
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        try:
            buf.write(text.encode("utf-8", errors="replace"))
            buf.write(b"\n")
            buf.flush()
            return
        except (UnicodeEncodeError, OSError, ValueError):
            pass
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        stream.write(text.encode(encoding, errors="replace").decode(encoding, errors="replace") + "\n")
    except Exception:
        # 最后的兜底：丢掉非 ASCII，保证脚本本身不崩
        stream.write(text.encode("ascii", errors="replace").decode("ascii") + "\n")
    try:
        stream.flush()
    except Exception:
        pass


def safe_print(*args, file=None, sep=" ", end="\n"):
    text = sep.join(str(a) for a in args)
    if end and end != "\n":
        text = text + end.rstrip("\n")
    _safe_write(text, file if file is not None else sys.stdout)

# PreToolUse 钩子覆盖的工具：与 guard.policy.rules 的 READ_TOOL_NAMES / WRITE_TOOL_NAMES 保持一致。
# 必须包含读取工具，否则「读取 .env 拦截」对该工具完全失效（钩子根本不会被调用）。
PRETOOL_MATCHER = (
    "Bash|Write|Edit|MultiEdit|NotebookEdit"
    "|Read|Cat|View|Open|NotebookRead|ReadFile|read_file"
)

# 历史版本使用过的 matcher（不含读取工具），升级时需要清理其残留条目
_LEGACY_PRETOOL_MATCHERS = ("Bash|Write|Edit|MultiEdit|NotebookEdit",)


def _is_pg_hook_cmd(cmd: str) -> bool:
    if not isinstance(cmd, str):
        return False
    # 脚本安装路径：guard.cli 子命令
    if "guard.cli" in cmd:
        return any(m in cmd for m in ("guard.cli pretool", "guard.cli stop", "guard.cli session-start", "guard.hooks.pretool"))
    # 插件挂载路径：run_guard_hook.py 包装器
    if "run_guard_hook.py" in cmd:
        return True
    return False


def _strip_pg_hooks(settings: dict) -> dict:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return settings
    new_hooks = {}
    for event_name, groups in hooks.items():
        if not isinstance(groups, list):
            new_hooks[event_name] = groups
            continue
        kept_groups = []
        for g in groups:
            if not isinstance(g, dict) or not isinstance(g.get("hooks"), list):
                kept_groups.append(g)
                continue
            kept_h = [
                h for h in g["hooks"]
                if not (isinstance(h, dict) and isinstance(h.get("command"), str) and _is_pg_hook_cmd(h["command"]))
            ]
            if kept_h or not g["hooks"]:
                g2 = dict(g)
                g2["hooks"] = kept_h
                kept_groups.append(g2)
            # 若整组 hook 全被移除（只剩本工具的），连组一起删掉
        if kept_groups or not groups:
            new_hooks[event_name] = kept_groups
    settings["hooks"] = new_hooks
    return settings


def _quote_posix(p: Path | str) -> str:
    s = str(p).replace("\\", "/")
    if " " in s and not (s.startswith('"') and s.endswith('"')):
        return f'"{s}"'
    return s


def _hook_entry(command: str, timeout: int = 30) -> dict:
    return {"type": "command", "command": command, "timeout": timeout}


def _backup_settings(settings_file: Path) -> Path | None:
    if not settings_file.is_file():
        return None
    ts = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    bak = settings_file.with_name(settings_file.name + f".{ts}.bak")
    n = 0
    while bak.exists():
        n += 1
        bak = settings_file.with_name(settings_file.name + f".{ts}.{n}.bak")
    bak.write_bytes(settings_file.read_bytes())
    return bak


def _atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pocket Guard Claude Code 钩子一键安装/卸载")
    ap.add_argument("--target", "-t", default=".", help="目标项目目录（写入其 .claude/settings.json），默认当前目录")
    ap.add_argument("--python", dest="python_exe", default=sys.executable, help="用于运行 guard 的 Python 解释器路径")
    ap.add_argument("--no-pip-install", action="store_true", help="不自动执行 pip install，假定目标 python 已安装 pocket-guard")
    ap.add_argument("--enable-stop-verify", action="store_true", help="同时启用 Stop 钩子防谎报验收（默认关闭；自动一并挂载 SessionStart 锁基线）")
    ap.add_argument("--enable-session-baseline", action="store_true", help="单独挂载 SessionStart 自动锁基线钩子（不含 Stop 验收）")
    ap.add_argument("--no-session-baseline", action="store_true", help="配合 --enable-stop-verify：不自动挂载 SessionStart 基线钩子")
    ap.add_argument("--require-baseline", action="store_true", help="配合 --enable-stop-verify：开启 require_baseline，找不到对应基线时 Stop 直接拦截")
    ap.add_argument("--subagent-stop", action="store_true", help="启用 Stop 时也同时挂载 SubagentStop")
    ap.add_argument("--test-cmd", default="", help="Stop 防谎报验收实际运行的测试命令，例如 'pytest -q'")
    ap.add_argument("--timeout", type=int, default=120, help="Stop 测试命令超时秒数，默认 120")
    ap.add_argument("--block-on-unknown", choices=["true", "false"], default="true", help="测试超时/无测试命令时是否阻止结束（默认 true）")
    ap.add_argument("--uninstall", action="store_true", help="从目标项目移除 Pocket Guard 钩子（保留用户其它 hooks 与权限配置）")
    ap.add_argument("--uninstall-package", action="store_true", help="配合 --uninstall：同时用 pip 卸载 pocket-guard 包")
    args = ap.parse_args(argv)

    target = Path(args.target).resolve()
    if not target.is_dir():
        safe_print(f"[pocket-guard] 错误：目标项目目录不存在: {target}", file=sys.stderr)
        return 2

    py_path = Path(args.python_exe).resolve() if args.python_exe else Path(sys.executable)
    claude_dir = target / ".claude"
    settings_file = claude_dir / "settings.json"
    verify_cfg_file = target / ".guard" / "verify-on-stop.json"

    if args.uninstall:
        changed = False
        if settings_file.is_file():
            try:
                settings = json.loads(settings_file.read_text(encoding="utf-8"))
            except Exception as exc:
                safe_print(f"[pocket-guard] 错误：settings.json 损坏，拒绝盲目覆盖: {exc}", file=sys.stderr)
                return 1
            if not isinstance(settings, dict):
                safe_print("[pocket-guard] 错误：settings.json 顶层不是对象", file=sys.stderr)
                return 1
            cleaned = _strip_pg_hooks(json.loads(json.dumps(settings)))
            if not cleaned.get("hooks"):
                cleaned.pop("hooks", None)
            if cleaned != settings:
                _backup_settings(settings_file)
                _atomic_write_json(settings_file, cleaned)
                changed = True
        if verify_cfg_file.is_file():
            try:
                cfg = json.loads(verify_cfg_file.read_text(encoding="utf-8"))
            except Exception:
                cfg = {}
            if isinstance(cfg, dict) and cfg.get("installed_by") == "pocket-guard":
                verify_cfg_file.unlink()
                changed = True
        if args.uninstall_package:
            subprocess.run([str(py_path), "-m", "pip", "uninstall", "-y", "pocket-guard"], check=False)
        safe_print(f"[pocket-guard] 卸载完成（{'已清理钩子配置' if changed else '原本未安装本工具钩子'}）: {settings_file}")
        return 0

    # 安装：先确保目标 python 环境已安装 guard 包（除非 --no-pip-install）
    if not args.no_pip_install:
        src_dir = str(HERE)
        proc = subprocess.run([str(py_path), "-m", "pip", "install", src_dir], capture_output=True, text=True)
        if proc.returncode != 0:
            safe_print(f"[pocket-guard] pip install {src_dir} 失败（fail-closed，未写入 settings）：\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
            return 1

    settings: dict = {}
    if settings_file.is_file():
        try:
            settings = json.loads(settings_file.read_text(encoding="utf-8"))
        except Exception as exc:
            safe_print(f"[pocket-guard] 错误：现有 settings.json 不是合法 JSON，未做任何修改: {exc}", file=sys.stderr)
            return 1
        if not isinstance(settings, dict):
            safe_print("[pocket-guard] 错误：settings.json 顶层不是 JSON 对象，未做任何修改", file=sys.stderr)
            return 1

    cleaned = _strip_pg_hooks(json.loads(json.dumps(settings)))
    hooks = cleaned.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        safe_print("[pocket-guard] 错误：settings.json 中 hooks 字段类型异常", file=sys.stderr)
        return 1

    py_posix = _quote_posix(py_path.as_posix())
    pretool_cmd = f"{py_posix} -B -m guard.cli pretool"

    def ensure_hook(event: str, matcher: str, cmd: str, timeout: int) -> None:
        groups = hooks.setdefault(event, [])
        if not isinstance(groups, list):
            raise ValueError(f"settings.json 的 hooks.{event} 不是数组，无法安全合并")
        # 先移除本工具在旧 matcher 下的残留条目（升级场景），避免同一钩子挂多份
        for g in groups:
            if isinstance(g, dict) and isinstance(g.get("hooks"), list) and g.get("matcher") in _LEGACY_PRETOOL_MATCHERS:
                g["hooks"] = [
                    h for h in g["hooks"]
                    if not (isinstance(h, dict) and isinstance(h.get("command"), str) and _is_pg_hook_cmd(h["command"]))
                ]
        # 清理掉清空后的空组
        groups[:] = [
            g for g in groups
            if not (isinstance(g, dict) and isinstance(g.get("hooks"), list)
                    and not g["hooks"] and g.get("matcher") in _LEGACY_PRETOOL_MATCHERS)
        ]
        for g in groups:
            if isinstance(g, dict) and g.get("matcher", "") == matcher and isinstance(g.get("hooks"), list):
                # 幂等：已有相同命令则不再追加
                cmds = [h.get("command") for h in g["hooks"] if isinstance(h, dict)]
                if cmd not in cmds:
                    g["hooks"].append(_hook_entry(cmd, timeout))
                return
        groups.append({"matcher": matcher, "hooks": [_hook_entry(cmd, timeout)]})

    ensure_hook("PreToolUse", PRETOOL_MATCHER, pretool_cmd, 30)

    # 在开启 Stop 验收或显式 --enable-session-baseline 时挂载 SessionStart（除非 --no-session-baseline）
    want_session_baseline = (
        args.enable_session_baseline
        or (args.enable_stop_verify and not args.no_session_baseline)
    ) and not args.no_session_baseline
    if want_session_baseline:
        ss_cmd = f"{py_posix} -B -m guard.cli session-start"
        ensure_hook("SessionStart", "", ss_cmd, 30)

    if args.enable_stop_verify:
        stop_cmd = f"{py_posix} -B -m guard.cli stop"
        ensure_hook("Stop", "", stop_cmd, max(30, args.timeout + 15))
        if args.subagent_stop:
            ensure_hook("SubagentStop", "", f"{py_posix} -B -m guard.cli stop-subagent", max(30, args.timeout + 15))
        if not args.test_cmd.strip():
            safe_print("[pocket-guard] 错误：--enable-stop-verify 必须同时通过 --test-cmd 指定实际测试命令（否则 fail-closed 只会一直报 unknown）", file=sys.stderr)
            return 2
        verify_cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_payload = {
            "installed_by": "pocket-guard",
            "enabled": True,
            "test_command": args.test_cmd,
            "timeout_s": args.timeout,
            "block_on_unknown": args.block_on_unknown == "true",
            "baseline_path": ".guard/baseline.json",
        }
        if args.require_baseline:
            cfg_payload["require_baseline"] = True
        _atomic_write_json(verify_cfg_file, cfg_payload)

    if cleaned != settings and settings_file.is_file():
        bak = _backup_settings(settings_file)
        safe_print(f"[pocket-guard] 已备份原配置到: {bak}")
    _atomic_write_json(settings_file, cleaned)
    safe_print(f"[pocket-guard] 安装成功: {settings_file}")
    safe_print(f"[pocket-guard] PreToolUse 命令: {pretool_cmd}")
    safe_print(f"[pocket-guard] 卸载命令: python \"{Path(__file__).resolve().as_posix()}\" --target \"{target.as_posix()}\" --uninstall")
    safe_print("[pocket-guard] 提醒：改测试文件默认 ask；护栏策略损坏 fail-closed deny；开启 Stop 验收后请先运行 pocket-guard snapshot --workdir . --out .guard/baseline.json 再让 agent 干活。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
