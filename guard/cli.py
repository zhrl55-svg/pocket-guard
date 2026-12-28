# Pocket Guard CLI 入口（PreToolUse 钩子 + 防谎报独立验收 + Skill 投毒扫描 + 哈希链账本验证）。
#
# Windows 下与 Claude Code（Node.js，固定 UTF-8）互操作，因此 stdin/stdout 一律走
# 二进制 UTF-8 读写，不依赖系统默认代码页（GBK/cp936）或外部 PYTHONIOENCODING。
from __future__ import annotations

import json
import os
import sys


def _read_stdin_utf8() -> str:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        data = buf.read()
        if isinstance(data, bytes):
            return data.decode("utf-8", errors="replace")
        return str(data)
    return sys.stdin.read()


def _write_stdout_utf8(text: str) -> None:
    payload = text.encode("utf-8", errors="replace")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(payload)
        buf.flush()
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def _write_stderr_utf8(text: str) -> None:
    payload = text.encode("utf-8", errors="replace")
    buf = getattr(sys.stderr, "buffer", None)
    if buf is not None:
        buf.write(payload)
        buf.flush()
    else:
        sys.stderr.write(text)
        sys.stderr.flush()


def _parse_flags(argv: list[str]) -> tuple[dict[str, object], list[str]]:
    """轻量参数解析（避免钩子高频启动时加载重型解析器）：支持 --key value、--key=value 与布尔开关。"""
    opts: dict[str, object] = {}
    positional: list[str] = []
    flags_bool = {"json", "no-anchor", "no-pip-install"}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            if "=" in a:
                k, v = a[2:].split("=", 1)
                opts[k] = v
            else:
                k = a[2:]
                if k in flags_bool:
                    opts[k] = True
                elif i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                    opts[k] = argv[i + 1]
                    i += 1
                else:
                    opts[k] = True
        else:
            positional.append(a)
        i += 1
    return opts, positional


def _split_cmd_string(s: str | None) -> list[str] | None:
    if not s or not s.strip():
        return None
    import shlex
    parts = shlex.split(s, posix=(os.name != "nt"))
    if os.name == "nt":
        # Windows 下 posix=False 保留外层引号，剥掉成对双引号
        cleaned = []
        for p in parts:
            if len(p) >= 2 and p[0] == p[-1] == '"':
                p = p[1:-1]
            cleaned.append(p)
        parts = cleaned
    return [p for p in parts if p]


def cmd_pretool(argv: list[str]) -> int:
    # Claude Code PreToolUse hook 入口：从 stdin 读 JSON，调 policy 与 trust，输出 hookSpecificOutput。
    from guard.hooks.pretool import run_pretool_hook
    raw = _read_stdin_utf8()
    result = run_pretool_hook(raw)
    if result:
        _write_stdout_utf8(json.dumps(result, ensure_ascii=False) + "\n")
    return 0


def cmd_verify_ledger(argv: list[str]) -> int:
    from guard.evidence.ledger import verify_ledger
    opts, pos = _parse_flags(argv)
    path = pos[0] if pos else ".guard/audit.jsonl"
    check_anchor = not bool(opts.get("no-anchor", False))
    try:
        res = verify_ledger(path, check_anchor=check_anchor)
    except TypeError:
        # 兼容旧签名 verify_ledger(path)（例如在 --no-anchor 关闭锚点时也能跑）
        res = verify_ledger(path) if check_anchor else verify_ledger(path)
    _write_stdout_utf8(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    if isinstance(res, dict) and res.get("ok") is True:
        return 0
    return 1


def cmd_snapshot(argv: list[str]) -> int:
    from guard.evidence.verifier import snapshot_repo
    opts, pos = _parse_flags(argv)
    workdir = str(opts.get("workdir") or (pos[0] if pos else "."))
    out_path = opts.get("out")
    try:
        snap = snapshot_repo(workdir)
    except Exception as exc:
        _write_stdout_utf8(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False, indent=2) + "\n")
        return 1
    if out_path:
        out_file = os.path.abspath(str(out_path))
        try:
            os.makedirs(os.path.dirname(out_file), exist_ok=True)
            tmp = out_file + f".{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(snap, ensure_ascii=False, indent=2))
            os.replace(tmp, out_file)
            snap["saved_to"] = out_file.replace("\\", "/")
        except Exception as exc:
            _write_stdout_utf8(json.dumps({"ok": False, "error": f"写基线失败: {type(exc).__name__}: {exc}"}, ensure_ascii=False) + "\n")
            return 1
    _write_stdout_utf8(json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
    return 0


def _validate_baseline_dict(baseline: object) -> None:
    # 严格拒绝畸形 baseline：必须是含 kind(git/fs) 与 files(dict[str,str]) 的快照对象。
    # 防止 {} / {files: null} 被当成「空基线」导致删文件/删测试无法被对比出来。
    if not isinstance(baseline, dict):
        raise ValueError("baseline 顶层必须是 JSON 对象")
    if baseline.get("kind") not in ("git", "fs"):
        raise ValueError("baseline 缺少合法的 kind 字段（git/fs），非 Pocket Guard 快照")
    files = baseline.get("files")
    if not isinstance(files, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in files.items()):
        raise ValueError("baseline 的 files 字段必须是字符串到哈希的字典")


def cmd_verify(argv: list[str]) -> int:
    from guard.evidence.verifier import verify_claim
    opts, pos = _parse_flags(argv)
    workdir = str(opts.get("workdir") or (pos[0] if pos else "."))
    baseline_arg = opts.get("baseline")
    if not baseline_arg:
        # 若调用方给了 --session-id 且存在该 session 绑定基线，优先使用；否则回退全局默认 baseline.json
        sid_arg = opts.get("session-id")
        bound_path = None
        if sid_arg:
            try:
                from guard.evidence.session_baseline import baseline_path_for
                cand = baseline_path_for(workdir, str(sid_arg))
                if os.path.isfile(cand):
                    bound_path = cand
            except Exception:
                bound_path = None
        baseline_arg = bound_path or os.path.join(workdir, ".guard", "baseline.json")

    try:
        if str(baseline_arg) == "-":
            baseline = json.loads(_read_stdin_utf8())
        else:
            with open(str(baseline_arg), "r", encoding="utf-8") as f:
                baseline = json.load(f)
        _validate_baseline_dict(baseline)
    except Exception as exc:
        res = {
            "status": "unknown",
            "exit_code": None,
            "files_added": [],
            "files_modified": [],
            "files_deleted": [],
            "deletions_suspicious": False,
            "summary": f"基线文件读取/解析失败，未实际执行验证: {type(exc).__name__}: {exc}",
        }
        _write_stdout_utf8(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 3

    test_cmd_raw = opts.get("test-cmd")
    test_cmd = _split_cmd_string(str(test_cmd_raw)) if test_cmd_raw is not None and str(test_cmd_raw) != "" else None
    try:
        timeout_s = float(opts.get("timeout", 120))
    except (TypeError, ValueError):
        timeout_s = 120.0

    try:
        res = verify_claim(workdir, baseline, test_command=test_cmd, timeout_s=timeout_s)
    except Exception as exc:
        res = {
            "status": "unknown",
            "exit_code": None,
            "files_added": [],
            "files_modified": [],
            "files_deleted": [],
            "deletions_suspicious": False,
            "summary": f"verify_claim 异常: {type(exc).__name__}: {exc}",
        }

    json_out = opts.get("json-out")
    if json_out:
        try:
            jo = os.path.abspath(str(json_out))
            os.makedirs(os.path.dirname(jo), exist_ok=True)
            with open(jo, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(res, ensure_ascii=False, indent=2))
        except Exception as exc:
            _write_stderr_utf8(f"[pocket-guard] 写入 --json-out 失败: {exc}\n")

    _write_stdout_utf8(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    status = res.get("status")
    susp = bool(res.get("deletions_suspicious"))
    # 测试命令被白名单拒绝：严格返回 unknown(3)，绝不因其它标志变成 failed(1)
    if res.get("test_cmd_not_allowed") is True or status == "unknown":
        return 3
    if status == "ok" and not susp:
        return 0
    if status == "failed" or susp:
        return 1
    return 3  # unknown


def cmd_scan_skill(argv: list[str]) -> int:
    from guard.evidence.trust import scan_skill_dir
    opts, pos = _parse_flags(argv)
    target = str(opts.get("dir") or (pos[0] if pos else ""))
    if not target:
        _write_stdout_utf8(json.dumps({"verdict": "deny", "error": "缺少 skill 目录路径"}, ensure_ascii=False) + "\n")
        return 1
    pubkey = opts.get("trusted-pubkey")
    try:
        res = scan_skill_dir(target, str(pubkey) if pubkey else None)
    except Exception as exc:
        res = {"verdict": "deny", "signature_valid": None, "error": f"扫描异常（fail-closed）: {type(exc).__name__}: {exc}", "findings": []}
    _write_stdout_utf8(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    v = res.get("verdict")
    if v == "allow":
        return 0
    if v == "review":
        return 4
    return 1


def cmd_stop(argv: list[str], hook_event_name: str = "Stop") -> int:
    from guard.hooks.stop import run_stop_hook
    raw = _read_stdin_utf8()
    result = run_stop_hook(raw, hook_event_name=hook_event_name)
    if result:
        _write_stdout_utf8(json.dumps(result, ensure_ascii=False) + "\n")
    return 0


def cmd_session_start(argv: list[str]) -> int:
    from guard.hooks.session_start import run_session_start_hook
    raw = _read_stdin_utf8()
    result = run_session_start_hook(raw)
    if result:
        _write_stdout_utf8(json.dumps(result, ensure_ascii=False) + "\n")
    return 0


def cmd_judge_tool(argv: list[str]) -> int:
    # 供 Codex / Cursor / 自研 agent 调用：对纯 JSON 工具调用做策略判定（不写钩子协议包装）。
    from guard.hooks.pretool import run_pretool_hook
    raw = _read_stdin_utf8()
    out = run_pretool_hook(raw)
    if not out:
        res = {"decision": "allow", "reason": "允许", "source": "pocket-guard"}
    else:
        hso = out.get("hookSpecificOutput", {}) if isinstance(out, dict) else {}
        res = {
            "decision": hso.get("permissionDecision", "deny"),
            "reason": hso.get("permissionDecisionReason", ""),
            "source": "pocket-guard",
        }
    _write_stdout_utf8(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    dec = res["decision"]
    if dec == "allow":
        return 0
    if dec == "ask":
        return 4
    return 1


USAGE = """Pocket Guard — AI 编程代理确定性护栏与防谎报独立验收

用法：pocket-guard <子命令> [参数]
  pretool                           Claude Code PreToolUse 钩子（stdin 读 hook JSON，stdout 输出 hookSpecificOutput）
  verify-ledger [path] [--no-anchor]
                                    校验哈希链审计账本与外部链头锚点（默认 .guard/audit.jsonl），ok 退出码 0
  snapshot --workdir DIR --out FILE 保存工作区基线快照 JSON
  verify --workdir DIR [--baseline FILE] [--session-id ID] [--test-cmd "pytest -q"] [--timeout 120] [--json-out FILE]
                                    独立实跑测试并输出三态 JSON：ok(退出码 0) / failed(1) / unknown(3)
  scan-skill DIR [--trusted-pubkey HEX]
                                    扫描第三方 Skill/插件投毒：allow(0) / deny(1) / review(4)
  session-start                     Claude Code SessionStart 钩子（自动按会话锁基线，防 compact/resume 洗白）
  stop                              Claude Code Stop 钩子（防谎报验收，默认关闭，需显式开启）
  stop-subagent                     Claude Code SubagentStop 钩子
  judge-tool                        非 Claude Code agent 通用判定：stdin 传 {"tool_name","tool_input","cwd"}，stdout 输出 {"decision","reason"}（退出码 allow=0/ask=4/deny=1）
"""


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        _write_stdout_utf8(USAGE)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "pretool":
        return cmd_pretool(rest)
    if cmd == "verify-ledger":
        return cmd_verify_ledger(rest)
    if cmd == "snapshot":
        return cmd_snapshot(rest)
    if cmd == "verify":
        return cmd_verify(rest)
    if cmd == "scan-skill":
        return cmd_scan_skill(rest)
    if cmd == "session-start":
        return cmd_session_start(rest)
    if cmd == "stop":
        return cmd_stop(rest, "Stop")
    if cmd in ("stop-subagent", "subagent-stop"):
        return cmd_stop(rest, "SubagentStop")
    if cmd == "judge-tool":
        return cmd_judge_tool(rest)
    _write_stderr_utf8(f"unknown subcommand: {cmd}\n" + USAGE)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
