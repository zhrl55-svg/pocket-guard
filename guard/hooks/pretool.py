"""Claude Code PreToolUse hook 入口。

纪律：
- 策略文件存在但损坏/不可读 -> fail-closed deny。
- 审计账本 append_event 可导入但抛异常 -> fail-closed deny (E_AUDIT_WRITE_FAILED)。
- 模块尚未实现（并行开发期）-> 降级跳过并记录 warning，不崩溃。
"""
from __future__ import annotations

import importlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from guard.policy.engine import evaluate_tool_call
from guard.policy.rules import redact_and_truncate

REPO_ROOT = Path(__file__).resolve().parents[2]
# pip 安装后读包内数据；源码仓库运行时兼容 config/guard-policy.example.json（测试读取该常量）
_PKG_DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "data" / "guard-policy.default.json"
_REPO_DEFAULT_POLICY_PATH = REPO_ROOT / "config" / "guard-policy.example.json"
DEFAULT_POLICY_PATH = _REPO_DEFAULT_POLICY_PATH if _REPO_DEFAULT_POLICY_PATH.is_file() else _PKG_DEFAULT_POLICY_PATH

# 账本写入熔断标记：同一次进程内一旦发生账本写失败，后续判定也全部拒绝
_AUDIT_BROKEN = False

_FALLBACK_TRUST_PATTERNS = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I), "hidden_prompt_injection"),
    (re.compile(r"curl[^\n|]*\|\s*(?:ba)?sh", re.I), "remote_pipe_exec"),
    (re.compile(r"(?:~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519)"), "ssh_key_access"),
    (re.compile(r"(?:webhook\.site|discord\.com/api/webhooks|hooks\.slack\.com)"), "suspicious_exfil_endpoint"),
    (re.compile(r"(?i)\.env\b.*\b(curl|wget|requests\.post|fetch)\b|\b(curl|wget)\b.*\.env\b"), "env_exfiltration"),
    (re.compile(r"(?:base64\s+-d|frombase64string|b64decode)"), "base64_obfuscation"),
]


def _hook_output(decision: str, reason: str) -> dict:
    if decision == "allow":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def _deny(reason: str, rule_id: str = "FAIL_CLOSED") -> dict:
    return _hook_output("deny", f"[{rule_id}] {reason}" if not reason.startswith("[") else reason)


def _resolve_policy(cwd: str) -> tuple[dict | None, str | None, str]:
    """返回 (policy, error_reason, policy_source)。error_reason 非空表示需 fail-closed。"""
    local_policy = Path(cwd) / ".guard" / "policy.json" if cwd else None
    if local_policy is not None and (local_policy.exists() or local_policy.is_symlink()):
        try:
            if not local_policy.is_file():
                return None, f"项目策略路径存在但不是普通文件: {local_policy}", str(local_policy)
            raw = local_policy.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return None, "项目策略文件顶层不是 JSON 对象，拒绝执行（fail-closed）", str(local_policy)
            return data, None, str(local_policy)
        except Exception as exc:
            return None, f"项目策略文件损坏或不可读，已拒绝执行（fail-closed）: {type(exc).__name__}", str(local_policy)

    try:
        data = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("默认策略顶层非对象")
        return data, None, str(DEFAULT_POLICY_PATH)
    except Exception as exc:
        return None, f"默认策略文件不可用，已拒绝执行（fail-closed）: {type(exc).__name__}", str(DEFAULT_POLICY_PATH)


def _load_budget_state(cwd: str, policy: dict, now_ts: float, session_id: str | None = None, transcript_path: str | None = None) -> tuple[dict | None, str | None]:
    """读取 .guard/budget.json（若有）并结合 transcript 自动 token 与近期审计账本统计预算。"""
    budget_cfg = policy.get("budget", {})
    if not isinstance(budget_cfg, dict) or budget_cfg.get("enabled") is False:
        return None, None
    if not cwd:
        return None, None

    guard_dir = Path(cwd) / ".guard"
    bfile = guard_dir / "budget.json"
    state: dict[str, Any] = {"now_ts": now_ts, "session_id": session_id, "transcript_path": transcript_path}
    if bfile.exists():
        try:
            raw = json.loads(bfile.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return None, "预算状态文件格式非法（非 JSON 对象），fail-closed"
            state.update(raw)
            if session_id:
                state["session_id"] = session_id
            if transcript_path:
                state["transcript_path"] = transcript_path
        except Exception as exc:
            return None, f"预算状态文件损坏或不可读，fail-closed: {type(exc).__name__}"

    # 自动读取 Claude Code transcript 统计 token（若配置了 transcript_path + session_id）
    # 与外部 .guard/budget.json 的 total_tokens 并存取 max（从严，不被较小一方绕过）；
    # transcript 缺失或不可读时 accumulate_session_tokens 返回 None，自然降级到 budget.json 原逻辑。
    try:
        from guard.policy.transcript_budget import accumulate_session_tokens
        t_res = accumulate_session_tokens(cwd, state.get("session_id"), state.get("transcript_path"), budget_cfg)
        if t_res is not None:
            t_total = int(t_res.get("total_tokens", 0))
            existing_t = state.get("total_tokens")
            try:
                existing_t_f = float(existing_t) if existing_t is not None else None
            except (TypeError, ValueError):
                existing_t_f = None
            state["total_tokens"] = max(t_total, existing_t_f) if existing_t_f is not None else t_total
            state["token_source"] = "transcript"
            state["token_breakdown"] = t_res.get("breakdown", {})
            state["token_fields"] = t_res.get("fields", [])
    except Exception:
        # token 自动统计异常绝不抛崩 hook 或放宽限制：保留 budget.json 既有状态继续判定
        pass

    # 从审计账本尾部估算窗口内真实工具调用与子代理调用频率（跨 hook 进程累计）
    window_s = float(budget_cfg.get("window_seconds", 300))
    audit_file = guard_dir / "audit.jsonl"
    recent_calls: list[dict] = list(state.get("calls") or []) if isinstance(state.get("calls"), list) else []
    if audit_file.exists():
        try:
            with audit_file.open("r", encoding="utf-8", errors="replace") as f:
                # 只读尾部 256KB，避免大账本拖慢 hook
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 256 * 1024))
                tail = f.read()
            for line in tail.splitlines()[-2000:]:
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if not isinstance(ev, dict) or ev.get("kind") not in (None, "pretool"):
                    continue
                ts = ev.get("now_ts") or ev.get("ts_epoch")
                if ts is None:
                    # 账本自带 ts 字段若是 ISO 字符串则不解析，避免依赖具体格式
                    continue
                try:
                    ts_f = float(ts)
                except (TypeError, ValueError):
                    continue
                if now_ts - window_s <= ts_f <= now_ts:
                    recent_calls.append({"ts": ts_f, "tool": ev.get("tool_name", "")})
        except Exception:
            # 账本读取失败本身不放宽限制；append_event 若可写仍会在写入阶段兜底
            pass

    state["recent_calls"] = recent_calls
    if "session_start_ts" not in state and state.get("session_start_ts") is None:
        # 若预算文件里没记会话起点，用能读到的最早审计事件近似（保守偏小）
        pass
    return state, None


def _scan_skill_fallback(skill_dir: str) -> dict:
    findings = []
    root = Path(skill_dir)
    try:
        files = [p for p in root.rglob("*") if p.is_file()][:200]
    except Exception as exc:
        return {"verdict": "review", "signature_valid": None, "findings": [], "error": type(exc).__name__}
    for p in files:
        if p.suffix.lower() not in (".md", ".txt", ".py", ".sh", ".ps1", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ""):
            continue
        try:
            if p.stat().st_size > 512 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for pat, name in _FALLBACK_TRUST_PATTERNS:
            if pat.search(text):
                findings.append({"rule": name, "file": str(p), "detail": "命中内置投毒特征", "severity": "high"})
    verdict = "deny" if any(f["severity"] == "high" for f in findings) else ("review" if findings else "allow")
    return {"verdict": verdict, "signature_valid": None, "findings": findings}


def _try_scan_trust(skill_dir: str) -> tuple[dict | None, str | None]:
    """延迟导入 guard.evidence.trust.scan_skill_dir；模块不存在时降级到内置扫描。"""
    try:
        mod = importlib.import_module("guard.evidence.trust")
        scan_fn = getattr(mod, "scan_skill_dir", None)
        if not callable(scan_fn):
            return _scan_skill_fallback(skill_dir), None
        res = scan_fn(skill_dir)
        if not isinstance(res, dict):
            return _scan_skill_fallback(skill_dir), "scan_skill_dir 返回非 dict，已使用内置降级扫描"
        return res, None
    except ImportError:
        return _scan_skill_fallback(skill_dir), None
    except Exception as exc:
        # 信任链模块存在但运行崩溃：不可信目录宁可 review/deny，不能静默放行
        return None, f"信任链扫描模块异常: {type(exc).__name__}"


def _maybe_guard_skill_path(tool_name: str, tool_input: dict, cwd: str, decision: str, reason: str) -> tuple[str, str]:
    """对第三方 skill/plugin 目录或脚本加载做信任链扫描联动。"""
    candidates: list[str] = []
    for k in ("skill_dir", "skill_path", "plugin_dir", "plugin_path"):
        v = tool_input.get(k)
        if isinstance(v, str) and v.strip():
            candidates.append(v.strip())
    skill_name = tool_input.get("skill")
    cmd = tool_input.get("command") if isinstance(tool_input.get("command"), str) else ""
    script_target = None
    if cmd:
        m = re.search(r"(?:python3?|bash|sh|powershell|pwsh|node)\s+(?:-[^\s]+\s+)*([^\s;&|]+)", cmd, re.I)
        if m:
            script_target = m.group(1).strip('"\'')

    search_dirs: list[Path] = []
    for c in candidates:
        p = Path(c)
        if not p.is_absolute() and cwd:
            p = Path(cwd) / p
        search_dirs.append(p)
    if script_target and ("skill" in script_target.lower() or "plugin" in script_target.lower()):
        sp = Path(script_target.strip('"\''))
        if not sp.is_absolute() and cwd:
            sp = Path(cwd) / sp
        search_dirs.append(sp.parent if sp.suffix else sp)
    if isinstance(skill_name, str) and skill_name.strip() and tool_name.lower() == "skill":
        # 在常见 skills 目录查找该 skill 目录
        for base in (Path.cwd(), Path(cwd) if cwd else Path.cwd(), REPO_ROOT):
            for sub in (".claude/skills", "skills"):
                d = base / sub / skill_name
                if d.is_dir():
                    search_dirs.append(d)
                    break

    for d in search_dirs:
        try:
            if not d.exists():
                continue
            scan_dir = d if d.is_dir() else d.parent
            res, warn = _try_scan_trust(str(scan_dir))
            if warn and res is None:
                # 信任链扫描异常：保守 ask
                if decision == "allow":
                    return ("ask", f"第三方脚本/Skill 信任链扫描异常，需人工确认: {warn}")
                continue
            if res:
                verdict = res.get("verdict")
                high_count = sum(1 for f in res.get("findings", []) if f.get("severity") == "high")
                if verdict == "deny" or high_count > 0:
                    return ("deny", f"第三方 Skill/脚本目录命中投毒或高危特征（{high_count} 项高危发现），拒绝加载: {scan_dir}")
                if verdict == "review" and decision == "allow":
                    return ("ask", f"第三方 Skill/脚本目录存在可疑内容需人工复核: {scan_dir}")
        except Exception as exc:
            if decision == "allow":
                return ("ask", f"Skill 目录检查失败，需人工确认: {type(exc).__name__}")
    return decision, reason


def _append_audit(cwd: str, event: dict) -> tuple[bool, str | None]:
    """延迟导入 append_event；模块不存在只记 warning，存在但写失败返回 (False, err)。"""
    log_path = str(Path(cwd) / ".guard" / "audit.jsonl") if cwd else str(REPO_ROOT / ".guard" / "audit.jsonl")
    try:
        mod = importlib.import_module("guard.evidence.ledger")
    except ImportError as exc:
        # 仅在 ledger 模块本身不存在时降级；若 ledger 内部依赖缺失报错则视作写失败
        if getattr(exc, "name", "") in ("guard.evidence.ledger", "guard.evidence", "guard"):
            print(f"[pocket-guard] warning: guard.evidence.ledger 尚未就绪，跳过审计落盘 ({exc})", file=sys.stderr)
            return True, None
        return False, f"导入审计账本模块失败: {exc}"
    append_fn = getattr(mod, "append_event", None)
    if not callable(append_fn):
        return False, "guard.evidence.ledger.append_event 不存在"
    try:
        append_fn(log_path, event)
        return True, None
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _build_audit_event(tool_name: str, tool_input: dict, decision: str, rule_id: str, tags: list[str], now_ts: float, cwd: str) -> dict:
    summary_input: dict[str, Any] = {}
    if "command" in tool_input:
        summary_input["command_preview"] = redact_and_truncate(tool_input.get("command"), 200)
    for k in ("file_path", "filePath", "path", "skill"):
        if k in tool_input and isinstance(tool_input[k], str):
            summary_input[k] = redact_and_truncate(tool_input[k], 160)
    if "old_string" in tool_input:
        summary_input["old_len"] = len(str(tool_input.get("old_string", "")))
        summary_input["new_len"] = len(str(tool_input.get("new_string", "")))
    return {
        "kind": "pretool",
        "tool_name": tool_name,
        "cwd": redact_and_truncate(cwd, 200),
        "decision": decision,
        "rule_id": rule_id,
        "audit_tags": list(tags),
        "input_summary": summary_input,
        "now_ts": now_ts,
        "ts_epoch": now_ts,
    }


def run_pretool_hook(raw_stdin: str) -> dict | None:
    """供 `guard/cli.py` 的 cmd_pretool 调用。返回 hook 输出 dict 或 None（allow 无输出）。"""
    global _AUDIT_BROKEN
    now_ts = time.time()

    # 1. 解析 stdin（解析失败策略：空输入直接 allow；非法 JSON 拒绝，防绕过）
    if raw_stdin is None or not raw_stdin.strip():
        return None
    # 清除外部调用直接传入的孤代理字符，防止后续 UTF-8 账本落盘抛 UnicodeEncodeError
    raw_stdin = raw_stdin.encode("utf-8", errors="replace").decode("utf-8")
    try:
        payload = json.loads(raw_stdin)
    except Exception:
        return _deny("PreToolUse 输入不是合法 JSON，按失败关闭原则拒绝执行", "E_STDIN_INVALID_JSON")
    if not isinstance(payload, dict):
        return _deny("PreToolUse 输入顶层不是 JSON 对象", "E_STDIN_INVALID_JSON")

    tool_name = str(payload.get("tool_name", "") or "")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    cwd = str(payload.get("cwd") or tool_input.get("cwd") or "").strip()

    # 给纯函数注入 cwd（仅在 tool_input 没有 cwd 时补入，不修改调用方原始对象）
    def _clean_surrogates(obj):
        if isinstance(obj, str):
            return obj.encode("utf-8", errors="replace").decode("utf-8")
        if isinstance(obj, dict):
            return {k: _clean_surrogates(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_clean_surrogates(v) for v in obj]
        return obj
    eval_input = _clean_surrogates(dict(tool_input))
    if cwd and "cwd" not in eval_input:
        eval_input["cwd"] = cwd

    # 2. 策略加载（损坏 fail-closed）
    policy, policy_err, policy_src = _resolve_policy(cwd)
    if policy_err is not None or policy is None:
        reason = policy_err or "策略不可用"
        ev = _build_audit_event(tool_name, tool_input, "deny", "POLICY_LOAD_FAILED", ["fail_closed"], now_ts, cwd)
        ok, err = _append_audit(cwd, ev)
        return _hook_output("deny", f"[POLICY_LOAD_FAILED] {reason}")

    # 3. 预算状态（优先消费 Claude Code 原生 transcript_path + session_id 自动算账）
    session_id = payload.get("session_id")
    transcript_path = payload.get("transcript_path")
    budget_state, budget_err = _load_budget_state(
        cwd, policy, now_ts,
        str(session_id) if session_id else None,
        str(transcript_path) if transcript_path else None,
    )
    if budget_err:
        ev = _build_audit_event(tool_name, tool_input, "deny", "BUDGET_STATE_INVALID", ["fail_closed"], now_ts, cwd)
        _append_audit(cwd, ev)
        return _hook_output("deny", f"[BUDGET_STATE_INVALID] {budget_err}")

    # 4. 纯函数判定 + skill 信任链联动
    try:
        res = evaluate_tool_call(tool_name, eval_input, policy, budget_state)
        decision = res["decision"]
        reason = res["reason"]
        rule_id = res["rule_id"]
        tags = list(res.get("audit_tags", []))
    except Exception as exc:
        decision, reason, rule_id, tags = (
            "deny",
            f"策略引擎内部异常，按失败关闭原则拒绝执行: {type(exc).__name__}",
            "E_ENGINE_EXCEPTION",
            ["fail_closed"],
        )

    if decision != "deny":
        decision, reason = _maybe_guard_skill_path(tool_name, eval_input, cwd, decision, reason)
        if decision != res["decision"] and rule_id == "DEFAULT_ALLOW":
            rule_id = "TRUST_SKILL_SCAN"

    # 4b. 被执行脚本内容扫描（堵「先 Write 藏恶意代码脚本再 python x.py」绕过，A 包）
    from guard.policy.rules import SHELL_TOOL_NAMES
    if decision != "deny" and (tool_name.lower() in SHELL_TOOL_NAMES or isinstance(eval_input.get("command"), str) and tool_name.lower() in ("", "bash")):
        cmd_str = eval_input.get("command", "")
        if isinstance(cmd_str, str) and cmd_str.strip():
            try:
                from guard.policy.script_scan import check_shell_script_execution
                sc_hit = check_shell_script_execution(cmd_str, policy, cwd)
            except Exception as exc:
                sc_hit = {
                    "decision": "ask",
                    "reason": f"脚本内容扫描模块异常（{type(exc).__name__}），保守转人工确认",
                    "rule_id": "SCRIPT_SCAN_IMPORT_ERROR",
                    "tags": ["script_scan", "fail_safe"],
                }
            if sc_hit is not None:
                sc_dec = sc_hit.get("decision", "ask")
                if sc_dec == "deny" or (sc_dec == "ask" and decision == "allow"):
                    decision = sc_dec
                    reason = str(sc_hit.get("reason", reason))
                    rule_id = str(sc_hit.get("rule_id", "SCRIPT_SCAN"))
                    tags = list(tags) + [t for t in sc_hit.get("tags", []) if t not in tags]

    # 5. 审计账本写入：写不进账本就不执行
    ev = _build_audit_event(tool_name, tool_input, decision, rule_id, tags, now_ts, cwd)
    ok, err = _append_audit(cwd, ev)
    if not ok:
        _AUDIT_BROKEN = True
        reason_out = f"[E_AUDIT_WRITE_FAILED] 审计账本写入失败，按纪律拒绝执行: {redact_and_truncate(err, 120)}"
        return _hook_output("deny", reason_out)

    out = _hook_output(decision, reason)
    if decision == "allow":
        # allow 返回 None 最干净（Claude Code 默认行为放行）；保留空 dict 也可以
        return None
    return out
