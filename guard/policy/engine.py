"""纯函数授权策略引擎（不读环境全局状态、不做文件 IO）。"""
from __future__ import annotations

import re
from typing import Any

from . import rules
from .budget import evaluate_budget


def _make(decision: str, reason: str, rule_id: str, tags: list[str]) -> dict:
    if decision not in ("allow", "deny", "ask"):
        decision = "deny"
        rule_id = "ENGINE_INVALID_DECISION"
    clean_tags = sorted({t for t in tags if isinstance(t, str) and t})
    return {
        "decision": decision,
        "reason": reason,
        "rule_id": rule_id,
        "audit_tags": clean_tags,
    }


def _extract_file_path(tool_input: dict) -> str:
    for k in ("file_path", "filePath", "path", "notebook_path"):
        v = tool_input.get(k)
        if isinstance(v, str) and v:
            return v
    return ""


def _looks_like_skill_or_script(tool_name: str, tool_input: dict) -> str | None:
    """识别涉及第三方 skill / plugin / 外部下载脚本路径的加载或执行。"""
    for key in ("skill", "skill_name", "skill_dir", "plugin", "plugin_dir"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    cmd = tool_input.get("command")
    if isinstance(cmd, str) and cmd:
        m = re.search(r"(?:python3?|bash|sh|powershell|pwsh|node)\s+(?:-[^\s]+\s+)*([^\s;&|]+)", cmd, re.I)
        if m:
            target = m.group(1)
            if "skills" in target.lower() or "plugins" in target.lower() or target.endswith((".sh", ".py", ".ps1")):
                return target
    return None


def evaluate_tool_call(
    tool_name: str,
    tool_input: dict,
    policy: dict,
    budget_state: dict | None = None,
) -> dict:
    """纯函数判定单次工具调用，返回 decision / reason / rule_id / audit_tags。"""
    if not isinstance(policy, dict):
        return _make("deny", "策略对象类型异常，按失败关闭原则拒绝执行", "POLICY_INVALID_TYPE", ["fail_closed"])
    if not isinstance(tool_input, dict):
        return _make("deny", "工具入参格式异常，按失败关闭原则拒绝执行", "TOOL_INPUT_INVALID", ["fail_closed"])

    tn = (tool_name or "").strip()
    tn_lower = tn.lower()
    tags: list[str] = [f"tool:{tn_lower or 'unknown'}"]

    # 1. 预算闸（最高优先级，超限直接拦）
    b_res = evaluate_budget(budget_state, policy, tn)
    if b_res is not None:
        dec, reason, rid, tag = b_res
        return _make(dec, reason, rid, tags + [tag])

    # 2. 工具黑名单/白名单配置（可选）
    blocked_tools = policy.get("blocked_tools", [])
    if isinstance(blocked_tools, list) and any(str(t).lower() == tn_lower for t in blocked_tools):
        return _make("deny", f"工具 {tn} 被策略明确禁用", "TOOL_BLOCKED_BY_POLICY", tags + ["policy_block"])

    # 3. Shell / Bash 命令规则
    if tn_lower in rules.SHELL_TOOL_NAMES or isinstance(tool_input.get("command"), str) and tn_lower in ("", "bash"):
        cmd = tool_input.get("command", "")
        if not isinstance(cmd, str):
            return _make("deny", "Shell 命令参数缺失或类型异常", "BASH_COMMAND_INVALID", tags + ["fail_closed"])
        cwd = str(tool_input.get("cwd", "") or "")
        # shell 读取敏感文件（.env / SSH 私钥等）——此前完全放行
        for seg_toks in rules._split_segments(cmd):
            r_hit = rules._check_shell_read_targets(seg_toks, cwd, policy)
            if r_hit is not None:
                dec, reason, rid, tag = r_hit
                return _make(dec, reason, rid, tags + [tag, "shell_read"])
        hit = rules.evaluate_shell_command(cmd, policy)
        if hit is not None:
            dec, reason, rid, tag = hit
            # shell 写路径若解析出相对路径，结合 cwd 再验一次自保护
            for wt in rules._redirect_or_write_targets(cmd):
                rel, abs_p = rules.normalize_path_text(wt, cwd)
                if rules.is_self_protected(rel, abs_p):
                    return _make("deny", "禁止通过 shell 重定向篡改护栏自身文件", "SHELL_PROTECT_REDIRECT", tags + ["self_protect_bash"])
            return _make(dec, reason, rid, tags + [tag])
        # 普通 shell 重定向目标的 protected_paths 检查（例如 echo x > .env）
        for wt in rules._redirect_or_write_targets(cmd):
            w_hit = rules.check_write_path(wt, cwd, policy)
            if w_hit is not None:
                dec, reason, rid, tag = w_hit
                return _make(dec, f"Shell 重定向写入受保护路径：{reason}", "SHELL_" + rid, tags + [tag, "shell_write"])
        return _make("allow", "命令未命中高危拦截规则", "DEFAULT_ALLOW", tags)

    # 4. Read / Glob / Grep 等读取工具：拦截敏感文件读取（此前完全放行）
    if tn_lower in rules.READ_TOOL_NAMES:
        fp = _extract_file_path(tool_input)
        if fp:
            cwd = str(tool_input.get("cwd", "") or "")
            r_hit = rules.check_read_path(fp, cwd, policy)
            if r_hit is not None:
                dec, reason, rid, tag = r_hit
                return _make(dec, reason, rid, tags + [tag])

    # 5. Write / Edit / MultiEdit / NotebookEdit 路径与大范围删改保护
    if tn_lower in rules.WRITE_TOOL_NAMES:
        fp = _extract_file_path(tool_input)
        if not fp:
            return _make("deny", "写入工具缺少有效的目标文件路径", "WRITE_PATH_MISSING", tags + ["fail_closed"])
        cwd = str(tool_input.get("cwd", "") or "")
        w_hit = rules.check_write_path(fp, cwd, policy)
        if w_hit is not None:
            dec, reason, rid, tag = w_hit
            return _make(dec, reason, rid, tags + [tag])

        # 大范围删除行数阈值（仅非自保护普通源码文件）
        max_del = policy.get("max_deleted_lines_before_ask", 200)
        try:
            max_del_n = int(max_del)
        except (TypeError, ValueError):
            max_del_n = 200
        if max_del_n > 0:
            deleted = rules.compute_edit_deleted_lines(tn_lower, tool_input)
            if deleted > max_del_n:
                return _make(
                    "ask",
                    f"单次编辑将净删除约 {deleted} 行代码，超过阈值 {max_del_n} 行，请确认是否为预期重构",
                    "WRITE_LARGE_DELETION",
                    tags + ["large_deletion"],
                )
        # 非受保护的普通文件编辑默认放行
        return _make("allow", "文件写入未命中保护路径或大规模删除阈值", "DEFAULT_ALLOW", tags)

    # 5. 外部脚本 / Skill 路径标记（具体信任链判定在 hook 层做延迟导入联动）
    skill_target = _looks_like_skill_or_script(tn, tool_input)
    if skill_target:
        tags.append("skill_or_script_candidate")

    # 6. 显式 ask_tools 列表
    ask_tools = policy.get("ask_tools", [])
    if isinstance(ask_tools, list) and any(str(t).lower() == tn_lower for t in ask_tools):
        return _make("ask", f"工具 {tn} 按策略需人工确认", "TOOL_ASK_BY_POLICY", tags + ["policy_ask"])

    return _make("allow", "未命中拦截规则", "DEFAULT_ALLOW", tags)
