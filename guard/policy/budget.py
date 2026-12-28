"""纯函数预算闸：近窗口工具调用次数、子代理调用频率、会话累计时长。

约定的时间源：纯函数本身不读时钟，由调用方通过 budget_state["now_ts"] 注入；
若 budget_state 未提供 now_ts，则根据 record 中已有的最新 ts 计算跨度（仍可测出会话跨度与窗口峰值）。
"""
from __future__ import annotations

from typing import Any


def _as_float(val: Any) -> float | None:
    try:
        if val is None:
            return None
        return float(val)
    except (TypeError, ValueError):
        return None


def evaluate_budget(budget_state: dict | None, policy: dict, tool_name: str) -> tuple[str | None, str, str, str]:
    """返回 (decision_or_None, reason, rule_id, tag)。"""
    if not budget_state or not isinstance(budget_state, dict):
        return None

    budget_cfg = policy.get("budget", {})
    if not isinstance(budget_cfg, dict):
        return None
    if budget_cfg.get("enabled") is False or budget_state.get("enabled") is False:
        return None

    over_action = str(budget_cfg.get("over_limit_action", "deny"))
    if over_action not in ("deny", "ask"):
        over_action = "deny"

    calls = budget_state.get("calls") or budget_state.get("recent_calls") or []
    if not isinstance(calls, list):
        calls = []
    call_times: list[float] = []
    subagent_times: list[float] = []
    for c in calls:
        if isinstance(c, dict):
            ts = _as_float(c.get("ts", c.get("time")))
            tname = str(c.get("tool", c.get("tool_name", ""))).lower()
        else:
            ts = _as_float(c)
            tname = ""
        if ts is None:
            continue
        call_times.append(ts)
        if tname in ("task", "agent", "subagent"):
            subagent_times.append(ts)

    now_ts = _as_float(budget_state.get("now_ts", budget_state.get("now")))
    if now_ts is None and call_times:
        now_ts = max(call_times)
    if now_ts is None:
        now_ts = 0.0

    window_s = _as_float(budget_cfg.get("window_seconds", budget_state.get("window_seconds", 300))) or 300.0

    # 1. 窗口内工具调用总次数
    max_calls = budget_cfg.get("max_tool_calls_per_window", budget_cfg.get("max_calls_per_window"))
    if max_calls is not None:
        mc = _as_float(max_calls)
        if mc is not None and mc > 0:
            recent_count = sum(1 for t in call_times if now_ts - window_s <= t <= now_ts) + 1  # 含本次
            explicit_count = _as_float(budget_state.get("window_call_count"))
            if explicit_count is not None:
                recent_count = max(recent_count, int(explicit_count) + 1)
            if recent_count > mc:
                return (
                    over_action,
                    f"近 {int(window_s)} 秒工具调用次数达到 {recent_count} 次，超过预算上限 {int(mc)} 次（疑似循环空转/额度失控）",
                    "BUDGET_TOOL_CALL_RATE",
                    "budget_tool_calls",
                )

    # 2. 窗口内子代理调用次数
    max_sub = budget_cfg.get("max_subagent_calls_per_window")
    if max_sub is not None:
        ms = _as_float(max_sub)
        if ms is not None and ms > 0:
            tname = (tool_name or "").lower()
            cur_sub = 1 if tname in ("task", "agent", "subagent") else 0
            recent_sub = sum(1 for t in subagent_times if now_ts - window_s <= t <= now_ts) + cur_sub
            explicit_sub = _as_float(budget_state.get("subagent_call_count"))
            if explicit_sub is not None:
                recent_sub = max(recent_sub, int(explicit_sub) + cur_sub)
            if recent_sub > ms:
                return (
                    over_action,
                    f"近 {int(window_s)} 秒子代理调用达到 {recent_sub} 个，超过预算上限 {int(ms)} 个（防多代理并发失控）",
                    "BUDGET_SUBAGENT_RATE",
                    "budget_subagent",
                )

    # 2b. 并发运行中的子代理数
    max_conc = budget_cfg.get("max_concurrent_subagents")
    if max_conc is not None and tool_name and tool_name.lower() in ("task", "agent", "subagent"):
        mc_conc = _as_float(max_conc)
        running = _as_float(budget_state.get("active_subagents", budget_state.get("running_subagents")))
        if mc_conc and mc_conc > 0 and running is not None and running + 1 > mc_conc:
            return (
                over_action,
                f"当前活跃子代理 {int(running)} 个，再新增将超过并发上限 {int(mc_conc)} 个",
                "BUDGET_SUBAGENT_CONCURRENCY",
                "budget_subagent_concurrency",
            )

    # 3. 会话累计时长（优先显式字段，其次 start_ts 到 now_ts 的跨度）
    max_dur = _as_float(budget_cfg.get("max_session_duration_seconds"))
    if max_dur is not None and max_dur > 0:
        dur = _as_float(budget_state.get("session_duration_s", budget_state.get("elapsed_seconds")))
        start_ts = _as_float(budget_state.get("session_start_ts", budget_state.get("start_ts")))
        if start_ts is not None and now_ts and now_ts >= start_ts:
            dur = max(dur or 0.0, now_ts - start_ts)
        if dur is not None and dur > max_dur:
            return (
                over_action,
                f"会话累计运行时长 {int(dur)} 秒超过上限 {int(max_dur)} 秒（超时熔断）",
                "BUDGET_SESSION_DURATION",
                "budget_duration",
            )

    # 4. 累计 token / 成本估算预算（若预算状态里有跟踪值）
    max_tokens = _as_float(budget_cfg.get("max_total_tokens"))
    used_tokens = _as_float(budget_state.get("total_tokens", budget_state.get("tokens_used")))
    if max_tokens and max_tokens > 0 and used_tokens is not None and used_tokens > max_tokens:
        return (
            over_action,
            f"会话累计估算 token {int(used_tokens)} 超过预算上限 {int(max_tokens)}",
            "BUDGET_TOTAL_TOKENS",
            "budget_tokens",
        )

    return None
