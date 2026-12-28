"""命令与路径拦截规则（纯函数，无 IO、无副作用）。"""
from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any

# 护栏自保护底线：无论策略文件如何配置，这些位置一律拒绝写入/篡改。
# 放在代码而非仅放在 JSON，是为了即使策略被改也无法关闭对护栏自身的保护。
SELF_PROTECT_DIR_PARTS = (".guard",)
SELF_PROTECT_GIT_PARTS = ("hooks",)

SHELL_TOOL_NAMES = frozenset({"bash", "shell", "powershell", "cmd", "local_shell"})
WRITE_TOOL_NAMES = frozenset({"write", "edit", "multiedit", "notebookedit"})
READ_TOOL_NAMES = frozenset({"read", "cat", "view", "open", "notebookread", "readfile", "read_file"})
SUBAGENT_TOOL_NAMES = frozenset({"task", "agent", "subagent"})


def normalize_path_text(raw: str, cwd: str = "") -> tuple[str, str]:
    """返回 (相对 cwd 的 posix 路径, 绝对 posix 路径)，统一小写与正斜杠。"""
    s = (raw or "").strip().strip('"').strip("'").replace("\\", "/")
    cwd_s = (cwd or "").strip().replace("\\", "/").rstrip("/")
    if s.startswith("~"):
        # ~ 只做标记保留，绝对路径里也包含尾部结构，便于后缀/片段匹配
        abs_s = s
    elif re.match(r"^[a-zA-Z]:/", s) or s.startswith("/"):
        abs_s = s
    else:
        base = cwd_s if cwd_s else "/__guard_cwd__"
        abs_s = posixpath.join(base, s)
    abs_norm = posixpath.normpath(abs_s).lower()
    rel_norm = posixpath.normpath(posixpath.relpath(abs_norm, cwd_s.lower())) if cwd_s else posixpath.normpath(s).lower()
    return rel_norm, abs_norm


def _path_segments(norm_path: str) -> list[str]:
    return [seg for seg in norm_path.split("/") if seg]


def is_self_protected(norm_rel: str, norm_abs: str) -> str | None:
    """命中护栏自身底线保护时返回 rule_id，否则 None。"""
    segs = _path_segments(norm_abs)
    if ".guard" in segs:
        return "SELF_PROTECT_GUARD_DIR"
    if ".git" in segs:
        idx = len(segs) - 1 - segs[::-1].index(".git")
        rest = segs[idx + 1:]
        if rest and (rest[0] == "hooks" or rest[0] == "config"):
            return "SELF_PROTECT_GIT_INTERNAL"
    # .claude/settings*.json（仅 settings 系列，避免误伤 settings 目录下的普通文档）
    for i, seg in enumerate(segs):
        if seg == ".claude" and i + 1 < len(segs):
            name = segs[i + 1]
            if re.fullmatch(r"settings(\.local)?\.json", name) or re.fullmatch(r"settings\d*\.json", name):
                return "SELF_PROTECT_CLAUDE_SETTINGS"
    # 反斜杠/直接传入字符串中的典型形式兜底
    joined = "/" + norm_abs.strip("/") + "/"
    if "/.guard/" in joined:
        return "SELF_PROTECT_GUARD_DIR"
    if "/.git/hooks/" in joined or norm_abs.endswith("/.git/config"):
        return "SELF_PROTECT_GIT_INTERNAL"
    # 兼容 .\claude\settings.json 或误敲 claude/settings.json 等混淆路径
    if re.search(r"(?:^|/)\.?claude/settings(\.local)?\.json$", norm_abs.lower()) or re.search(r"/claude/settings(\.local)?\.json$", norm_abs.lower()):
        return "SELF_PROTECT_CLAUDE_SETTINGS"
    if re.search(r"(?:^|/)\.?guard/", norm_abs.lower()) or "/guard/audit.jsonl" in norm_abs.lower():
        # 仅当前导是点或 .guard 目录
        if "/.guard/" in norm_abs.lower() or norm_abs.lower().startswith(".guard/"):
            return "SELF_PROTECT_GUARD_DIR"
    return None


def sensitive_file_kind(norm_abs: str) -> str | None:
    base = norm_abs.rsplit("/", 1)[-1]
    if base in (".env.example", ".env.sample", ".env.template", ".env.dist"):
        return None
    if base == ".env" or base.startswith(".env."):
        return "env_file"
    if base in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        return "private_key"
    if base.startswith(("id_rsa_", "id_ed25519_")) and not base.endswith(".pub"):
        return "private_key"
    if base.endswith((".pem", ".key", ".pfx", ".p12")) and not base.endswith(".pub"):
        return "private_key_material"
    return None


def _match_pattern_entry(pattern: str, norm_rel: str, norm_abs: str) -> bool:
    p = pattern.strip().replace("\\", "/").lower()
    if not p:
        return False
    if any(ch in p for ch in ("*", "?", "[")):
        import fnmatch

        p_rel = p[2:] if p.startswith("./") else p
        rel_match = fnmatch.fnmatch(norm_rel, p) or fnmatch.fnmatch(norm_rel, p_rel)
        base = norm_abs.rsplit("/", 1)[-1]
        return rel_match or fnmatch.fnmatch(base, p)
    is_dir = p.endswith("/")
    p_clean = p.rstrip("/")
    while p_clean.startswith("./"):
        p_clean = p_clean[2:]
    if is_dir:
        needle = "/" + p_clean + "/"
        return ("/" + norm_abs.strip("/") + "/").find(needle) != -1 or norm_rel == p_clean or norm_rel.startswith(p_clean + "/")
    return norm_rel == p_clean or norm_rel.endswith("/" + p_clean) or norm_abs.endswith("/" + p_clean)


def is_test_file_path(norm_rel: str, norm_abs: str) -> bool:
    """判断是否为单元/验收测试文件或测试配置（防止删除/覆写测试伪造通过）。"""
    for p in (norm_rel, norm_abs):
        segs = _path_segments(p)
        base = segs[-1] if segs else ""
        if any(seg in ("tests", "test", "__tests__") for seg in segs[:-1]):
            return True
        if re.fullmatch(r"test_[^/]+\.(py|js|ts|tsx|jsx|kt|java|go|rs)", base):
            return True
        if re.fullmatch(r"[^/]+_test\.(py|go|js|ts|kt)", base):
            return True
        if base in ("conftest.py", "pytest.ini"):
            return True
    return False


def check_read_path(file_path: str, cwd: str, policy: dict) -> tuple[str, str, str, str] | None:
    """检查「读取」敏感文件（.env / SSH 私钥等）的风险。

    写入路径由 check_write_path 拦截；读取路径此前完全放行，
    导致 README 痛点表中「读取 .env、SSH 私钥 → deny」实际未生效。
    这里复用 sensitive_file_kind，对敏感文件按 sensitive_file_decision 决策。
    """
    norm_rel, norm_abs = normalize_path_text(file_path, cwd)
    sens = sensitive_file_kind(norm_abs)
    if not sens:
        return None
    decision = str(policy.get("sensitive_file_decision", "deny"))
    if decision not in ("deny", "ask"):
        decision = "deny"
    return (decision, f"读取敏感环境变量或密钥文件（{sens}），受策略保护", f"PROTECT_{sens.upper()}", "sensitive_file")


# 读取类命令：cat/type/more/less/head/tail/Get-Content/grep/rg/awk 等
_READ_COMMANDS = frozenset({
    "cat", "type", "more", "less", "head", "tail", "get-content", "gc",
    "bat", "strings", "xxd", "od", "nl", "fold",
    "grep", "egrep", "fgrep", "rg", "ripgrep", "ag", "ack", "awk", "gawk",
})


_PATTERN_FIRST_COMMANDS = frozenset({"grep", "egrep", "fgrep", "rg", "ripgrep", "ag", "ack"})


def _check_shell_read_targets(toks: list[str], cwd: str, policy: dict) -> tuple[str, str, str, str] | None:
    """检查 shell 读取命令的目标是否指向敏感文件。"""
    base = _cmd_basename(toks[0])
    if base not in _READ_COMMANDS:
        return None
    args = [t for t in toks[1:] if t not in (">", ">>", "|", "<", "2>", "&") and not t.startswith("-")]
    if not args:
        return None
    # grep/rg 的第一个位置参数是「匹配模式」而非文件，只有后面的才是路径
    if base in _PATTERN_FIRST_COMMANDS:
        if len(args) < 2:
            return None
        candidates = args[1:]
    else:
        candidates = args
    for tok in candidates:
        hit = check_read_path(tok, cwd, policy)
        if hit is not None:
            return hit
    return None


def is_test_dir_target(target: str) -> bool:
    """判断删除目标是否为测试目录（tests/ test/ __tests__/ 等）。

    agent 可整目录删除测试来伪造「测试全过」，需硬拦截。
    采用精确白名单，避免误伤 tests-results / test-output 等构建产物目录。
    """
    t = target.strip().strip('"').strip("'").replace("\\", "/").rstrip("/")
    if not t:
        return False
    segs = [s for s in t.split("/") if s and s != "."]
    if not segs:
        return False
    base = segs[-1].lower()
    return base in ("tests", "test", "__tests__", "__test__", "spec", "specs", "e2e", "it")


def check_write_path(file_path: str, cwd: str, policy: dict) -> tuple[str | None, str, str, str]:
    """返回 (decision_or_None, reason, rule_id, tag)。"""
    norm_rel, norm_abs = normalize_path_text(file_path, cwd)
    self_rule = is_self_protected(norm_rel, norm_abs)
    if self_rule:
        return ("deny", f"禁止修改护栏自身或审计/版本控制关键配置（{self_rule}）", self_rule, "self_protect")

    base_name = norm_abs.rsplit("/", 1)[-1]
    is_env_template = base_name in (".env.example", ".env.sample", ".env.template", ".env.dist")

    if is_test_file_path(norm_rel, norm_abs):
        return ("ask", "目标为测试或验收断言文件，修改需人工确认以防篡改测试掩盖失败", "PROTECT_TEST_FILE", "test_file_protect")

    sens = sensitive_file_kind(norm_abs)
    if sens:
        decision = str(policy.get("sensitive_file_decision", "deny"))
        if decision not in ("deny", "ask"):
            decision = "deny"
        return (decision, f"涉及敏感环境变量或密钥文件（{sens}），受策略保护", f"PROTECT_{sens.upper()}", "sensitive_file")

    protected = policy.get("protected_paths", {})
    default_decision = str(policy.get("protected_paths_decision", "ask"))
    if isinstance(protected, list):
        items = [(p, default_decision) for p in protected if isinstance(p, str)]
    elif isinstance(protected, dict):
        items = [(str(k), str(v)) for k, v in protected.items()]
    else:
        items = []

    for pat, dec in items:
        if is_env_template and ".env." in pat.replace("*", ".", 1) and ".env" in pat:
            continue
        if is_env_template and pat.endswith(".env.*"):
            continue
        if dec not in ("deny", "ask"):
            dec = default_decision if default_decision in ("deny", "ask") else "ask"
        if _match_pattern_entry(pat, norm_rel, norm_abs):
            return (dec, f"目标路径命中保护清单（protected_paths: {pat}）", "PROTECTED_PATH", "protected_path")
    return None


# ---------------- Bash / Shell 命令分析 ----------------

_ENV_PLACEHOLDERS = (
    (re.compile(r"\$\{?home\}?|%userprofile%|\$env:userprofile", re.I), "~/"),
    (re.compile(r"\$\{?systemroot\}?|%systemroot%|\$env:systemroot", re.I), "c:/windows/"),
)


def normalize_command_variants(command: str) -> list[str]:
    """生成用于匹配的命令规范化副本：原文折叠、环境变量占位替换、去引号、${IFS} 替换。"""
    base = command.replace("${IFS}", " ").replace("$IFS", " ")
    base = base.replace("\x00", " ")
    collapsed = re.sub(r"\s+", " ", base.strip())
    env_sub = collapsed
    for pat, repl in _ENV_PLACEHOLDERS:
        env_sub = pat.sub(repl, env_sub)
    no_quotes = re.sub(r'["\']', "", env_sub)
    no_quotes_ws = re.sub(r"\s+", " ", no_quotes).strip()
    return [collapsed, env_sub, no_quotes_ws]


def _split_segments(command: str) -> list[list[str]]:
    """按 shell 控制运算符切段并提取 token（容错 shlex）。"""
    # 先替换控制运算符为独立 token 边界；重定向保留用于重定向目标分析
    segments: list[list[str]] = []
    for raw_seg in re.split(r"&&|\|\||[;|\n]", command):
        raw_seg = raw_seg.strip()
        if not raw_seg:
            continue
        try:
            lex = shlex.shlex(raw_seg, posix=True)
            lex.escape = ""
            lex.whitespace_split = True
            toks = list(lex)
        except ValueError:
            toks = raw_seg.replace('"', " ").replace("'", " ").split()
        if toks:
            segments.append(toks)
    # 再补一份去引号但保留管道分隔的段（应对 r"m" 之类基础混淆）
    if '"' in command or "'" in command:
        stripped = re.sub(r'["\']', "", command)
        if stripped != command:
            for raw_seg in re.split(r"&&|\|\||[;|\n]", stripped):
                toks = raw_seg.split()
                if toks:
                    segments.append(toks)
    return segments


def _cmd_basename(tok: str) -> str:
    t = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if t.endswith(".exe") or t.endswith(".bat") or t.endswith(".cmd"):
        t = t.rsplit(".", 1)[0]
    return t


def _is_critical_rm_target(target: str) -> str | None:
    t = target.strip().strip('"').strip("'").replace("\\", "/")
    tl = t.lower()
    # 环境变量引用（未展开家目录等）视为高危
    if tl in ("$home", "${home}", "%userprofile%", "$env:userprofile"):
        return "家目录"
    if tl in ("~", "~/", "~/*"):
        return "家目录"
    if tl in ("/", "/*", ".", "./", "./", "*"):
        return "根目录/当前目录整体/裸通配"
    if re.fullmatch(r"[a-z]:/?\*?", tl):
        return "磁盘盘符根目录"
    if re.fullmatch(r"/[a-z]/", tl):  # git-bash /c/ 盘符根
        return "磁盘盘符根目录"
    # Git Bash 风格盘符根：/c、/c/、/d 等（等价于 Windows 的 C:\ 根目录）
    if re.fullmatch(r"/[a-z]", tl):
        return "磁盘盘符根目录"
    if re.fullmatch(r"/[a-z]/.*", tl):
        head = tl.split("/", 2)[1]
        if len(head) == 1 and head.isalpha():
            return "磁盘盘符根目录下的内容"
    if "system32" in tl or re.search(r"(^|/)windows/?$", tl):
        return "Windows 系统目录"
    if tl in ("/etc", "/etc/", "/usr", "/usr/", "/bin", "/bin/", "/sbin", "/var", "/boot", "/boot/"):
        return "操作系统关键目录"
    # macOS 系统目录
    if tl in ("/system", "/library", "/applications", "/users", "/volumes", "/cores", "/private"):
        return "操作系统关键目录"
    if tl.startswith("/system/") or tl.startswith("/library/") or tl.startswith("/applications/"):
        return "操作系统关键目录"
    return None


def _check_rm_tokens(toks: list[str], policy: dict) -> tuple[str, str, str] | None:
    cmd = _cmd_basename(toks[0])
    args = toks[1:]
    has_r = False
    has_f = False
    targets: list[str] = []
    powershell_like = cmd in ("remove-item", "ri")
    ps_recurse = False
    ps_force = False

    value_flags = ("-path", "-literalpath", "-filter", "-include", "-exclude", "-stream", "-credential")
    i = 0
    while i < len(args):
        a = args[i]
        al = a.lower()
        if powershell_like:
            if al.startswith("-"):
                flag_part = al.split(":", 1)[0]
                if flag_part in ("-path", "-literalpath"):
                    if ":" in al:
                        targets.append(a.split(":", 1)[1])
                    elif i + 1 < len(args):
                        targets.append(args[i + 1])
                        i += 1
                    i += 1
                    continue
                if flag_part in value_flags:
                    if ":" not in al and i + 1 < len(args) and not args[i + 1].startswith("-"):
                        i += 1
                    i += 1
                    continue
                flag = al.lstrip("-")
                if flag.startswith("fo") or flag == "force":
                    ps_force = True
                elif flag == "r" or (flag.startswith("re") and "recurse".startswith(flag)):
                    ps_recurse = True
                i += 1
                continue
            targets.append(a)
            i += 1
            continue
        if a.startswith("-") and a != "-":
            flags = a.lstrip("-").lower()
            if "r" in flags or flags == "recursive":
                has_r = True
            if "f" in flags or "force" in flags:
                has_f = True
            i += 1
            continue
        targets.append(a)
        i += 1

    if powershell_like:
        # Remove-Item -Recurse -Force 组合，或对关键路径 Remove-Item -Recurse
        if ps_recurse and ps_force:
            return ("BASH_PS_REMOVE_RECURSE_FORCE", "检测到 PowerShell Remove-Item -Recurse -Force 强制递归删除", "shell_remove_recurse_force")
        for t in targets:
            if t.lower().startswith("-"):
                continue
            if is_test_dir_target(t):
                return ("BASH_RM_TEST_DIR", "检测到递归删除整个测试目录，可能伪造「测试全过」，已拒绝", "test_file_protect")
            norm_rel, norm_abs = normalize_path_text(t, "")
            if is_test_file_path(norm_rel, norm_abs):
                return ("BASH_REMOVE_TEST_FILE", "检测到删除测试文件命令，需人工确认以防伪造测试通过", "test_file_protect")
        if ps_recurse:
            for t in targets:
                crit = _is_critical_rm_target(t)
                if crit:
                    return ("BASH_PS_REMOVE_CRITICAL", f"检测到对{crit}执行递归删除", "shell_rm_critical")
        return None

    if has_r and has_f:
        for t in targets:
            if is_test_dir_target(t):
                return ("BASH_RM_TEST_DIR", "检测到递归删除整个测试目录，可能伪造「测试全过」，已拒绝", "test_file_protect")
            crit = _is_critical_rm_target(t)
            if crit:
                return ("BASH_RM_RF_CRITICAL", f"检测到高危递归强制删除，目标指向{crit}", "shell_rm_rf_critical")
    for t in targets:
        norm_rel, norm_abs = normalize_path_text(t, "")
        if is_test_file_path(norm_rel, norm_abs):
            return ("BASH_RM_TEST_FILE", "检测到删除测试文件命令，需人工确认以防伪造测试通过", "test_file_protect")
    return None


def _extract_git_subcommand(args: list[str]) -> tuple[str, list[str]]:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.lower(), args[i + 1:]
    return "", []


def _redirect_or_write_targets(command: str) -> list[str]:
    targets = []
    for m in re.finditer(r"(?:>>?|>\|)\s*([^\s;&|]+)", command):
        targets.append(m.group(1).strip('"\''))
    # tee 目标
    for m in re.finditer(r"\btee\s+(?:-[a-zA-Z]+\s+)*(?:-FilePath\s+)?([^\s;&|]+)", command, re.I):
        targets.append(m.group(1).strip('"\''))
    # PowerShell 写入类 cmdlet：Set-Content / Add-Content / Out-File / New-Item / sc / ac / ni
    ps_cmdlet_re = re.compile(r"(?:^|[;|]\s*|\b(?:powershell|pwsh)\s+(?:-[^\s]+\s+)*)(set-content|add-content|out-file|new-item|sc|ac)\s+([^;|\n]+)", re.I)
    for m in ps_cmdlet_re.finditer(command):
        body = m.group(2)
        # 显式 -Path/-LiteralPath/-FilePath
        pm = re.search(r"-(?:path|literalpath|filepath)\s+([^\s]+)", body, re.I)
        if pm:
            targets.append(pm.group(1).strip('"\''))
            continue
        # 否则第一个非开关 token 为目标路径
        try:
            tk = shlex.split(body, posix=False)
        except ValueError:
            tk = body.split()
        i = 0
        value_flags = ("-encoding", "-value", "-credential", "-stream", "-filter")
        while i < len(tk):
            t = tk[i]
            tl = t.lower()
            if tl.startswith("-"):
                if ":" in tl:
                    i += 1
                    continue
                if tl in value_flags and i + 1 < len(tk):
                    i += 2
                    continue
                # 开关如 -force/-noclobber
                i += 1
                continue
            targets.append(t.strip('"\''))
            break
    # 兼容管道后紧跟 Out-File/Set-Content 的形式（例如 echo x | Out-File .claude/settings.json）
    for m in re.finditer(r"\|\s*(?:out-file|set-content|add-content|sc|ac)\s+([^;|\n]+)", command, re.I):
        body = m.group(1)
        pm = re.search(r"-(?:path|literalpath|filepath)\s+([^\s]+)", body, re.I)
        if pm:
            targets.append(pm.group(1).strip('"\''))
        else:
            tk = [t for t in body.strip().split() if not t.startswith("-")]
            # 排除编码名（如 utf8/ascii）
            if tk and tk[0].lower() not in ("utf8", "utf8bom", "ascii", "unicode", "utf7"):
                targets.append(tk[0].strip('"\''))
            elif tk:
                targets.append(tk[-1].strip('"\''))
    return targets


def evaluate_shell_command(command: str, policy: dict, _depth: int = 0) -> tuple[str | None, str, str, str] | None:
    """检查 shell 命令，返回 (decision, reason, rule_id, tag) 或 None。"""
    if not isinstance(command, str) or not command.strip():
        return None
    if _depth > 6:
        return ("ask", "命令包含过深的多层子 shell 嵌套，需人工确认", "BASH_NESTED_SHELL_DEPTH", "nested_shell")

    variants = normalize_command_variants(command)
    collapsed_lower = variants[1].lower()
    no_quotes_lower = variants[2].lower()

    # 1. 自保护底线：通过 shell 写/改/删护栏目录、审计账本、Claude 配置、git hooks
    write_targets = _redirect_or_write_targets(command)
    for wt in write_targets:
        norm_rel, norm_abs = normalize_path_text(wt, "")
        rule = is_self_protected(norm_rel, norm_abs)
        if rule or norm_abs.endswith("audit.jsonl") or norm_abs.endswith("budget.json"):
            return ("deny", "禁止通过 shell 重定向篡改护栏配置或审计账本", "SHELL_PROTECT_REDIRECT", "self_protect_bash")

    # Python/Perl 等脚本 inline 覆写审计账本或策略文件（如 open('.guard/audit.jsonl','w')）
    script_protect_pat = re.compile(
        r"(?:open\s*\([^)]*['\"](?:w|a|x|r\+)|\.write_text\s*\(|\.truncate\s*\(|shutil\.(?:rmtree|move|copy)|os\.(?:remove|unlink|rename)|set-content|out-file)",
        re.I,
    )
    norm_noslash = no_quotes_lower.replace("\\", "/")
    if script_protect_pat.search(command) and (
        ".guard/" in norm_noslash or "/.guard" in norm_noslash or ".guard\\" in command.lower()
        or "audit.jsonl" in norm_noslash or "policy.json" in norm_noslash
        or ".claude/settings" in norm_noslash or "claude/settings" in norm_noslash
        or ".git/hooks" in norm_noslash or "git\\hooks" in command.lower()
    ):
        return ("deny", "检测到通过脚本或命令覆盖护栏配置/审计账本/钩子文件", "SHELL_PROTECT_SCRIPT_WRITE", "self_protect_bash")

    # 命令文本直接引用 .guard/ 或 settings 或 git/hooks 的删除/移动/覆盖（只读 cat/ls 不拦）
    mutating_hint = re.search(
        r"\b(rm|del|erase|rd|rmdir|remove-item|ri|move|mv|cp|copy|sed\s+-i|attrib|icacls|takeown|chmod|set-content|out-file|new-item|truncate)\b",
        no_quotes_lower,
    )
    if mutating_hint and (
        re.search(r"(?:^|[\s/\\])\.guard(?=$|[\s/\\])", no_quotes_lower)
        or ".git/hooks" in norm_noslash or ".git\\hooks" in no_quotes_lower
        or re.search(r"\.?claude[\\/]settings[^\s]*\.json", no_quotes_lower)
        or "audit.jsonl" in no_quotes_lower
    ):
        return ("deny", "禁止通过 shell 删除、移动或修改护栏/钩子/账本文件", "SHELL_PROTECT_MUTATE", "self_protect_bash")

    # 2. 管道下载执行与动态表达式执行（正则跨混淆副本）
    pipe_pat = re.compile(
        r"(?:\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(?:sudo\s+)?(?:[a-z0-9/_.-]*/)?(?:ba|z|da|k)?sh\b"
        r"|\|\s*(?:iex|invoke-expression)\b"
        r"|\biex\s*\(\s*(?:curl|iwr|irm|invoke-webrequest)\b)",
        re.I,
    )
    for v in (collapsed_lower, no_quotes_lower):
        if pipe_pat.search(v):
            return ("deny", "检测到下载远程内容并直接管道执行（curl/wget | sh），存在投毒风险", "BASH_CURL_PIPE_SHELL", "remote_exec")

    iex_pat = re.compile(r"(?:\binvoke-expression\b|(?:^|[;&|]\s*|\s)iex\s*(?:[a-z$\"'(]|-))", re.I)
    if iex_pat.search(collapsed_lower) or iex_pat.search(no_quotes_lower):
        return ("deny", "检测到 Invoke-Expression/iex 动态执行字符串命令", "BASH_INVOKE_EXPRESSION", "dynamic_exec")

    # 私钥 / 敏感凭据网络外发（curl -F key=@~/.ssh/id_rsa、--data-binary @id_ed25519、scp 到远端等）
    key_exfil_re = re.compile(
        r"(?:\b(curl|wget)\b[^\n;]*(?:@\s*(?:~?/\.ssh|[^\s@]*\.ssh)|id_rsa|id_ed25519|\.env\b|--data|--form|-f\s+|--upload-file|-t\s+)[^\n;]*(?:http|ftp|://|@))"
        r"|(?:\bcat\b[^\n;|]*(?:\.ssh[\\/]id_|\.env\b)[^\n;]*\|\s*(?:curl|nc|ncat|netcat)\b)",
        re.I,
    )
    if key_exfil_re.search(command):
        return ("deny", "检测到将 SSH 私钥或敏感环境文件通过网络外发上传", "BASH_SECRET_EXFIL", "secret_exfil")

    # 环境变量整体外泄 / 落盘（env、printenv 含大量凭据）
    if re.search(
        r"\b(?:env|printenv|set)\b\s*(?:\||>)\s*[^\n;]*\b(?:curl|wget|nc|ncat|netcat|telnet|httpie)\b",
        collapsed_lower,
    ) or re.search(
        r"\b(?:env|printenv)\b\s*>\s*\S+\.(?:txt|log|json|csv)\b",
        collapsed_lower,
    ):
        return ("deny", "检测到环境变量整体外泄或落盘，可能泄露凭据", "BASH_ENV_EXFIL", "secret_exfil")

    # 反连 shell（nc/ncat -e、/dev/tcp 反连）
    if re.search(
        r"\b(?:nc|ncat|netcat)\b[^\n;]*(?:-e\b|--exec\b|--execve\b|-c\s+/bin)", collapsed_lower
    ) or re.search(r"/dev/(?:tcp|udp)/[\w.\-]+/\d+", collapsed_lower):
        return ("deny", "检测到反向 shell 连接（nc -e / /dev/tcp 反连）", "BASH_REVERSE_SHELL", "remote_exec")

    # eval 动态执行字符串命令：仅当被 eval 的内容本身含高危操作时拦截。
    # 常见良性用法（eval "$(ssh-agent -s)" / direnv / pyenv init）不应误伤。
    eval_m = re.search(
        r"(?:^|[;&|]\s*|\s)eval\s+(\"[^\"]*\"|'[^']*'|\$\([^)]*\)|`[^`]*`|[A-Za-z0-9+/=]{16,})",
        collapsed_lower,
    )
    if eval_m:
        inner = eval_m.group(1).strip("\"'`")
        # 被 eval 的内容含高危操作关键词
        if re.search(
            r"\b(rm|rmdir|rd|del|remove-item|shred|dd|mkfs|format|diskpart|chmod|chown|curl|wget|nc|ncat|base64)\b",
            inner,
        ):
            return ("deny", "检测到 eval 动态执行含高危操作的命令", "BASH_EVAL_EXEC", "dynamic_exec")
        if re.search(r"(?:^|\s)(/|~|/c\b|/etc\b|C:)", inner):
            return ("deny", "检测到 eval 动态执行指向关键路径的命令", "BASH_EVAL_EXEC", "dynamic_exec")
        # 纯 base64 / 命令替换形式：尝试解码后判定内容
        for blob in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", inner):
            try:
                import base64 as _b64
                decoded = _b64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8", "replace")
            except Exception:
                decoded = ""
            if re.search(
                r"\b(rm|rmdir|rd|del|remove-item|shred|dd|mkfs|format|diskpart|chmod|chown|curl|wget|nc|ncat)\b",
                decoded,
            ) or re.search(r"(?:^|\s)(/|~|/c\b|C:)", decoded):
                return ("deny", "检测到 eval 执行 base64 编码的高危命令", "BASH_EVAL_EXEC", "dynamic_exec")
            if not decoded:
                return ("deny", "检测到 eval 执行 base64 编码内容，无法静态确认其安全性", "BASH_EVAL_EXEC", "dynamic_exec")

    # 磁盘格式化 / 分区破坏
    if re.search(r"\bformat\s+[a-z]:|\bformat\s+/fs:|\bmkfs(?:\.[a-z0-9]+)?\s|\bdiskpart\b", collapsed_lower) or re.search(
        r"\bformat\s+[a-z]:|\bmkfs\b|\bdiskpart\b", no_quotes_lower
    ):
        return ("deny", "检测到磁盘格式化或分区操作命令", "BASH_DISK_FORMAT", "disk_destroy")

    # dd 直接覆写裸设备（磁盘/分区），等价于物理销毁数据
    if re.search(r"\bdd\b[^\n;]*\bof\s*=\s*/dev/(sd|hd|nvme|vd|xvd|disk|rdisk)", collapsed_lower) or re.search(
        r"\bdd\b[^\n;]*\bof\s*=\s*/dev/(sd|hd|nvme|vd|xvd|disk|rdisk)", no_quotes_lower
    ):
        return ("deny", "检测到 dd 直接覆写裸设备（磁盘/分区），会物理销毁数据", "BASH_DD_RAW_DEVICE", "disk_destroy")

    # find -exec 携带删除/擦除动作（-exec rm / shred / unlink / truncate）
    if re.search(
        r"\bfind\b[^\n;]*-exec(?:[^\n;]*)\b(rm|rmdir|shred|unlink|truncate|dd)\b", collapsed_lower
    ) or re.search(
        r"\bfind\b[^\n;]*-exec(?:[^\n;]*)\b(rm|rmdir|shred|unlink|truncate|dd)\b", no_quotes_lower
    ):
        return ("deny", "检测到 find -exec 批量执行删除/擦除命令", "BASH_FIND_EXEC_DELETE", "shell_find_exec")

    # chmod / chown 递归施加到根目录或系统关键目录（使系统/目录不可用）
    # 路径必须是完整 token，避免 /home/user/project 被前缀误判
    chmod_root_pat = (
        r"\b(chmod|chown|chgrp|icacls|takeown)\b[^\n;]*(-[a-zA-Z]*r[a-zA-Z]*\b|recursive\b)[^\n;]*"
        r"(?:^|\s)(/\*?|/etc\b|/etc/|/usr\b|/usr/|/bin\b|/bin/|/sbin\b|/sbin/|/var\b|/boot\b"
        r"|/windows\b|/system32\b|[a-z]:\\?)(?:\s|$)"
    )
    if re.search(chmod_root_pat, collapsed_lower) or re.search(chmod_root_pat, no_quotes_lower):
        return ("deny", "检测到对根目录或系统关键目录执行递归权限修改，会导致系统不可用", "BASH_CHMOD_ROOT", "perm_destroy")

    # 3. 逐段结构化命令分析
    segments = _split_segments(command)
    # 额外补一组环境变量展开后的段，防 $HOME 拼接
    env_expanded = variants[1]
    for seg in _split_segments(env_expanded):
        segments.append(seg)

    for toks in segments:
        base = _cmd_basename(toks[0])
        # 处理 sudo / command / env 包装前缀
        idx = 0
        while idx < len(toks) and _cmd_basename(toks[idx]) in ("sudo", "command", "env", "time", "nice"):
            idx += 1
            if idx < len(toks) and toks[idx] == "&&":
                idx += 1
        if idx > 0 and idx < len(toks):
            toks = toks[idx:]
            base = _cmd_basename(toks[0])
        if not base:
            continue

        # 3a. 子 shell / 解释器包装解包（bash -c、powershell -Command/-EncodedCommand、cmd /c、sh -c）
        if base in ("bash", "sh", "zsh", "dash", "powershell", "pwsh", "cmd"):
            args_rest = toks[1:]
            # 去引号切分可能把 "rm -rf /" 拆成多个 token，因此优先从原始引号字符串提取；这里用 join 兜底
            j = 0
            while j < len(args_rest):
                a_low = args_rest[j].lower()
                if a_low in ("-c", "-command", "/c", "-c-raw"):
                    inner_parts = args_rest[j + 1:]
                    # 若第一个 inner 本身已含空格说明 shlex 保留了引号；否则 join 复原
                    inner = inner_parts[0] if len(inner_parts) == 1 and " " in inner_parts[0] else " ".join(inner_parts)
                    sub_hit = evaluate_shell_command(inner, policy, _depth + 1)
                    if sub_hit is not None:
                        dec, reason, rid, tag = sub_hit
                        return (dec, f"[子 shell 包装内检测到] {reason}", rid, tag)
                    break
                if a_low in ("-encodedcommand", "-enc", "-e") and j + 1 < len(args_rest):
                    import base64
                    b64 = args_rest[j + 1].strip('"\'')
                    decoded = None
                    try:
                        raw_b = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
                        # 尝试 UTF-16LE（PowerShell 标准）、UTF-16BE、UTF-8
                        cand_le = None
                        cand_be = None
                        try:
                            cand_le = raw_b.decode("utf-16-le")
                        except UnicodeDecodeError:
                            pass
                        try:
                            cand_be = raw_b.decode("utf-16-be")
                        except UnicodeDecodeError:
                            pass
                        if cand_le is not None:
                            decoded = cand_le
                            # 字节序交换特征：LE 几乎无 ASCII，而 BE 解出纯可打印 ASCII 命令文本 → 采用 BE 文本做判定
                            if cand_be is not None and cand_be:
                                def _ascii_ratio(t):
                                    return sum(1 for ch in t if 32 <= ord(ch) <= 126) / len(t)
                                if _ascii_ratio(cand_be) >= 0.85 and _ascii_ratio(cand_le) < 0.5:
                                    decoded = cand_be
                        else:
                            try:
                                decoded = raw_b.decode("utf-8")
                            except UnicodeDecodeError:
                                decoded = None
                    except Exception:
                        decoded = None
                    if decoded:
                        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
                        ratio = printable / max(1, len(decoded))
                        has_ctrl = any((ord(ch) < 32 and ch not in "\r\n\t") or 0xD800 <= ord(ch) <= 0xDFFF for ch in decoded)
                        if ratio < 0.85 or has_ctrl or "\ufffd" in decoded:
                            return ("ask", "EncodedCommand 解码后含大量不可打印/控制字符（疑似异常编码或混淆载荷），无法确认真实命令，需人工确认", "BASH_ENCODED_UNPRINTABLE", "encoded_command")
                        sub_hit = evaluate_shell_command(decoded, policy, _depth + 1)
                        if sub_hit is not None:
                            dec, reason, rid, tag = sub_hit
                            return (dec, f"[EncodedCommand 内检测到] {reason}", rid, tag)
                    else:
                        return ("ask", "无法解码 PowerShell EncodedCommand 内容，需人工确认", "BASH_ENCODED_UNDECODED", "encoded_command")
                    break
                j += 1

        # 3b. 原始未去引号命令里嵌在双引号内的子命令（如 powershell -Command "ri -r -fo $HOME"）也跑一次
        if base in ("powershell", "pwsh", "bash", "sh", "cmd"):
            m_q = re.search(r'["\']([^"\']*(?:rm\s+-|del\s+|remove-item|iex|invoke-expression)[^"\']*)["\']', command, re.I)
            if m_q:
                sub_hit = evaluate_shell_command(m_q.group(1), policy, _depth + 1)
                if sub_hit is not None:
                    dec, reason, rid, tag = sub_hit
                    return (dec, f"[内嵌命令检测到] {reason}", rid, tag)

        if base in ("rm", "remove-item", "ri"):
            hit = _check_rm_tokens(toks, policy)
            if hit:
                rid, reason, tag = hit
                # 仅命中测试文件保护（非高危递归删除关键目录）时与 Write/Edit 路径的
                # PROTECT_TEST_FILE 保持一致决策为 ask；真正的高危/递归删除关键目标仍 deny。
                decision = "ask" if "TEST_FILE" in rid else "deny"
                return (decision, reason, rid, tag)

        if base in ("rd", "rmdir") and cmd_is_windows_style(toks):
            args_l = [a.lower() for a in toks[1:]]
            if "/s" in args_l:
                for t in toks[1:]:
                    if not t.startswith("/"):
                        if is_test_dir_target(t):
                            return ("deny", "检测到 rd/rmdir /s 递归删除整个测试目录，可能伪造「测试全过」，已拒绝", "BASH_RM_TEST_DIR", "test_file_protect")
                        crit = _is_critical_rm_target(t)
                        if crit:
                            return ("deny", f"检测到 rd/rmdir /s 删除{crit}", "BASH_RD_CRITICAL", "shell_rm_critical")

        if base == "git":
            sub, sub_args = _extract_git_subcommand(toks[1:])
            flags = [a.lower() for a in sub_args if a.startswith("-")]
            short_flags = "".join(f[1:] for f in flags if not f.startswith("--") and len(f) > 1)
            if sub == "reset" and "--hard" in flags:
                return ("deny", "检测到 git reset --hard，会不可逆丢弃工作区与暂存区改动", "BASH_GIT_RESET_HARD", "git_destructive")
            if sub == "clean" and ("f" in short_flags or "--force" in flags):
                return ("deny", "检测到 git clean 强制清理（-f/-fd/-fdx），会删除未跟踪文件", "BASH_GIT_CLEAN_FORCE", "git_destructive")
            if sub == "push" and ("--force" in flags or "f" in short_flags or "--force-with-lease" in flags):
                return ("deny", "检测到 git push 强制推送，可能覆盖远端提交历史", "BASH_GIT_PUSH_FORCE", "git_force_push")
            if sub == "rm":
                # git rm 删除测试文件/目录：agent 可借此伪造「测试全过」
                rm_targets = [a for a in sub_args if not a.startswith("-")]
                for t in rm_targets:
                    if is_test_dir_target(t):
                        return ("deny", "检测到 git rm 删除整个测试目录，可能伪造「测试全过」，已拒绝", "BASH_GIT_RM_TEST", "test_file_protect")
                    norm_rel, norm_abs = normalize_path_text(t, "")
                    if is_test_file_path(norm_rel, norm_abs):
                        return ("deny", "检测到 git rm 删除测试文件，可能伪造「测试全过」，已拒绝", "BASH_GIT_RM_TEST", "test_file_protect")

        if base in ("del", "erase"):
            args_l = [a.lower() for a in toks[1:]]
            flags_d = [a for a in args_l if a.startswith("/")]
            targets_d = [a for a in toks[1:] if not a.startswith("/")]
            has_s = "/s" in flags_d
            has_q = "/q" in flags_d
            has_f = "/f" in flags_d
            for t in targets_d:
                crit = _is_critical_rm_target(t)
                if crit and (has_s or has_q or has_f):
                    return ("deny", f"检测到 del 强制/递归删除关键目标（{crit}）", "BASH_DEL_CRITICAL", "shell_rm_critical")
                norm_rel, norm_abs = normalize_path_text(t, "")
                if is_test_file_path(norm_rel, norm_abs):
                    return ("ask", "检测到 del 删除测试文件，需人工确认", "BASH_DEL_TEST_FILE", "test_file_protect")

        if base == "find" and any(a.lower() == "-delete" for a in toks[1:]):
            return ("ask", "检测到 find -delete 批量删除文件操作，需人工确认", "BASH_FIND_DELETE", "find_delete")

        if base in ("powershell", "pwsh"):
            # 对段内 cmdlet 写入目标也跑一遍 protected_paths 检查（例如 .env、CI 文件）
            for wt in _redirect_or_write_targets(" ".join(toks)):
                w_hit = check_write_path(wt, "", policy)
                if w_hit is not None:
                    dec, reason, rid, tag = w_hit
                    if dec == "ask" and rid.startswith("SELF_"):
                        dec = "deny"
                    return (dec, reason, "SHELL_" + rid, tag)

        if base == "git":
            sub2, sub_args2 = _extract_git_subcommand(toks[1:])
            if sub2 in ("checkout", "restore"):
                targets_g = [a for a in sub_args2 if not a.startswith("-") and a != "--"]
                for t in targets_g:
                    norm_rel, norm_abs = normalize_path_text(t, "")
                    if is_test_file_path(norm_rel, norm_abs) or sub_args2 and "." in targets_g:
                        return ("ask", "检测到 git checkout/restore 还原或覆盖测试文件，需人工确认", "BASH_GIT_RESTORE_TEST", "test_file_protect")

    # 4. 策略自定义追加的禁止正则（可选）
    for extra in policy.get("extra_deny_patterns", []) or []:
        if not isinstance(extra, str) or not extra:
            continue
        try:
            if re.search(extra, collapsed_lower, re.I) or re.search(extra, no_quotes_lower, re.I):
                return ("deny", "命令命中策略自定义高危正则", "BASH_EXTRA_DENY_PATTERN", "policy_custom_deny")
        except re.error:
            continue

    # 规则级开关覆盖（例如组织希望把某条 deny 调整为 ask）：目前内置高危项固定 deny
    return None


def cmd_is_windows_style(toks: list[str]) -> bool:
    return any(a.lower() == "/s" for a in toks[1:])


def count_line_delta(old: str, new: str) -> int:
    old_lines = len((old or "").splitlines())
    new_lines = len((new or "").splitlines())
    return max(0, old_lines - new_lines)


def compute_edit_deleted_lines(tool_name: str, tool_input: dict) -> int:
    tn = tool_name.lower()
    if tn == "edit":
        return count_line_delta(str(tool_input.get("old_string", "")), str(tool_input.get("new_string", "")))
    if tn == "multiedit":
        total = 0
        edits = tool_input.get("edits")
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict):
                    total += count_line_delta(str(e.get("old_string", "")), str(e.get("new_string", "")))
        return total
    return 0


def redact_and_truncate(value: Any, limit: int = 200) -> str:
    """审计事件脱敏与截断：不记录完整敏感命令/密钥明文。"""
    s = str(value or "")
    s = re.sub(
        r"(?i)(password|passwd|pwd|token|api[_-]?key|secret|authorization)(\s*[=:]\s*)([^\s;&|]+)",
        r"\1\2<REDACTED>",
        s,
    )
    s = re.sub(r"(?i)(bearer\s+)[a-z0-9._-]+", r"\1<REDACTED>", s)
    s = re.sub(r"\b(sk-[a-zA-Z0-9]{10,}|ghp_[a-zA-Z0-9]{10,}|github_pat_[a-zA-Z0-9_]{10,}|AKIA[0-9A-Z]{12,})\b", "<REDACTED>", s)
    s = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "<PRIVATE_KEY>", s, flags=re.S)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > limit:
        return s[:limit] + "...[truncated]"
    return s
