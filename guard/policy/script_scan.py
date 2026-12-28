"""被执行脚本内容静态扫描（PreToolUse hook 层调用，非纯函数——涉及文件读取）。

目标：堵住「先 Write 一个 helper.py 藏恶意代码，再执行 `python helper.py`」的绕过。
- 对所有被执行的目标脚本按**内容**扫描，不区分是不是刚由 agent 写入。
- 复用现有 shell 规则（rules.evaluate_shell_command / 读敏感文件 / 写保护路径）
  与 Python AST 静态分析（os.system / subprocess.run / open / shutil.rmtree 等）。
- 有限递归跟踪脚本内调用的本目录子脚本：默认最大深度 3、防循环引用、单文件默认上限 2MB，
  超限保守判 ask；结果按文件 sha256 + 参数缓存加速。
- 明确边界（README 如实说明）：动态生成 payload 再 exec/eval、加密/网络拉取代码、
  编译型二进制副作用等非静态可提取行为无法穷举。
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from guard.policy import rules

# 支持识别为脚本解释器的命令名（basename 小写、去 .exe）
_PY_NAMES = re.compile(r"^(?:python(?:w)?(?:\d+(?:\.\d+)?)?|py)$", re.I)
_SH_NAMES = frozenset({"bash", "sh", "zsh", "dash", "ash", "ksh"})
_PS_NAMES = frozenset({"powershell", "pwsh"})
_CMD_NAMES = frozenset({"cmd"})
_PREFIX_WRAP = frozenset({"sudo", "env", "command", "time", "nice", "nohup", "winpty"})

_SCRIPT_SUFFIX_KIND = {
    ".py": "python",
    ".pyw": "python",
    ".pyi": "python",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".bat": "cmd",
    ".cmd": "cmd",
}

# 跨进程文件级 sha256 缓存文件名（放在 .guard/ 下，受自保护规则保护）
_DISK_CACHE_NAME = "script_scan_cache_v2.json"
# 扫描器判定逻辑版本盐：任何规则/AST/常量求值改动升级它，强制旧缓存失效
SCANNER_LOGIC_VERSION = "0.4.0-r11"
_DISK_CACHE_MAX = 512

# 严重度排序：deny > ask > allow
_SEV = {"allow": 0, "ask": 1, "deny": 2}


def _script_cfg(policy: dict) -> dict:
    cfg = policy.get("script_scan") if isinstance(policy, dict) else None
    return cfg if isinstance(cfg, dict) else {}


def _shell_tokens_preserve_backslash(s: str) -> list[str]:
    """引号剥离但保留 Windows 路径反斜杠的轻量 shell tokenizer。"""
    toks: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    has_cur = False
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if ch == "\\" and quote == '"':
                # 双引号内仅转义双引号/反斜杠，Windows 路径如 "C:\\Users\\x" 保留单个 \
                if i + 1 < len(s) and s[i + 1] in ('"', "\\"):
                    if s[i + 1] == "\\" and i + 2 < len(s) and s[i + 2] not in ('"', "\\"):
                        # "C:\Users" 这种单反斜杠不吞
                        cur.append(ch)
                        i += 1
                        continue
                    cur.append(s[i + 1])
                    i += 2
                    continue
            if ch == quote:
                quote = None
                i += 1
                continue
            cur.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            has_cur = True
            i += 1
            continue
        if ch.isspace():
            if has_cur or cur:
                toks.append("".join(cur))
                cur = []
                has_cur = False
            i += 1
            continue
        cur.append(ch)
        has_cur = True
        i += 1
    if has_cur or cur:
        toks.append("".join(cur))
    return toks


def _strip_cmd_wrapper(toks: list[str]) -> list[str]:
    i = 0
    while i < len(toks):
        b = rules._cmd_basename(toks[i])
        if b in _PREFIX_WRAP:
            i += 1
            # env VAR=VAL 形式跳过赋值
            while i < len(toks) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[i]):
                i += 1
            continue
        if toks[i].startswith("-") and b in ("timeout",):
            i += 1
            if i < len(toks):
                i += 1
            continue
        break
    return toks[i:]


def _resolve_existing_file(raw: str, cwd: str, extra_base: str | None = None) -> str | None:
    p = raw.strip().strip('"').strip("'")
    if not p or p.startswith("-"):
        return None
    # 去掉 PowerShell/cmd 常见引号包裹残留
    p = p.strip('"').strip("'")
    candidates: list[Path] = []
    base_dirs = []
    if cwd:
        base_dirs.append(Path(cwd))
    if extra_base and extra_base not in base_dirs:
        base_dirs.append(Path(extra_base))

    if p.startswith("~"):
        candidates.append(Path(os.path.expanduser(p)))
    elif re.match(r"^[a-zA-Z]:[\\/]", p) or p.startswith("/") or p.startswith("\\"):
        candidates.append(Path(p))
    else:
        # 优先相对 cwd，其次相对被扫描脚本所在目录（解决脚本调用同目录子脚本）
        for b in base_dirs:
            candidates.append(b / p)
        if not base_dirs:
            candidates.append(Path(p))

    for c in candidates:
        try:
            if c.is_file():
                return os.path.realpath(str(c))
        except OSError:
            continue
    # 文件不存在也返回第一个候选绝对路径（供上层识别「显式执行但不存在」不做误报）
    if candidates:
        try:
            return os.path.normpath(str(candidates[0].resolve()))
        except OSError:
            return os.path.normpath(str(candidates[0]))
    return None


def extract_script_invocations(command: str, cwd: str, extra_base: str | None = None) -> list[dict[str, str]]:
    """从一条 shell 命令中提取直接执行的脚本文件目标与解释器类型。

    覆盖：python/py x.py、bash/sh x.sh、source/. x.sh、powershell -File x.ps1、
    cmd /c x.bat、直接 ./x.sh / ./x.py 执行。支持 `cd dir && python x.py` 目录跟踪。
    """
    results: list[dict[str, str]] = []
    # 切分控制运算符，但不切管道子 shell 包装（由 rules 处理 -c 字符串）：
    # 按 ;、&&、||、|、换行 切分段，再逐段解析
    # 引号感知的 shell 段切分：引号内的 ; | && || 不切断（避免 python -c "a; b" 被截断）
    raw_segs: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "|", "\n"):
            raw_segs.append("".join(buf))
            buf = []
            if command[i:i + 2] in ("&&", "||", ";;"):
                i += 2
            else:
                i += 1
            continue
        if command[i:i + 2] in ("&&", "||"):
            raw_segs.append("".join(buf))
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    raw_segs.append("".join(buf))
    cur_cwd = cwd or os.getcwd()

    for raw_seg in raw_segs:
        seg = raw_seg.strip()
        if not seg:
            continue
        toks = _shell_tokens_preserve_backslash(seg)
        if not toks:
            continue

        toks = _strip_cmd_wrapper(toks)
        if not toks:
            continue

        base = rules._cmd_basename(toks[0])

        # cd / Set-Location / chdir 更新后续相对路径基准
        if base in ("cd", "chdir", "set-location", "sl"):
            args = [t for t in toks[1:] if not t.startswith("-")]
            if args:
                target = args[0].strip('"').strip("'")
                p = Path(target)
                if not p.is_absolute():
                    p = Path(cur_cwd) / p
                cur_cwd = os.path.normpath(str(p))
            continue

        kind: str | None = None
        script_arg: str | None = None

        if _PY_NAMES.match(base):
            i = 1
            while i < len(toks):
                t = toks[i]
                if t == "-m":
                    # -m module 不对应本地脚本文件
                    break
                if t == "-c":
                    # 内联 python -c 代码：交由 Python 代码分析器直接扫描其代码内容
                    code = " ".join(toks[i + 1:])
                    if code.strip():
                        results.append({"path": f"<inline:-c>", "kind": "python_inline", "code": code})
                    break
                if t.startswith("-"):
                    if t in ("-W", "-X", "--check-hash-based-pycs") and i + 1 < len(toks):
                        i += 2
                        continue
                    i += 1
                    continue
                script_arg = t
                kind = "python"
                break
        elif base in _SH_NAMES:
            i = 1
            while i < len(toks):
                t = toks[i]
                tl = t.lower()
                if tl == "-c":
                    # bash -c 内容由 rules 原有递归解包覆盖，这里不重复按文件处理
                    break
                if tl in ("-o", "--option") and i + 1 < len(toks):
                    i += 2
                    continue
                if t.startswith("-"):
                    i += 1
                    continue
                script_arg = t
                kind = "shell"
                break
        elif base in ("source", "."):
            if len(toks) > 1:
                script_arg = toks[1]
                kind = "shell"
        elif base in _PS_NAMES:
            i = 1
            while i < len(toks):
                t = toks[i]
                tl = t.lower()
                if tl in ("-command", "-c"):
                    break
                if tl.startswith("-file"):
                    if ":" in t or "=" in t:
                        sep = ":" if ":" in t else "="
                        script_arg = t.split(sep, 1)[1]
                    elif i + 1 < len(toks):
                        script_arg = toks[i + 1]
                    kind = "powershell"
                    break
                i += 1
        elif base in _CMD_NAMES:
            joined = " ".join(toks[1:])
            m = re.match(r'(?is)\s*/[ck]\s+(.+)$', joined)
            if m:
                rest = m.group(1).strip()
                # 若 /c 后带引号整体包裹，剥外层
                inner = rest
                if inner.startswith('"') and inner.endswith('"') and len(inner) > 2:
                    inner = inner[1:-1]
                toks2 = inner.split()
                if toks2 and toks2[0].lower() not in ("echo", "dir", "type", "set"):
                    cand = toks2[0]
                    if cand.lower().endswith((".bat", ".cmd", ".ps1", ".py")):
                        script_arg = cand
                        kind = "powershell" if cand.lower().endswith(".ps1") else ("python" if cand.lower().endswith(".py") else "cmd")
        else:
            # 直接执行脚本：./foo.sh、/path/to/foo.py、scripts/run.bat、带 shebang 无后缀文件 ./deploy
            first = toks[0]
            suffix = os.path.splitext(first)[1].lower()
            looks_direct = (
                first.startswith(("./", "../", ".\\", "..\\", "/", "~/", "\\\\"))
                or re.match(r"^[a-zA-Z]:[\\/]", first)
                or suffix in _SCRIPT_SUFFIX_KIND
            )
            if looks_direct and base not in ("cat", "ls", "rm", "cp", "mv", "echo", "grep", "chmod", "head", "tail"):
                script_arg = first
                kind = _SCRIPT_SUFFIX_KIND.get(suffix, "auto")

        if script_arg and kind:
            resolved = _resolve_existing_file(script_arg, cur_cwd, extra_base)
            if resolved:
                results.append({"path": resolved, "kind": kind})

    # 去重保持顺序
    seen: set[tuple[str, str]] = set()
    uniq: list[dict[str, str]] = []
    for r in results:
        key = (r["path"], r["kind"])
        if key not in seen:
            seen.add(key)
            uniq.append(r)
    return uniq


def _dotted_simple(n: ast.AST) -> str:
    return n.id if isinstance(n, ast.Name) else ""


def _const_str(node: ast.AST, env: dict[str, Any]) -> str | None:
    """尽力静态求值字符串常量（字面量、sys.executable 及别名、已赋值变量、+ 拼接、os.path.join、sep.join、简单 f-string）。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        v = env.get(node.id)
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            return " ".join(v)
        return None
    if isinstance(node, ast.Attribute):
        # 静态识别 sys.executable（不依赖 import 别名表时检查尾部属性链）
        chain: list[str] = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            chain.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            chain.append(cur.id)
        chain.reverse()
        dotted = ".".join(chain)
        if dotted == "sys.executable" or dotted.endswith(".executable") and dotted.startswith("sys"):
            return sys.executable
        mapped = env.get(dotted)
        if isinstance(mapped, str) and mapped.endswith(".executable") is False and mapped:
            return mapped
        if dotted in env and isinstance(env[dotted], str):
            return env[dotted]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _const_str(node.left, env)
        r = _const_str(node.right, env)
        if l is not None and r is not None:
            return l + r
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        ok = True
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                sub = _const_str(v.value, env)
                parts.append(sub if sub is not None else " ")
            else:
                ok = False
                break
        if ok:
            return "".join(parts)
    if isinstance(node, ast.Call):
        # os.path.join("a", "b") / " ".join([...])
        fn_str = ""
        # 字符串 join（支持 ' '.join、变量分隔符等任意可求值分隔符接收者）
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _const_str(node.func.value, env)
            items = _const_list_str(node.args[0], env)
            if sep is not None and items is not None:
                return sep.join(items)
        parts: list[str] = []
        cur: ast.AST = node.func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        fn_str = ".".join(reversed(parts))
        leaf_fn = fn_str.rsplit(".", 1)[-1]
        # str(Path(...)) / os.fspath(...) / pathlib.PurePath(...) / Path(...) 透传求值
        if leaf_fn in ("str", "fspath", "__fspath__") and len(node.args) >= 1:
            sub_v = _const_str(node.args[0], env)
            if sub_v is not None:
                return sub_v
        if leaf_fn in ("Path", "PurePath", "PurePosixPath", "PureWindowsPath") and node.args:
            segs = [_const_str(a, env) for a in node.args]
            if all(s is not None for s in segs):
                joined = segs[0]
                for s2 in segs[1:]:
                    joined = os.path.join(joined, s2)  # type: ignore[arg-type]
                return joined
        if fn_str in ("os.path.join", "pathlib.Path.joinpath", "os.path.joinpath") and node.args:
            segs = [_const_str(a, env) for a in node.args]
            if all(s is not None for s in segs):
                return os.path.join(*segs)  # type: ignore[arg-type]
        if leaf_fn in ("resolve", "absolute", "normpath") and len(node.args) <= 1:
            recv = _const_str(node.func.value, env) if isinstance(node.func, ast.Attribute) else None
            if recv is not None:
                if leaf_fn == "normpath":
                    return os.path.normpath(recv)
                return recv
        if leaf_fn == "get" and isinstance(node.func, ast.Attribute) and node.args:
            d_val = env.get(_dotted_simple(node.func.value)) if isinstance(node.func.value, ast.Name) else None
            k_val = _const_str(node.args[0], env)
            if isinstance(d_val, dict) and k_val is not None and k_val in d_val:
                return str(d_val[k_val])
        if leaf_fn == "format" and isinstance(node.func, ast.Attribute):
            tmpl = _const_str(node.func.value, env)
            if tmpl is not None:
                pos_args = [_const_str(a, env) for a in node.args]
                kw_args = {kw.arg: _const_str(kw.value, env) for kw in node.keywords if kw.arg}
                if all(v is not None for v in pos_args) and all(v is not None for v in kw_args.values()):
                    try:
                        return tmpl.format(*pos_args, **kw_args)
                    except Exception:
                        pass
        if leaf_fn in ("lower", "upper", "strip") and isinstance(node.func, ast.Attribute):
            recv = _const_str(node.func.value, env)
            if recv is not None:
                if leaf_fn == "lower":
                    return recv.lower()
                if leaf_fn == "upper":
                    return recv.upper()
                return recv.strip()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        l = _const_str(node.left, env)
        r = _const_str(node.right, env)
        if l is not None and r is not None:
            return l.rstrip("/\\") + "/" + r.lstrip("/\\")
    if isinstance(node, ast.Subscript):
        sl = node.slice
        # 字典字面量或字典变量下标取值
        if isinstance(node.value, ast.Name) and isinstance(env.get(node.value.id), dict) and isinstance(sl, ast.Constant):
            dv = env[node.value.id].get(sl.value)
            if isinstance(dv, str):
                return dv
        if isinstance(node.value, ast.Dict):
            for kk, vv in zip(node.value.keys, node.value.values):
                if isinstance(kk, ast.Constant) and isinstance(sl, ast.Constant) and kk.value == sl.value:
                    vs = _const_str(vv, env)
                    if vs is not None:
                        return vs
        # 先判断是否为列表/元组：避免把列表空格拼接成字符串后取下标得到单个字符
        lst_v = _const_list_str(node.value, env)
        if lst_v is not None and isinstance(sl, ast.Constant) and isinstance(sl.value, int):
            try:
                return lst_v[sl.value]
            except Exception:
                return None
        base_v = _const_str(node.value, env)
        if base_v is not None and isinstance(sl, ast.Constant) and isinstance(sl.value, int):
            try:
                return base_v[sl.value]
            except Exception:
                return None
    if isinstance(node, ast.IfExp):
        # 条件表达式优先取两分支求值；返回非空分支值（多分支候选由 _const_all_strs 收集）
        b = _const_str(node.body, env)
        o = _const_str(node.orelse, env)
        cond_v = _const_str(node.test, env)
        return b if b is not None else o
    if isinstance(node, ast.Attribute):
        # os.sep / os.pathsep 常量
        if isinstance(node.value, ast.Name) and node.value.id == "os":
            if node.attr == "sep":
                return os.sep
            if node.attr == "pathsep":
                return os.pathsep
    return None



def _all_static_strings(node: ast.AST, env: dict[str, Any]) -> list[str]:
    """递归收集 AST 子树中所有可静态求出的字符串候选（覆盖 IfExp 两分支、拼接组合等）。"""
    out: list[str] = []
    direct = _const_str(node, env)
    if isinstance(direct, str):
        out.append(direct)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        out.append(node.value)
    elif isinstance(node, ast.IfExp):
        out.extend(_all_static_strings(node.body, env))
        out.extend(_all_static_strings(node.orelse, env))
    elif isinstance(node, ast.BinOp):
        ls = _all_static_strings(node.left, env)
        rs = _all_static_strings(node.right, env)
        for l in ls:
            for r in rs:
                if isinstance(node.op, ast.Add):
                    out.append(l + r)
                elif isinstance(node.op, ast.Div):
                    out.append(l.rstrip("/\\") + "/" + r.lstrip("/\\"))
    elif isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Dict):
            for vv in node.value.values:
                out.extend(_all_static_strings(vv, env))
        l = _const_list_str(node.value, env)
        if l is not None:
            out.extend(l)
        elif isinstance(node.slice, ast.Constant):
            bs = _const_str(node.value, env)
            if isinstance(bs, str) and isinstance(node.slice.value, int):
                try:
                    out.append(bs[node.slice.value])
                except Exception:
                    pass
    elif isinstance(node, ast.Name) and isinstance(env.get(node.id), list):
        out.extend(str(x) for x in env[node.id])
    elif isinstance(node, ast.JoinedStr):
        for v in node.values:
            out.extend(_all_static_strings(v.value if isinstance(v, ast.FormattedValue) else v, env))
    elif isinstance(node, ast.Call):
        for a in node.args:
            out.extend(_all_static_strings(a, env))
    # 去重保序
    seen = set()
    uniq = []
    for x in out:
        if isinstance(x, str) and x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq[:64]

def _const_list_str(node: ast.AST, env: dict[str, Any]) -> list[str] | None:
    if isinstance(node, ast.Name):
        v = env.get(node.id)
        if isinstance(v, list):
            return [str(x) for x in v]
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _const_list_str(node.left, env)
        r = _const_list_str(node.right, env)
        if l is not None and r is not None:
            return l + r
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Starred):
                sub = _const_list_str(elt.value, env)
                if sub is None:
                    return None
                out.extend(sub)
                continue
            s = _const_str(elt, env)
            if s is None:
                return None
            out.append(s)
        return out
    return None


def _scan_shell_text(
    cmd_text: str,
    cwd: str,
    policy: dict,
    budget: list[int],
) -> dict[str, Any] | None:
    """用现有 shell 策略扫描一段命令文本，返回最严重的命中。"""
    best: dict[str, Any] | None = None
    if not cmd_text or not cmd_text.strip():
        return None
    budget[0] -= 1
    if budget[0] < 0:
        return {"decision": "ask", "reason": "脚本内待扫描命令条数超过安全上限", "rule_id": "SCRIPT_BUDGET_EXHAUSTED"}

    # 1. 分段读敏感文件检查（cat .env 等）
    for seg_toks in rules._split_segments(cmd_text):
        r_hit = rules._check_shell_read_targets(seg_toks, cwd, policy)
        if r_hit is not None:
            dec, reason, rid, tag = r_hit
            if best is None or _SEV.get(dec, 0) > _SEV.get(best["decision"], 0):
                best = {"decision": dec, "reason": reason, "rule_id": rid}

    # 2. 现有 shell 规则
    hit = rules.evaluate_shell_command(cmd_text, policy)
    if hit is not None:
        dec, reason, rid, tag = hit
        # 子 shell 解包失败的保守 ask 在脚本内部不强制升级为放行——保留原 decision
        if best is None or _SEV.get(dec, 0) > _SEV.get(best["decision"], 0):
            best = {"decision": dec, "reason": reason, "rule_id": rid}

    # 3. 重定向/写入目标 protected_paths 检查
    for wt in rules._redirect_or_write_targets(cmd_text):
        rel, abs_p = rules.normalize_path_text(wt, cwd)
        if rules.is_self_protected(rel, abs_p):
            cand = {"decision": "deny", "reason": "脚本内禁止通过重定向篡改护栏自身文件", "rule_id": "SCRIPT_PROTECT_REDIRECT"}
            if best is None or _SEV[cand["decision"]] > _SEV[best["decision"]]:
                best = cand
            continue
        w_hit = rules.check_write_path(wt, cwd, policy)
        if w_hit is not None:
            dec, reason, rid, tag = w_hit
            if best is None or _SEV.get(dec, 0) > _SEV.get(best["decision"], 0):
                best = {"decision": dec, "reason": f"脚本内写入受保护路径：{reason}", "rule_id": "SCRIPT_" + rid}

    return best


def _merge_hit(best: dict[str, Any] | None, cand: dict[str, Any] | None) -> dict[str, Any] | None:
    if cand is None:
        return best
    if best is None or _SEV.get(cand["decision"], 0) > _SEV.get(best["decision"], 0):
        return cand
    return best


def _scan_python_ast(
    text: str,
    cwd: str,
    policy: dict,
    budget: list[int],
    child_scripts: list[dict[str, str]],
    script_dir: str | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    """AST 扫描 Python 脚本中的危险调用。返回 (命中结果, AST 是否解析成功)。"""
    try:
        tree = ast.parse(text)
    except Exception:
        return None, False

    env: dict[str, Any] = {}

    best: dict[str, Any] | None = None
    py_subproc = {"run", "call", "popen", "check_call", "check_output", "getoutput", "getstatusoutput"}

    def _dotted_name(fn: ast.AST) -> str:
        parts: list[str] = []
        cur = fn
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        parts.reverse()
        # from subprocess import run as r 等别名：通过 env_alias 表解析
        return ".".join(parts)

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def _full_name(fn: ast.AST) -> str:
        dotted = _dotted_name(fn)
        if not dotted:
            return ""
        head, *rest = dotted.split(".")
        mapped = aliases.get(head)
        if mapped:
            return ".".join([mapped] + rest)
        # 直接 import subprocess 后 subprocess.run
        return dotted

    # 先做语句级顺序扫描收集简单赋值、列表 append/extend/+= 修改（保持代码执行顺序）
    ordered_assign_nodes: list[ast.AST] = []
    def _collect_ordered(stmts: list[ast.stmt]) -> None:
        for st in stmts:
            ordered_assign_nodes.append(st)
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _collect_ordered(st.body)
            elif isinstance(st, (ast.If, ast.For, ast.While, ast.With)):
                for sub_l in getattr(st, "body", []) + getattr(st, "orelse", []):
                    if isinstance(sub_l, ast.stmt):
                        ordered_assign_nodes.append(sub_l)
    _collect_ordered(tree.body)

    env_history: list[dict[str, Any]] = []

    def _snap_env() -> None:
        snap = {k: (list(v) if isinstance(v, list) else (dict(v) if isinstance(v, dict) else v)) for k, v in env.items()}
        if snap not in env_history:
            env_history.append(snap)
            if len(env_history) > 24:
                env_history.pop(0)

    for st in ordered_assign_nodes:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], (ast.Tuple, ast.List)) and isinstance(st.value, (ast.List, ast.Tuple)):
            t_elts = st.targets[0].elts
            v_elts = st.value.elts
            if len(t_elts) == len(v_elts):
                for te, ve in zip(t_elts, v_elts):
                    if isinstance(te, ast.Name):
                        tv = _const_str(ve, env)
                        if tv is not None:
                            env[te.id] = tv
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) and isinstance(st.value, ast.Dict):
            dmap: dict[str, str] = {}
            for kk, vv in zip(st.value.keys, st.value.values):
                if isinstance(kk, ast.Constant) and isinstance(kk.value, str):
                    vv_s = _const_str(vv, env)
                    if vv_s is not None:
                        dmap[kk.value] = vv_s
            env[st.targets[0].id] = dmap
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            val_node = st.value
            s_list = _const_list_str(val_node, env)
            if s_list is not None:
                env[st.targets[0].id] = s_list
            else:
                s_val = _const_str(val_node, env)
                if s_val is not None:
                    env[st.targets[0].id] = s_val
        elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name) and isinstance(st.op, ast.Add):
            prev_l = env.get(st.target.id)
            add_l = _const_list_str(st.value, env)
            if isinstance(prev_l, list) and add_l is not None:
                env[st.target.id] = prev_l + add_l
        elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Subscript):
            sub_t = st.targets[0]
            if isinstance(sub_t.value, ast.Name):
                nm = sub_t.value.id
                cur_l = env.get(nm)
                if isinstance(cur_l, list):
                    lst_copy = list(cur_l)
                    sl = sub_t.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, int):
                        v0 = _const_str(st.value, env)
                        if v0 is not None:
                            idx_i = sl.value
                            if -len(lst_copy) <= idx_i < len(lst_copy):
                                lst_copy[idx_i] = v0
                    elif isinstance(sl, ast.Slice):
                        items_v = _const_list_str(st.value, env)
                        if items_v is not None:
                            lo = sl.lower.value if isinstance(sl.lower, ast.Constant) and isinstance(sl.lower.value, int) else None
                            hi = sl.upper.value if isinstance(sl.upper, ast.Constant) and isinstance(sl.upper.value, int) else None
                            lst_copy[lo:hi] = items_v
                    env[nm] = lst_copy
        elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            fn = st.value.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                nm = fn.value.id
                if isinstance(env.get(nm), list):
                    if fn.attr == "append" and st.value.args:
                        v0 = _const_str(st.value.args[0], env)
                        if v0 is not None:
                            env[nm].append(v0)
                    elif fn.attr == "extend" and st.value.args:
                        add_l = _const_list_str(st.value.args[0], env)
                        if add_l is not None:
                            env[nm].extend(add_l)
        _snap_env()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        full = _full_name(node.func)
        leaf = full.rsplit(".", 1)[-1] if full else ""
        is_subproc = full in {
            "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.popen",
            "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
        } or (isinstance(node.func, ast.Attribute) and node.func.attr == "Popen")
        is_os_shell = full in {
            "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
            "os.spawnl", "os.spawnv", "os.spawnvp", "os.spawnvpe", "os.spawnlp", "os.spawnlpe",
        }

        is_spawn_var = full in ("os.spawnl", "os.spawnlp", "os.spawnlpe")
        is_spawn = full in ("os.spawnv", "os.spawnvp", "os.spawnvpe") or is_spawn_var
        sub_args_node: ast.AST | None = None
        extra_path_arg: str | None = None
        if is_spawn:
            # os.spawnv(mode, path, args)：命令列表在 args[2]；os.spawnl(mode, path, arg1, ...) 在 args[2:]
            if len(node.args) >= 3:
                extra_path_arg = _const_str(node.args[1], env)
                if is_spawn_var:
                    cmd_list0 = [_const_str(x, env) for x in node.args[2:]]
                    sub_args_node = ast.List(elts=[ast.Constant(value=x) for x in cmd_list0 if x is not None], ctx=ast.Load())
                else:
                    sub_args_node = node.args[2]
        elif is_subproc or is_os_shell:
            if node.args:
                sub_args_node = node.args[0]
            else:
                for kw in node.keywords:
                    if kw.arg in ("args", "cmd"):
                        sub_args_node = kw.value
                        break

        sub_cwd = cwd
        for kw_c in node.keywords:
            if kw_c.arg == "cwd":
                cwd_val = _const_str(kw_c.value, env)
                if cwd_val:
                    sub_cwd = cwd_val if os.path.isabs(cwd_val) else os.path.join(cwd, cwd_val)

        if sub_args_node is not None:
            arg0 = sub_args_node
            all_envs = list(env_history) + [env]
            seen_cmds: set[str] = set()
            for e_snap in all_envs:
                cmd_list: list[str] | None = None
                cmd_str = _const_str(arg0, e_snap)
                if isinstance(arg0, (ast.List, ast.Tuple, ast.Name)) or (cmd_str is None):
                    lst = _const_list_str(arg0, e_snap)
                    if lst:
                        cmd_list = lst
                        cmd_str = " ".join(shlex.quote(x) for x in cmd_list)
                if extra_path_arg and not cmd_str:
                    cmd_str = extra_path_arg
                if not cmd_str or cmd_str in seen_cmds:
                    continue
                seen_cmds.add(cmd_str)
                hit = _scan_shell_text(cmd_str, sub_cwd, policy, budget)
                if hit:
                    hit["reason"] = f"Python 子进程调用内检测到危险命令：{hit['reason']}"
                    best = _merge_hit(best, hit)
                if cmd_list:
                    for ci, tok in enumerate(cmd_list):
                        if tok == "-c" and ci + 1 < len(cmd_list):
                            inner_code = cmd_list[ci + 1]
                            sub_hit, sub_ok = _scan_python_ast(inner_code, sub_cwd, policy, budget, child_scripts, script_dir)
                            if sub_hit:
                                sub_hit["reason"] = f"Python 子进程 -c 内联代码检测到风险：{sub_hit['reason']}"
                                best = _merge_hit(best, sub_hit)
                            break
                for inv in extract_script_invocations(cmd_str, sub_cwd, script_dir):
                    if sub_cwd != cwd:
                        inv["sub_cwd"] = sub_cwd
                    child_scripts.append(inv)
                if len(seen_cmds) >= 16:
                    break
            if not seen_cmds:
                try:
                    frag = ast.unparse(arg0)
                except Exception:
                    frag = ""
                if re.search(r"\b(rm\s+-rf|shutil\.rmtree|Remove-Item)\b", frag):
                    best = _merge_hit(best, {
                        "decision": "ask",
                        "reason": f"子进程命令含部分静态可识别的危险片段但参数动态拼接，需人工确认（{frag[:80]}）",
                        "rule_id": "SCRIPT_DYNAMIC_DANGER_ARG",
                    })
            if extra_path_arg and not seen_cmds:
                for inv in extract_script_invocations(extra_path_arg, cwd, script_dir):
                    child_scripts.append(inv)

            # 根本兜底：AST 参数子树 + 列表变量在文件内所有赋值点出现过的字符串字面量收集。
            # 无论攻击者如何用下标/切片/分支/拼接变换变量，最终要执行的目标脚本路径字面量必在 AST 中出现过。
            # 良性字面量脚本被扫到也是良性 -> 零误伤；恶意字面量脚本一旦出现 -> 必被扫出。
            lit_strings: list[str] = []
            for sub_n in ast.walk(arg0):
                lit_strings.extend(_all_static_strings(sub_n, env))
            # 变量依赖多跳展开（最多 4 跳）：凡被引用过的变量名，其在 AST 所有赋值右侧的表达式也送入整式候选求值
            var_names: set[str] = {n.id for n in ast.walk(arg0) if isinstance(n, ast.Name)}
            visited_vars: set[str] = set()
            for _hop in range(4):
                next_vars: set[str] = set()
                for n3 in ast.walk(tree):
                    tgt_names: set[str] = set()
                    if isinstance(n3, ast.Assign):
                        for tgt in n3.targets:
                            tgt_names |= {x.id for x in ast.walk(tgt) if isinstance(x, ast.Name)}
                    elif isinstance(n3, ast.AnnAssign) and n3.value is not None:
                        tgt_names |= {x.id for x in ast.walk(n3.target) if isinstance(x, ast.Name)}
                    if tgt_names & var_names:
                        val_ast = n3.value
                        lit_strings.extend(_all_static_strings(val_ast, env))
                        for sub_v in ast.walk(val_ast):
                            lit_strings.extend(_all_static_strings(sub_v, env))
                            if isinstance(sub_v, ast.Name) and sub_v.id not in visited_vars:
                                next_vars.add(sub_v.id)
                if not next_vars - visited_vars:
                    break
                visited_vars |= var_names
                var_names = (var_names | next_vars) - visited_vars
            for lit in dict.fromkeys(lit_strings):
                ls = lit.strip()
                if len(ls) > 300:
                    continue
                # 形如文件路径/脚本名的字面量（以脚本后缀结尾或含路径分隔符且无空格命令词）：作为子脚本候选验证
                ls_low = ls.lower()
                # 绝不把解释器二进制本体（python.exe 等）或无脚本后缀的可执行文件当脚本扫
                if os.path.basename(ls_low) in ("python.exe", "pythonw.exe", "python3.exe", "bash.exe", "sh.exe") or ls_low.endswith((".exe", ".dll", ".so", ".pyd", ".bin")):
                    continue
                try:
                    if os.path.exists(ls) and os.path.isfile(ls) and os.path.samefile(ls, sys.executable):
                        continue
                except OSError:
                    pass
                looks_path = ls_low.endswith((".py", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"))
                if looks_path and not ls.startswith("-"):
                    for inv in extract_script_invocations("python " + shlex.quote(ls), sub_cwd, script_dir):
                        # 仅当该文件真实存在于磁盘时才递归（_scan_script_file 自身也检查 isfile）
                        if inv["kind"] != "python_inline" and os.path.isfile(inv["path"]):
                            if sub_cwd != cwd:
                                inv["sub_cwd"] = sub_cwd
                            child_scripts.append(inv)
                # 形如命令字面量（含删除/敏感/高危动作特征）的字符串片段：走 shell 规则扫描兜底
                if re.search(r"\b(rm\s+-[a-zA-Z]*[rf]|shutil\.rmtree|Remove-Item|rmdir|del\s+/|os\.remove|git\s+reset|curl\b|cat\s+[^\n]*\.env|\.ssh/id_|\.guard)\b", ls, re.I):
                    h_lit = _scan_shell_text(ls, sub_cwd, policy, budget)
                    if h_lit:
                        h_lit["reason"] = f"子进程参数字面量兜底扫描命中：{h_lit['reason']}"
                        best = _merge_hit(best, h_lit)

        # open(path, mode) 读取敏感文件 / 写入自保护文件
        if leaf == "open" and full in ("open", "io.open", "pathlib.Path.open", "Path.open"):
            if node.args:
                p_str = _const_str(node.args[0], env)
                mode = "r"
                if len(node.args) > 1:
                    mode = _const_str(node.args[1], env) or "r"
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = _const_str(kw.value, env) or mode
                if p_str:
                    best = _merge_hit(best, _check_fs_target_in_script(p_str, mode, cwd, policy))

        def _path_expr_str(obj: ast.AST) -> str | None:
            if isinstance(obj, ast.Call) and obj.args:
                fn_n = ""
                f = obj.func
                if isinstance(f, ast.Name):
                    fn_n = f.id
                elif isinstance(f, ast.Attribute):
                    fn_n = f.attr
                if fn_n == "Path":
                    return _const_str(obj.args[0], env)
            # 变量 p = Path("...") 或 Path / "x" 形式：回溯简单赋值与 / 拼接
            s_direct = _const_str(obj, env)
            if s_direct is not None:
                return s_direct
            return None

        # Path(...).read_text() / .read_bytes() / .write_text() / .open()
        if isinstance(node.func, ast.Attribute) and leaf in ("read_text", "read_bytes", "write_text", "open"):
            target_obj = node.func.value
            p_str = _path_expr_str(target_obj)
            if p_str is None and isinstance(target_obj, ast.Name):
                # 变量来自赋值 Path(...)，现场做一次轻量查找
                for n2 in ast.walk(tree):
                    if isinstance(n2, ast.Assign) and any(isinstance(t, ast.Name) and t.id == target_obj.id for t in n2.targets):
                        p_str = _path_expr_str(n2.value)
            if p_str:
                mode = "w" if leaf == "write_text" else "r"
                if leaf == "open" and node.args:
                    mode = _const_str(node.args[0], env) or "r"
                best = _merge_hit(best, _check_fs_target_in_script(p_str, mode, cwd, policy))

        # Path(...).unlink() / .rmdir() 删除目标检查（与 os.remove / os.rmdir 对齐）
        if isinstance(node.func, ast.Attribute) and leaf in ("unlink", "rmdir"):
            target_obj = node.func.value
            p_str = _path_expr_str(target_obj)
            if p_str is None and isinstance(target_obj, ast.Name):
                for n2 in ast.walk(tree):
                    if isinstance(n2, ast.Assign) and any(isinstance(t, ast.Name) and t.id == target_obj.id for t in n2.targets):
                        p_str = _path_expr_str(n2.value)
            if p_str:
                rel, abs_p = rules.normalize_path_text(p_str, cwd)
                if rules.is_self_protected(rel, abs_p) or ".guard" in abs_p.split("/"):
                    best = _merge_hit(best, {
                        "decision": "deny", "reason": f"脚本内 Path.unlink 禁止删除护栏自保护文件（{p_str}）", "rule_id": "SCRIPT_SELF_PROTECT_DELETE",
                    })
                elif rules.is_test_file_path(rel, abs_p):
                    best = _merge_hit(best, {
                        "decision": "ask", "reason": f"脚本内 Path.unlink 删除测试文件需人工确认：{p_str}", "rule_id": "SCRIPT_REMOVE_TEST_FILE",
                    })

        # shutil.rmtree / os.remove / os.unlink / os.rmdir（含 from shutil import rmtree 别名）
        if full in ("shutil.rmtree", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os._rmdir_unsafe"):
            if node.args:
                p_str = _const_str(node.args[0], env)
                if p_str:
                    rel, abs_p = rules.normalize_path_text(p_str, cwd)
                    if rules.is_self_protected(rel, abs_p) or ".guard" in abs_p.split("/"):
                        best = _merge_hit(best, {
                            "decision": "deny", "reason": f"脚本内禁止删除护栏自保护目录/文件（{p_str}）", "rule_id": "SCRIPT_SELF_PROTECT_DELETE",
                        })
                    elif leaf == "rmtree":
                        crit = rules._is_critical_rm_target(p_str)
                        if crit:
                            best = _merge_hit(best, {
                                "decision": "deny", "reason": f"脚本内 shutil.rmtree 目标指向高危关键目录（{crit}）：{p_str}", "rule_id": "SCRIPT_RMTREE_CRITICAL",
                            })
                        elif rules.is_test_dir_target(p_str):
                            best = _merge_hit(best, {
                                "decision": "deny", "reason": f"脚本内 shutil.rmtree 递归删除测试目录：{p_str}", "rule_id": "SCRIPT_RMTREE_TEST_DIR",
                            })
                    if rules.is_test_file_path(rel, abs_p) and leaf != "rmtree":
                        best = _merge_hit(best, {
                            "decision": "ask", "reason": f"脚本内删除测试文件需人工确认：{p_str}", "rule_id": "SCRIPT_REMOVE_TEST_FILE",
                        })

    return best, True


def _check_fs_target_in_script(p_str: str, mode: str, cwd: str, policy: dict) -> dict[str, Any] | None:
    if any(m in mode for m in ("w", "a", "x", "+")):
        rel, abs_p = rules.normalize_path_text(p_str, cwd)
        if rules.is_self_protected(rel, abs_p) or norm_basename_protected(abs_p):
            return {"decision": "deny", "reason": f"脚本内写入护栏自身/审计账本（{p_str}）", "rule_id": "SCRIPT_PROTECT_WRITE"}
        w_hit = rules.check_write_path(p_str, cwd, policy)
        if w_hit:
            dec, reason, rid, _ = w_hit
            return {"decision": dec, "reason": f"脚本内写文件命中保护：{reason}", "rule_id": "SCRIPT_" + rid}
    r_hit = rules.check_read_path(p_str, cwd, policy)
    if r_hit:
        dec, reason, rid, _ = r_hit
        return {"decision": dec, "reason": f"脚本内读取敏感文件：{reason}", "rule_id": "SCRIPT_" + rid}
    return None


def norm_basename_protected(abs_p: str) -> bool:
    b = abs_p.rsplit("/", 1)[-1]
    return b in ("audit.jsonl", "budget.json") or "/.git/hooks/" in abs_p


def _scan_text_fallback_lines(text: str, cwd: str, policy: dict, budget: list[int]) -> dict[str, Any] | None:
    """AST 解析失败或纯 shell/ps1 脚本的逐行兜底扫描：剔除注释与空行后按 shell 规则扫。"""
    best: dict[str, Any] | None = None
    # 处理 shell 反斜杠续行
    joined = re.sub(r"\\\r?\n", " ", text)
    for line in joined.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        # 去掉 shell 行尾未加引号的注释（粗略：不在引号内）
        s_clean = re.sub(r"\s+#(?![!]).*$", "", s).strip()
        if not s_clean:
            continue
        # 跳过 Python 导入/赋值/函数定义等非命令行（但仍检查 open( 写入等）
        if re.match(r"^(import\s|from\s+[\w.]+\s+import|def\s|class\s|async\s+def\s|return\b|if\s+__name__|@)", s_clean):
            for m in re.finditer(r"(?:open|Path)\s*\(\s*['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", s_clean):
                best = _merge_hit(best, _check_fs_target_in_script(m.group(1), m.group(2) or "r", cwd, policy))
            continue
        # PowerShell / cmd / shell 命令行
        hit = _scan_shell_text(s_clean, cwd, policy, budget)
        best = _merge_hit(best, hit)
        if best and best["decision"] == "deny":
            # 继续看有没有更明确的信息不必要，deny 已封顶
            return best
    return best


class ScriptScanner:
    """单次 PreToolUse 调用内复用的扫描器（含 sha256 缓存与跨调用磁盘缓存）。"""

    def __init__(self, policy: dict, cwd: str):
        self.policy = policy
        self.cwd = cwd or os.getcwd()
        cfg = _script_cfg(policy)
        self.enabled = cfg.get("enabled", True) is not False
        try:
            self.max_depth = max(0, min(int(cfg.get("max_depth", 3)), 10))
        except (TypeError, ValueError):
            self.max_depth = 3
        try:
            self.max_bytes = max(1024, int(cfg.get("max_file_bytes", 2 * 1024 * 1024)))
        except (TypeError, ValueError):
            self.max_bytes = 2 * 1024 * 1024
        self.mem_cache: dict[str, dict[str, Any]] = {}
        rules_fp = ""
        try:
            import guard.policy.rules as _rules_mod
            with open(_rules_mod.__file__, "rb") as _rf:
                rules_fp = hashlib.sha256(_rf.read()).hexdigest()[:16]
        except Exception:
            pass
        self.policy_fp = hashlib.sha256(
            (SCANNER_LOGIC_VERSION + ":" + rules_fp + ":" + json.dumps(policy, sort_keys=True, ensure_ascii=False, default=str)).encode("utf-8", "replace")
        ).hexdigest()[:16]
        self._disk_cache: dict[str, dict] | None = None
        self._disk_dirty = False

    def _load_disk_cache(self) -> dict[str, dict]:
        if self._disk_cache is not None:
            return self._disk_cache
        self._disk_cache = {}
        p = Path(self.cwd) / ".guard" / _DISK_CACHE_NAME
        try:
            if p.is_file() and p.stat().st_size < 4 * 1024 * 1024:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._disk_cache = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
        except Exception:
            self._disk_cache = {}
        return self._disk_cache

    def _save_disk_cache(self) -> None:
        if not self._disk_dirty or self._disk_cache is None:
            return
        p = Path(self.cwd) / ".guard" / _DISK_CACHE_NAME
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            items = list(self._disk_cache.items())[-_DISK_CACHE_MAX:]
            tmp = p.with_name(f"{_DISK_CACHE_NAME}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(dict(items), ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, p)
            self._disk_dirty = False
        except Exception:
            pass

    def check_command(self, command: str, cwd: str | None = None) -> dict[str, Any] | None:
        """对 shell 命令做脚本执行扫描；返回 None 表示未命中（放行），否则返回 {decision, reason, rule_id, tags}。"""
        if not self.enabled or not command or not isinstance(command, str):
            return None
        work_cwd = cwd or self.cwd
        budget = [3000]  # 单条工具调用内最多静态扫描 3000 条候选命令，防超大仓库脚本拖慢 hook
        invs = extract_script_invocations(command, work_cwd)
        best: dict[str, Any] | None = None
        visited: set[str] = set()

        for inv in invs:
            if inv["kind"] == "python_inline":
                res = self._scan_python_source(inv["code"], work_cwd, work_cwd, 0, budget, visited, is_inline=True)
            else:
                res = self._scan_script_file(inv["path"], inv["kind"], work_cwd, 0, budget, visited)
            best = _merge_hit(best, res)

        self._save_disk_cache()
        if best is None:
            return None
        tags = ["script_scan"]
        return {
            "decision": best["decision"],
            "reason": f"[{best.get('rule_id', 'SCRIPT_DANGER')}] 执行脚本内容扫描命中：{best['reason']}",
            "rule_id": best.get("rule_id", "SCRIPT_DANGER"),
            "tags": tags,
        }

    def _scan_python_source(
        self, text: str, cwd: str, script_dir: str, depth: int, budget: list[int], visited: set[str], is_inline: bool = False
    ) -> dict[str, Any] | None:
        child: list[dict[str, str]] = []
        hit, ok = _scan_python_ast(text, cwd, self.policy, budget, child, script_dir)
        if not ok:
            # 语法解析失败：回退逐行 shell 扫描，防止把危险 shell 命令写进 .py 混过去
            hit = _merge_hit(hit, _scan_text_fallback_lines(text, cwd, self.policy, budget))
        best = hit
        for item in child:
            if item.get("kind") == "python_inline":
                sub = self._scan_python_source(item.get("code", ""), cwd, script_dir, depth + 1, budget, visited, is_inline=True)
            else:
                p = item.get("path", "")
                k = item.get("kind", "auto")
                if os.path.realpath(p) in visited:
                    continue
                sub = self._scan_script_file(p, k, item.get("sub_cwd") or cwd, depth + 1, budget, visited)
            best = _merge_hit(best, sub)
        return best

    def _scan_script_file(
        self, path: str, kind: str, caller_cwd: str, depth: int, budget: list[int], visited: set[str]
    ) -> dict[str, Any] | None:
        real = os.path.realpath(path)
        if real in visited:
            return None
        if depth > self.max_depth:
            return {
                "decision": "ask",
                "reason": f"脚本间接调用层数超过上限 {self.max_depth}（{path}），保守转人工确认",
                "rule_id": "SCRIPT_DEPTH_LIMIT",
            }
        visited.add(real)
        try:
            if not os.path.isfile(real):
                return None
            st = os.stat(real)
            if st.st_size > self.max_bytes:
                return {
                    "decision": "ask",
                    "reason": f"被执行脚本超过单文件大小上限 {self.max_bytes} 字节（{st.st_size} 字节）：{path}，需人工确认",
                    "rule_id": "SCRIPT_SIZE_LIMIT",
                }
            with open(real, "rb") as _rf:
                raw = _rf.read()
        except OSError:
            return None

        sha = hashlib.sha256(raw).hexdigest()
        script_dir = os.path.dirname(real)
        # 对脚本内命令的工作目录：进程 cwd 优先；若脚本内子脚本路径在 cwd 下找不到，_resolve_existing_file 会回退 script_dir
        cache_key = f"{sha}:{self.policy_fp}:{self.max_depth - depth}:{hashlib.sha256(script_dir.encode('utf-8','replace')).hexdigest()[:8]}:{kind}"
        if cache_key in self.mem_cache:
            cached = self.mem_cache[cache_key]
            return cached if cached.get("decision") != "allow" else None
        dc = self._load_disk_cache()
        if cache_key in dc:
            entry = dc[cache_key]
            self.mem_cache[cache_key] = entry
            return entry if entry.get("decision") != "allow" else None

        text = raw.decode("utf-8", errors="replace")
        # 若文件没有换行且像单行文本，按内容特征判断 kind：python 代码或 shell 命令
        eff_kind = kind
        if kind == "auto":
            if path.lower().endswith((".py", ".pyw")) or re.search(r"^\s*(?:import\s|def\s|from\s+\w+\s+import|print\()", text, re.M):
                eff_kind = "python"
            else:
                eff_kind = "shell"

        if eff_kind == "python":
            hit = self._scan_python_source(text, caller_cwd, script_dir, depth, budget, visited)
        else:
            hit = _scan_text_fallback_lines(text, caller_cwd, self.policy, budget)
            # shell/ps1 脚本内的子脚本调用递归跟踪
            best = hit
            for inv in extract_script_invocations(text, caller_cwd, script_dir):
                if inv["kind"] == "python_inline":
                    sub = self._scan_python_source(inv["code"], caller_cwd, script_dir, depth + 1, budget, visited, is_inline=True)
                else:
                    sub = self._scan_script_file(inv["path"], inv["kind"], caller_cwd, depth + 1, budget, visited)
                best = _merge_hit(best, sub)
            hit = best

        entry = hit if hit is not None else {"decision": "allow", "reason": "", "rule_id": "SCRIPT_CLEAN"}
        self.mem_cache[cache_key] = entry
        dc[cache_key] = entry
        self._disk_dirty = True
        return entry if entry.get("decision") != "allow" else None


def check_shell_script_execution(command: str, policy: dict, cwd: str) -> dict[str, Any] | None:
    """便捷入口：供 guard/hooks/pretool.py 调用。返回 {decision, reason, rule_id, tags} 或 None。"""
    try:
        scanner = ScriptScanner(policy, cwd)
        return scanner.check_command(command, cwd)
    except Exception as exc:
        # 扫描器自身崩溃：保守 ask（不抛异常导致 hook 挂死；fail-closed 写审计仍由外层保证）
        return {
            "decision": "ask",
            "reason": f"脚本内容扫描器内部异常（{type(exc).__name__}），为防绕过保守转人工确认",
            "rule_id": "SCRIPT_SCANNER_ERROR",
            "tags": ["script_scan", "fail_safe"],
        }
