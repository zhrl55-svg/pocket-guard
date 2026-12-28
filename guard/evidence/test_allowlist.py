"""`--test-cmd` 测试命令白名单。

安全模型：verify_claim 以 shell=False 执行 argv，但仍要防两类风险：
1. 命令本身试图串联/重定向/命令替换（;、&&、|、>、`、$( 等）；
2. 非测试命令（如 python -c "..."、python evil.py、curl、rm）伪装成测试命令。
自定义 allowed_test_commands 显式声明的精确/前缀模板可放行特定夹具命令（如 python -c ...）。
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex

_META_CHARS_LIST = (";", "&&", "||", "|", ">", "<", "`", "$(")
_PUNCT_CHARS = frozenset(";|&><()")
_PY_INTERP_RE = re.compile(r"^python(\d+(\.\d+)?)?$|^py$")
_PY_NOARG_FLAGS = frozenset({"-B", "-u", "-O", "-OO", "-q", "-s", "-I", "-E", "-S", "-P", "-b", "-bb", "-d", "-v"})


def _not_allowed(reason: str) -> tuple[bool, str]:
    return False, f"test_cmd_not_allowed: {reason}"


def _raw_string_has_metachars(raw: str) -> str | None:
    """对原始字符串做 shell 元字符扫描（引号内分号/括号不算控制符；反引号与 $( 一律拒）。"""
    if "`" in raw or "$(" in raw:
        return "包含反引号或 $(...) 命令替换结构"
    if "%comspec%" in raw.lower():
        return "包含 %COMSPEC% shell 调用"
    if "\n" in raw or "\r" in raw:
        return "包含换行符（疑似多行命令串联）"
    try:
        lex = shlex.shlex(raw, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        for tok in lex:
            if tok and all(ch in _PUNCT_CHARS for ch in tok):
                return f"包含未引号包裹的 shell 控制符 {tok!r}"
    except ValueError as e:
        return f"命令引号/转义解析失败: {e}"
    return None


def _argv_has_metachars(argv: list[str]) -> str | None:
    for tok in argv:
        for m in _META_CHARS_LIST:
            if m in tok:
                return f"参数 {tok!r} 含 shell 元字符 {m!r}"
        low = tok.lower()
        if "%comspec%" in low or "cmd /c" in low or "cmd.exe /c" in low or "powershell -c" in low:
            return f"参数 {tok!r} 含显式 shell 调用"
    return None


def _split_string_cmd(raw: str) -> list[str]:
    """将字符串命令拆为 argv：Windows 用 posix=False 保留反斜杠并剥成对双引号。"""
    if os.name == "nt":
        parts = shlex.split(raw, posix=False)
        out = []
        for p in parts:
            if len(p) >= 2 and p[0] == p[-1] == '"':
                p = p[1:-1]
            out.append(p)
        return [p for p in out if p]
    return shlex.split(raw, posix=True)


def _load_policy_from_workdir(workdir: str | None) -> tuple[dict, str | None]:
    base = workdir if workdir else os.getcwd()
    p = os.path.join(base, ".guard", "policy.json")
    if not os.path.isfile(p):
        return {}, None
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}, "policy.json 顶层不是 JSON 对象"
        return data, None
    except Exception as e:
        return {}, f"{type(e).__name__}: {e}"


def _basename_no_ext(token0: str) -> str:
    name = str(token0).replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".bat", ".cmd"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _has_pytest_c_flag(tokens: list[str]) -> bool:
    for t in tokens:
        if t == "-c" or t.startswith("-c=") or (t.startswith("-c") and len(t) > 2 and not t.startswith("--")):
            return True
    return False


def _check_builtin_allowed(argv: list[str]) -> tuple[bool, str]:
    name = _basename_no_ext(argv[0])
    rest = argv[1:]

    if name in ("pytest", "py.test"):
        if _has_pytest_c_flag(rest):
            return _not_allowed("pytest 参数中含 -c 配置/执行注入风险参数")
        return True, ""

    if _PY_INTERP_RE.match(name):
        i = 0
        after_ddash = False
        while i < len(rest):
            t = rest[i]
            if t == "-m":
                break
            if t == "--":
                after_ddash = True
                i += 1
                break
            if not t.startswith("-"):
                break
            if t == "-c" or t.startswith("-c") or t.startswith("--command"):
                return _not_allowed("解释器 -c/--command 直接执行代码不在默认白名单")
            if t in ("-W", "-X"):
                if i + 1 >= len(rest):
                    return _not_allowed(f"{t} 缺少参数值")
                i += 2
                continue
            if (t.startswith("-W") or t.startswith("-X")) and len(t) > 2:
                i += 1
                continue
            if t in _PY_NOARG_FLAGS:
                i += 1
                continue
            if name == "py" and (re.match(r"^-\d+(\.\d+)?$", t) or t.startswith("-V:")):
                i += 1
                continue
            return _not_allowed(f"解释器含未识别的 flag {t!r}，拒绝放行（fail-closed）")

        if after_ddash:
            # python -- -m pytest 在真实解释器中是把 -m 当脚本名执行，并非 -m 模块语义
            return _not_allowed("解释器参数含 -- 结束标志，拒绝 -- 后执行其它程序")
        if i >= len(rest) or rest[i] != "-m":
            return _not_allowed("解释器调用仅允许 python -m pytest / python -m unittest 形式")
        if i + 1 >= len(rest):
            return _not_allowed("-m 后缺少模块名")
        module = rest[i + 1]
        mod_args = rest[i + 2 :]
        if module == "pytest":
            if _has_pytest_c_flag(mod_args):
                return _not_allowed("pytest 参数中含 -c 危险参数")
            return True, ""
        if module == "unittest":
            return True, ""
        return _not_allowed(f"-m 模块 {module!r} 非 pytest/unittest，默认拒绝")

    return _not_allowed(f"命令 {argv[0]!r} 不在默认测试白名单（默认仅允许 pytest / python -m pytest / python -m unittest）")


def _template_matches(toks: list[str], argv: list[str]) -> bool:
    if len(argv) < len(toks):
        return False
    for idx, t in enumerate(toks):
        a = argv[idx]
        if "*" in t:
            if not fnmatch.fnmatchcase(a, t):
                return False
        else:
            if idx == 0:
                if os.path.normcase(os.path.normpath(a)) != os.path.normcase(os.path.normpath(t)) and a != t:
                    return False
            elif a != t:
                return False
    return True


def check_test_command_allowed(
    test_command: list[str] | str | None,
    policy: dict | None = None,
    workdir: str | None = None,
) -> tuple[bool, str]:
    """检查测试命令是否在允许范围内，返回 (是否允许, 原因)。拒绝原因以 test_cmd_not_allowed: 开头。"""
    if test_command is None:
        return _not_allowed("测试命令为空")
    if isinstance(test_command, str):
        raw = test_command
        if not raw.strip():
            return _not_allowed("测试命令为空")
        meta_err = _raw_string_has_metachars(raw)
        if meta_err:
            return _not_allowed(meta_err)
        try:
            argv = _split_string_cmd(raw)
        except ValueError as e:
            return _not_allowed(f"命令解析失败（shlex 错误）: {e}")
        # 同时用 posix=True 再解析一遍检测粘连在 token 尾的元字符（如 -q;）
        try:
            posix_argv = shlex.split(raw, posix=True)
        except ValueError:
            posix_argv = list(argv)
        # posix_argv 与 argv 任一分词结果含元字符都拒绝（字符串命令未经用户显式模板豁免前从严）
        str_meta_reason = _argv_has_metachars(posix_argv) or _argv_has_metachars(argv)
    elif isinstance(test_command, (list, tuple)):
        if not test_command:
            return _not_allowed("测试命令为空")
        argv = []
        for x in test_command:
            if not isinstance(x, (str, os.PathLike)):
                return _not_allowed(f"命令参数类型非法: {type(x).__name__}")
            argv.append(os.fspath(x) if isinstance(x, os.PathLike) else x)
        if not argv or not any(a.strip() for a in argv) or not argv[0].strip():
            return _not_allowed("测试命令为空")
        str_meta_reason = None
    else:
        return _not_allowed(f"test_command 类型不支持: {type(test_command).__name__}")

    if policy is None:
        pol, p_err = _load_policy_from_workdir(workdir)
        if p_err is not None:
            return _not_allowed(f"policy_load_failed: 读取策略文件失败: {p_err}")
    elif isinstance(policy, dict):
        pol = policy
    else:
        return _not_allowed("policy_load_failed: policy 参数不是 dict")

    # 空命令在任何情况下都拒绝（上方已拦截）
    if pol.get("test_allowlist_enabled") is False:
        return True, ""

    custom_raw = pol.get("allowed_test_commands")
    if isinstance(custom_raw, str):
        custom_list = [custom_raw]
    elif isinstance(custom_raw, (list, tuple)):
        custom_list = [c for c in custom_raw if isinstance(c, str)]
    else:
        custom_list = []

    # 1) 元字符硬防线对所有命令先生效，防 `pytest *` 模板搭配 `-q; rm` 绕过。
    #    唯一例外：list argv（subprocess shell=False 执行）且用户**显式**模板含 `-c` 时，
    #    紧随 `-c` 的 Python 代码参数内部允许出现代码分号 `;`（它不经 shell 解析），
    #    但命令字符串输入（str）仍严格拒绝一切未引号 shell 控制符，杜绝拼接绕过。
    explicit_c_template = False
    for tmpl in custom_list:
        try:
            if "-c" in _split_string_cmd(tmpl):
                explicit_c_template = True
                break
        except Exception:
            pass

    if isinstance(test_command, str):
        if str_meta_reason is not None:
            return _not_allowed(str_meta_reason)

    for idx, tok in enumerate(argv):
        if idx > 0 and argv[idx - 1] == "-c" and explicit_c_template and isinstance(test_command, (list, tuple)):
            continue  # 显式授权的 -c 代码体（shell=False 直传解释器，不经 shell）
        meta_err = _argv_has_metachars([tok])
        if meta_err is not None:
            return _not_allowed(meta_err)

    # 2) 用户显式自定义模板匹配（模板自身同样不得含元字符；支持精确或前缀 token 匹配）
    for tmpl in custom_list:
        if not tmpl.strip():
            continue
        if _raw_string_has_metachars(tmpl) is not None:
            continue
        try:
            t_toks = _split_string_cmd(tmpl)
        except ValueError:
            continue
        # 模板自身非 -c 代码占位 token 不得含元字符
        bad_tmpl_tok = False
        for ti, t in enumerate(t_toks):
            if t == "*" or (ti > 0 and t_toks[ti - 1] == "-c"):
                continue
            if _argv_has_metachars([t]):
                bad_tmpl_tok = True
                break
        if bad_tmpl_tok:
            continue
        if t_toks and _template_matches(t_toks, argv):
            return True, ""

    # 3) 内置默认白名单（replace_default 仅在自定义列表非空时生效，防误配空列表锁死）
    replace_default = pol.get("allowed_test_commands_replace_default") is True and bool(custom_list)
    if replace_default:
        return _not_allowed("命令不匹配 allowed_test_commands（已开启 allowed_test_commands_replace_default）")

    return _check_builtin_allowed(argv)
