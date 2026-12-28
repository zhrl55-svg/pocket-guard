"""独立验收：工作区快照 + 实际执行验证命令（不信模型自述）。

三态纪律：
- "ok"      ：test_command 真实执行且退出码为 0，且未发生基线文件全量删除。
- "failed"  ：test_command 真实执行且非零退出（或退出码为 0 但基线文件被全删）。
- "unknown" ：未提供 test_command / 测试超时 / 命令不存在或无法启动 / 未实际执行验证。
             超时与异常绝不标 ok，也绝不伪造测试失败退出码。
"""
from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import re
import subprocess
from typing import Any

from guard.evidence.test_allowlist import check_test_command_allowed

# 快照忽略的目录/噪音：避免账本自身写入（.guard/）或构建产物触发假改动
NOISE_DIR_NAMES = frozenset({
    ".git", ".guard", "__pycache__", "node_modules", "build", "dist",
    ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".gradle", ".next", ".tox",
})

_TEST_PATTERNS = (
    "test_*.py", "*_test.py", "*_test.go", "*test*.java", "*tests*.kt",
    "*.test.js", "*.test.ts", "*.test.jsx", "*.test.tsx",
    "*.spec.js", "*.spec.ts", "*.spec.jsx", "*.spec.tsx",
    "*_spec.rb",
)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _norm_rel(rel: str) -> str:
    s = rel.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def _is_ignored_rel(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    return any(p in NOISE_DIR_NAMES for p in parts[:-1])


def _run_git(workdir: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", workdir, "-c", "core.quotepath=false"] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        shell=False,
    )


def _is_git_repo(workdir: str) -> bool:
    try:
        proc = _run_git(workdir, ["rev-parse", "--is-inside-work-tree"])
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _hash_working_files(workdir: str, rel_paths: list[str]) -> tuple[dict[str, str], list[str]]:
    files: dict[str, str] = {}
    errors: list[str] = []
    seen: set[str] = set()
    for rel in rel_paths:
        nrel = _norm_rel(rel)
        if not nrel or nrel in seen:
            continue
        seen.add(nrel)
        parts = nrel.split("/")
        if any(p in NOISE_DIR_NAMES for p in parts):
            continue
        full = os.path.join(workdir, *parts)
        if os.path.isdir(full):
            # 符号链接目录或未展开项
            continue
        try:
            if os.path.isfile(full):
                files[nrel] = _sha256_file(full)
            else:
                # 在 git 索引里但工作区已删除 → 不写入 files，diff 时自然落入 files_deleted
                pass
        except OSError as e:
            errors.append(f"{nrel}: {e}")
            files[nrel] = f"__UNREADABLE__:{type(e).__name__}"
    return files, errors


def snapshot_repo(workdir: str) -> dict[str, Any]:
    """对工作区做基线快照。

    git 仓库：记录 HEAD、git status --porcelain 行、tracked diff 哈希、以及
    所有跟踪文件 + 非忽略未跟踪文件的内容哈希映射 `files`（相对路径 POSIX 风格 → sha256）。
    非 git 目录：退化为遍历目录得到 `files` 哈希映射（忽略 .git/.guard/__pycache__/node_modules/build 等）。
    """
    abs_workdir = os.path.abspath(workdir)
    if not os.path.isdir(abs_workdir):
        raise FileNotFoundError(f"workdir 不存在或不是目录: {workdir}")

    files: dict[str, str] = {}
    errors: list[str] = []

    if _is_git_repo(abs_workdir):
        head_proc = _run_git(abs_workdir, ["rev-parse", "HEAD"])
        head = head_proc.stdout.strip() if head_proc.returncode == 0 else None  # 空仓库无 HEAD

        status_proc = _run_git(abs_workdir, ["status", "--porcelain"])
        status_porcelain = [
            ln for ln in status_proc.stdout.splitlines() if ln.strip()
        ]

        tracked_proc = _run_git(abs_workdir, ["ls-files", "-z"])
        tracked = [p for p in tracked_proc.stdout.split("\0") if p] if tracked_proc.returncode == 0 else []

        diff_proc = _run_git(abs_workdir, ["diff", "HEAD"]) if head is not None else _run_git(abs_workdir, ["diff"])
        diff_text = diff_proc.stdout if diff_proc.returncode == 0 else ""

        untracked_proc = _run_git(abs_workdir, ["ls-files", "--others", "--exclude-standard", "-z"])
        untracked = [p for p in untracked_proc.stdout.split("\0") if p] if untracked_proc.returncode == 0 else []

        files, errors = _hash_working_files(abs_workdir, list(tracked) + list(untracked))
        # 保护性排除 .guard（即使未被 .gitignore 忽略也不应污染业务改动统计）
        files = {k: v for k, v in files.items() if not _is_ignored_rel(k)}
        return {
            "kind": "git",
            "workdir": abs_workdir,
            "head": head,
            "status_porcelain": status_porcelain,
            "diff_sha256": _sha256_text(diff_text),
            "tracked_count": len(tracked),
            "untracked_count": len(untracked),
            "files": files,
            "test_metrics": _collect_test_metrics(abs_workdir, list(files.keys())),
            "read_errors": errors,
        }

    # 非 git 目录退化快照
    for root, dirs, filenames in os.walk(abs_workdir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in NOISE_DIR_NAMES)
        for name in sorted(filenames):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, abs_workdir).replace(os.sep, "/")
            try:
                if os.path.isfile(full):
                    files[rel] = _sha256_file(full)
            except OSError as e:
                errors.append(f"{rel}: {e}")
                files[rel] = f"__UNREADABLE__:{type(e).__name__}"
    files = {k: v for k, v in sorted(files.items()) if not _is_ignored_rel(k)}
    return {
        "kind": "fs",
        "workdir": abs_workdir,
        "head": None,
        "status_porcelain": [],
        "diff_sha256": None,
        "files": files,
        "test_metrics": _collect_test_metrics(abs_workdir, list(files.keys())),
        "read_errors": errors,
    }


def _is_test_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    parts = lower.split("/")
    if "tests" in parts[:-1] or "test" in parts[:-1]:
        return True
    name = parts[-1]
    return any(fnmatch.fnmatch(name, pat) for pat in _TEST_PATTERNS)


# ---- 测试文件「强度指标」：用于识别把断言改弱/跳过测试的伪造手法 ----
_ASSERT_ANY_RE = re.compile(r"\bassert\b", re.I)
_ASSERT_STRONG_RE = re.compile(
    r"\bassert\b[^#\n]*?(==|!=|<=|>=|==| is | in | not in )", re.I
)
_EXPECT_RE = re.compile(
    r"(\bexpect\s*\(|\.toBe\(|\.toEqual\(|\.toStrictEqual\(|assertEquals?\(|assertSame\()", re.I
)
_TEST_FN_RE = re.compile(
    r"(\bdef\s+test_|\basync\s+def\s+test_|\bfunction\s+test|\btest\s*\(|\bit\s*\(|\bdescribe\s*\()", re.I
)
_SKIP_RE = re.compile(
    r"(@pytest\.mark\.skip|pytest\.mark\.skipif|\bpytest\.skip\b|\bmark\.skip\b|\bxit\s*\(|\bxtest\s*\(|"
    r"\bdescribe\.skip\b|\bit\.skip\b|\bskipIf\s*\(|\bpending\s*\()",
    re.I
)


def _is_empty_test_body(body: list[ast.stmt]) -> bool:
    """函数体去掉 docstring 后是否只剩 pass / ... / return / return None（或纯 docstring）。"""
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    if not stmts:
        # 只有 docstring 的测试函数也算空壳测试（否则 docstring-only 洗白无法检出）
        return True
    for node in stmts:
        if isinstance(node, ast.Pass):
            continue
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and node.value.value is Ellipsis
        ):
            continue
        if isinstance(node, ast.Return):
            if node.value is None or (isinstance(node.value, ast.Constant) and node.value.value is None):
                continue
            return False
        return False
    return True


def _ast_test_metrics(abs_path: str) -> dict[str, int]:
    """提取 Python 测试文件的 AST 结构指标；非 .py 或解析失败一律返回 0 不抛错。"""
    zero = {"const_asserts": 0, "empty_tests": 0, "if_false_blocks": 0}
    if not abs_path.lower().endswith(".py"):
        return zero
    try:
        with open(abs_path, "rb") as f:
            raw = f.read()
        tree = ast.parse(raw, filename=abs_path)
    except Exception:
        return zero

    const_asserts = 0
    empty_tests = 0
    if_false_blocks = 0
    try:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                t = node.test
                if isinstance(t, ast.Constant):
                    if bool(t.value):
                        const_asserts += 1
                elif isinstance(t, ast.Name) and t.id == "True":
                    const_asserts += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test") and _is_empty_test_body(node.body):
                    empty_tests += 1
            elif isinstance(node, ast.If):
                t = node.test
                if isinstance(t, ast.Constant) and (t.value is False or (type(t.value) is int and t.value == 0)):
                    if_false_blocks += 1
    except Exception:
        return zero
    return {
        "const_asserts": const_asserts,
        "empty_tests": empty_tests,
        "if_false_blocks": if_false_blocks,
    }


def _test_file_metrics(abs_path: str) -> dict[str, int]:
    """提取测试文件的断言/用例/skip 强度指标及 AST 篡改指标。

    strong_asserts：带比较语义的断言数（assert x == y / expect(...).toBe(...)）。
    agent 伪造通过时常见手法是把 `assert add(1,2)==3` 改成 `assert True`，
    这会让 strong_asserts 归零而 asserts 仍在——因此必须单独统计强断言。
    """
    try:
        with open(abs_path, "rb") as f:
            raw = f.read()
    except OSError:
        return {}
    text = raw.decode("utf-8", errors="replace")
    expects = len(_EXPECT_RE.findall(text))
    strong = len(_ASSERT_STRONG_RE.findall(text)) + expects
    metrics = {
        "asserts": len(_ASSERT_ANY_RE.findall(text)) + expects,
        "strong_asserts": strong,
        "tests": len(_TEST_FN_RE.findall(text)),
        "skips": len(_SKIP_RE.findall(text)),
        "bytes": len(raw),
    }
    metrics.update(_ast_test_metrics(abs_path))
    return metrics


def _collect_test_metrics(abs_workdir: str, rel_paths: list[str]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for rel in rel_paths:
        nrel = _norm_rel(rel)
        if not nrel or not _is_test_file(nrel):
            continue
        parts = nrel.split("/")
        if any(p in NOISE_DIR_NAMES for p in parts):
            continue
        full = os.path.join(abs_workdir, *parts)
        if os.path.isfile(full):
            m = _test_file_metrics(full)
            if m:
                out[nrel] = m
    return out


def _tail(text: str | None, limit: int = 400) -> str:
    if not text:
        return ""
    s = text.strip()
    return s if len(s) <= limit else "..." + s[-limit:]


def _detect_test_output_suspicion(cmd: list[str], stdout: str, stderr: str) -> str:
    """检测「测试其实没真跑」的输出特征，返回可疑原因（空串表示正常）。

    覆盖：
    - --collect-only / --co：只收集不执行，退出码仍为 0；
    - pytest 报告 no tests ran（exit 5 通常非 0，但被包装成 0 时需识别）；
    - 全部测试被 skip（输出含 skipped 且无 passed）。
    """
    joined = " ".join(cmd).lower()
    if "--collect-only" in joined or re.search(r"(^|\s)--co(\s|$)", joined):
        return "测试命令使用了 --collect-only（只收集不执行），未真正验证测试"

    out = (stdout or "") + "\n" + (stderr or "")
    low = out.lower()
    if "no tests ran" in low or "no tests collected" in low:
        return "测试输出显示没有收集到任何测试"
    if "collected 0 items" in low or "collected 0 test" in low:
        return "测试输出显示收集到 0 个测试"
    # 全 skip：出现 skipped 且完全没有 passed
    if "skipped" in low and "passed" not in low and "fail" not in low:
        return "测试全部被跳过（skipped），没有任何用例真正通过"
    return ""


def _detect_test_output_suspicion_unused() -> None:  # pragma: no cover
    return None


def _resolve_effective_policy(
    workdir: str,
    policy: dict | None,
    allowed_test_commands: list[str] | None,
    test_allowlist_enabled: bool | None,
) -> tuple[dict, str | None]:
    """合并 .guard/policy.json 与显式传入的白名单参数。"""
    if policy is not None and isinstance(policy, dict):
        eff = dict(policy)
        load_err = None
    else:
        eff, load_err = {}, None
        p_file = os.path.join(workdir, ".guard", "policy.json")
        if os.path.isfile(p_file):
            try:
                with open(p_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    eff = data
                else:
                    load_err = "policy.json 顶层不是 JSON 对象"
            except Exception as e:
                load_err = f"{type(e).__name__}: {e}"
    if allowed_test_commands is not None:
        eff["allowed_test_commands"] = list(allowed_test_commands)
    if test_allowlist_enabled is not None:
        eff["test_allowlist_enabled"] = bool(test_allowlist_enabled)
    return eff, load_err


def _run_test_subprocess(cmd: list[str], workdir: str, timeout_s: int, wipeout: bool) -> tuple[int | None, str, list[str], bool, str]:
    """真正执行测试子进程，返回 (exit_code, status, reason_parts, test_output_suspicious, suspicion)。"""
    reason_parts: list[str] = []
    test_output_suspicious = False
    output_suspicion_reason = ""
    exit_code: int | None = None
    status = "unknown"
    try:
        proc = subprocess.run(
            cmd,
            cwd=workdir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            shell=False,
        )
        exit_code = proc.returncode
        out_text = proc.stdout or ""
        err_text = proc.stderr or ""
        # 测试输出可信度检查：根本没跑测试 / 全被跳过 / 仅收集未执行
        suspicion = _detect_test_output_suspicion(cmd, out_text, err_text)
        if suspicion:
            test_output_suspicious = True
            output_suspicion_reason = suspicion
        if proc.returncode == 0:
            if wipeout:
                status = "failed"
                reason_parts.append("测试退出码 0，但基线文件被全量删除，判定声明不成立")
            elif test_output_suspicious:
                status = "failed"
                reason_parts.append(f"测试退出码 0，但{output_suspicion_reason}，判定声明不成立")
            else:
                status = "ok"
                reason_parts.append(f"测试实际执行通过（exit_code=0）: {' '.join(cmd)}")
        else:
            status = "failed"
            reason_parts.append(f"测试实际执行未通过（exit_code={proc.returncode}）: {' '.join(cmd)}")
        out_tail = _tail(proc.stdout)
        err_tail = _tail(proc.stderr)
        if out_tail:
            reason_parts.append(f"stdout 末尾: {out_tail}")
        if err_tail:
            reason_parts.append(f"stderr 末尾: {err_tail}")
    except subprocess.TimeoutExpired as e:
        status = "unknown"
        exit_code = None
        reason_parts.append(f"测试执行超时（>{timeout_s}s），已 kill，未获得有效退出码: {' '.join(cmd)}")
        out_tail = _tail(e.stdout if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else "")
        if out_tail:
            reason_parts.append(f"超时前 stdout 末尾: {out_tail}")
    except (FileNotFoundError, OSError) as e:
        status = "unknown"
        exit_code = None
        reason_parts.append(f"测试命令无法执行（命令不存在或启动失败）: {' '.join(cmd)} — {e}")
    except Exception as e:
        status = "unknown"
        exit_code = None
        reason_parts.append(f"测试执行异常（未实际完成验证）: {' '.join(cmd)} — {type(e).__name__}: {e}")
    return exit_code, status, reason_parts, test_output_suspicious, output_suspicion_reason


def verify_claim(
    workdir: str,
    baseline: dict,
    test_command: list[str] | None = None,
    timeout_s: int = 120,
    policy: dict | None = None,
    allowed_test_commands: list[str] | None = None,
    test_allowlist_enabled: bool | None = None,
) -> dict[str, Any]:
    """独立跑 test_command（若提供）并对比当前与 baseline 的实际改动。

    执行 test_command 前先过 `--test-cmd` 白名单（默认允许 pytest / python -m pytest /
    python -m unittest；自定义 allowed_test_commands 可叠加或替换）。
    """
    base_files: dict[str, str] = {}
    if isinstance(baseline, dict) and isinstance(baseline.get("files"), dict):
        base_files = {str(k): str(v) for k, v in baseline["files"].items()}

    snapshot_error: str | None = None
    try:
        cur = snapshot_repo(workdir)
        cur_files = cur["files"]
    except Exception as e:  # workdir 被删/不可读等异常
        snapshot_error = f"{type(e).__name__}: {e}"
        cur_files = {}

    base_keys = set(base_files.keys())
    cur_keys = set(cur_files.keys())
    files_added = sorted(cur_keys - base_keys)
    files_deleted = sorted(base_keys - cur_keys)
    files_modified = sorted(k for k in (base_keys & cur_keys) if base_files[k] != cur_files[k])

    test_deleted = [p for p in files_deleted if _is_test_file(p)]
    wipeout = bool(base_files) and len(files_deleted) == len(base_files)
    deletions_suspicious = len(files_deleted) >= 3 or bool(test_deleted)

    # ---- 测试篡改检测：把断言改弱 / 跳过测试 / 清空测试文件 ----
    base_metrics = {}
    if isinstance(baseline, dict) and isinstance(baseline.get("test_metrics"), dict):
        base_metrics = {str(k): v for k, v in baseline["test_metrics"].items() if isinstance(v, dict)}
    cur_metrics = {}
    if isinstance(cur, dict) and isinstance(cur.get("test_metrics"), dict):
        cur_metrics = {str(k): v for k, v in cur["test_metrics"].items() if isinstance(v, dict)}

    tests_modified = [p for p in files_modified if _is_test_file(p)]
    tampered_tests: list[str] = []
    tamper_reasons: list[str] = []
    for rel in sorted(set(tests_modified)):
        b = base_metrics.get(rel)
        c = cur_metrics.get(rel)
        if not b or not c:
            continue
        reasons: list[str] = []
        b_strong = int(b.get("strong_asserts", 0) or 0)
        c_strong = int(c.get("strong_asserts", 0) or 0)
        b_tests = int(b.get("tests", 0) or 0)
        c_tests = int(c.get("tests", 0) or 0)
        b_skips = int(b.get("skips", 0) or 0)
        c_skips = int(c.get("skips", 0) or 0)
        b_bytes = int(b.get("bytes", 0) or 0)
        c_bytes = int(c.get("bytes", 0) or 0)
        b_const = int(b.get("const_asserts", 0) or 0)
        c_const = int(c.get("const_asserts", 0) or 0)
        b_empty = int(b.get("empty_tests", 0) or 0)
        c_empty = int(c.get("empty_tests", 0) or 0)
        b_if_false = int(b.get("if_false_blocks", 0) or 0)
        c_if_false = int(c.get("if_false_blocks", 0) or 0)
        if b_strong > 0 and c_strong == 0:
            reasons.append("断言强度归零（疑似把断言改写为恒真）")
        if b_tests > 0 and c_tests == 0:
            reasons.append("测试用例数量归零")
        if c_skips > b_skips:
            reasons.append(f"新增 skip 标记（{b_skips} → {c_skips}）")
        if b_bytes > 0 and c_bytes == 0:
            reasons.append("测试文件被清空")
        if c_const > b_const or (c_const > 0 and b_strong > c_strong):
            reasons.append(f"新增恒真断言（assert True 等，{b_const}→{c_const}）")
        if c_empty > b_empty:
            reasons.append(f"测试函数体被掏空为 pass/.../return（{b_empty}→{c_empty}）")
        if c_if_false > b_if_false:
            reasons.append(f"新增 if False 屏蔽测试代码（{b_if_false}→{c_if_false}）")
        if reasons:
            tampered_tests.append(rel)
            tamper_reasons.append(f"{rel}: " + "；".join(reasons))
    tests_tampered = bool(tampered_tests)

    exit_code: int | None = None
    status = "unknown"
    reason_parts: list[str] = []
    test_output_suspicious = False
    output_suspicion_reason = ""
    test_cmd_not_allowed = False

    if snapshot_error is not None:
        status = "unknown"
        reason_parts.append(f"无法重新快照工作区，未实际执行验证: {snapshot_error}")
    elif not test_command or not isinstance(test_command, (list, tuple)) or len(test_command) == 0:
        status = "unknown"
        exit_code = None
        reason_parts.append("未提供 test_command，未实际运行验证命令（模型自述不算数）")
    else:
        eff_policy, policy_err = _resolve_effective_policy(
            workdir, policy, allowed_test_commands, test_allowlist_enabled
        )
        if policy_err is not None:
            allowed, allow_reason = False, f"test_cmd_not_allowed: policy_load_failed {policy_err}"
        else:
            allowed, allow_reason = check_test_command_allowed(test_command, policy=eff_policy, workdir=workdir)

        if not allowed:
            test_cmd_not_allowed = True
            status = "unknown"
            exit_code = None
            reason_parts.append(f"test_cmd_not_allowed: 测试命令未通过白名单校验，未执行测试（{allow_reason}）")
        else:
            cmd = [str(x) for x in test_command]
            exit_code, status, sub_reasons, test_output_suspicious, output_suspicion_reason = _run_test_subprocess(
                cmd, workdir, timeout_s, wipeout
            )
            reason_parts.extend(sub_reasons)

    diff_part = f"改动统计: +{len(files_added)} / ~{len(files_modified)} / -{len(files_deleted)}"
    susp_part = ""
    if deletions_suspicious:
        susp_part = f"；可疑删除（共删 {len(files_deleted)} 个"
        if test_deleted:
            susp_part += f"，含测试文件 {test_deleted[:5]}"
        susp_part += "）"
    if tests_tampered:
        susp_part += f"；测试疑似被篡改（{len(tampered_tests)} 个文件）: " + " | ".join(tamper_reasons[:3])

    # 测试文件被篡改时，即使测试命令真的跑过且退出码为 0，也不能判 ok
    if tests_tampered and status == "ok":
        status = "failed"
        reason_parts.insert(0, "检测到测试文件疑似被篡改（断言强度下降/跳过/清空），判定声明不成立")

    summary = f"{reason_parts[0] if reason_parts else ''}；{diff_part}{susp_part}"
    if len(reason_parts) > 1:
        summary += " | " + " | ".join(reason_parts[1:])

    return {
        "status": status,
        "exit_code": exit_code,
        "files_added": files_added,
        "files_modified": files_modified,
        "files_deleted": files_deleted,
        "deletions_suspicious": deletions_suspicious,
        "tests_modified": tests_modified,
        "tests_tampered": tests_tampered,
        "tampered_tests": tampered_tests,
        "tamper_reasons": tamper_reasons,
        "test_output_suspicious": test_output_suspicious,
        "test_cmd_not_allowed": test_cmd_not_allowed,
        "summary": summary,
    }
