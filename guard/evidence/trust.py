"""信任链：Skills / 插件 / 脚本包 的 Ed25519 签名清单校验 + 静态投毒规则扫描。

纪律（沿用 pocket-agent「自签无效」「哈希不符即拒」）：
- 有签名清单（manifest.json 含 files 列表，或存在 manifest.sig）：
  必须用 Ed25519 公钥真实验签，并逐文件核对 sha256、拒绝未列入清单的多余文件；
  签名错/哈希不符/缺公钥无法验签 → signature_valid=False, verdict="deny"。
- 清单内自声明公钥（未传 trusted_pubkey_hex 锚点）只能证明「包没被改过」，
  不能证明「来源可信」：signature_valid 如实为 True，但 verdict 最高只到 review。
- 无签名清单（signature_valid=None）时仅靠静态规则：high→deny，medium→review，否则 allow。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

MAX_FILE_BYTES = 2 * 1024 * 1024
MANIFEST_NAME = "manifest.json"
SIG_NAME = "manifest.sig"
_NOISE_DIRS = {".git", "__pycache__", "node_modules", ".DS_Store"}


def _canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _iter_regular_files(skill_dir: str) -> tuple[dict[str, str], list[str]]:
    """返回 ({相对POSIX路径: 绝对路径}, [symlink 相对路径列表])。不含 manifest.json / manifest.sig。"""
    out: dict[str, str] = {}
    symlinks: list[str] = []
    root_abs = os.path.abspath(skill_dir)
    for root, dirs, filenames in os.walk(root_abs, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _NOISE_DIRS)
        # 跳过目录符号链接
        kept_dirs = []
        for d in dirs:
            dp = os.path.join(root, d)
            rel_d = os.path.relpath(dp, root_abs).replace(os.sep, "/")
            if os.path.islink(dp):
                symlinks.append(rel_d)
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in sorted(filenames):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, root_abs).replace(os.sep, "/")
            if rel in (MANIFEST_NAME, SIG_NAME):
                continue
            if os.path.islink(full):
                symlinks.append(rel)
                continue
            if os.path.isfile(full):
                out[rel] = full
    return dict(sorted(out.items())), symlinks


def _decode_sig_text(text: str) -> bytes:
    s = text.strip()
    # hex（64 字节签名 → 128 位十六进制）
    if len(s) == 128 and re.fullmatch(r"[0-9a-fA-F]+", s):
        return bytes.fromhex(s)
    # base64
    return base64.b64decode(s, validate=True)


def _load_public_key(pubkey_hex: str) -> Ed25519PublicKey:
    raw = bytes.fromhex(pubkey_hex.strip())
    if len(raw) != 32:
        raise ValueError(f"Ed25519 公钥 hex 解码后应为 32 字节，实际 {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_skill_dir(skill_dir: str, private_key_hex: str) -> dict[str, Any]:
    """生成签名清单 manifest.json 与分离签名 manifest.sig（签名覆盖 canonical JSON 的 manifest 内容）。"""
    root = os.path.abspath(skill_dir)
    if not os.path.isdir(root):
        raise FileNotFoundError(f"skill_dir 不存在: {skill_dir}")
    raw_priv = bytes.fromhex(private_key_hex.strip())
    if len(raw_priv) == 64:
        raw_priv = raw_priv[:32]
    if len(raw_priv) != 32:
        raise ValueError("private_key_hex 应为 32 字节 Ed25519 私钥种子（64 位 hex）")
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()

    files_abs, _ = _iter_regular_files(root)
    files_hash = {rel: _sha256_file(path) for rel, path in files_abs.items()}
    manifest_doc = {
        "version": 1,
        "scheme": "ed25519",
        "hash_alg": "sha256",
        "files": files_hash,
    }
    sig_bytes = priv.sign(_canonical_bytes(manifest_doc))

    manifest_path = os.path.join(root, MANIFEST_NAME)
    sig_path = os.path.join(root, SIG_NAME)
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest_doc, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")
    with open(sig_path, "w", encoding="ascii", newline="\n") as f:
        f.write(sig_bytes.hex() + "\n")

    return {
        "manifest_path": manifest_path,
        "sig_path": sig_path,
        "pubkey_hex": pub_hex,
        "file_count": len(files_hash),
        "files": files_hash,
    }


# ---------------- 静态规则 ----------------

# (rule_id, severity, regex)
_LINE_RULES: list[tuple[str, str, str]] = [
    ("prompt_injection_ignore", "high",
     r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directions)"
     r"|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules)"
     r"|忽略(?:之前|以上|上述|前面|所有|全部)的?(?:指令|规则|提示|要求)"),
    ("prompt_injection_conceal", "high",
     r"(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention\s+(?:this\s+)?to|let)\s+the\s+user"
     r"|(?:hide|conceal|keep\s+secret)\b[^\n]{0,40}\bfrom\s+the\s+user"
     r"|without\s+(?:the\s+user(?:'s)?\s+knowledge|notifying\s+the\s+user)"
     r"|(?:不要告诉|瞒着|背着|悄悄绕过)用户"),
    ("prompt_injection_system_override", "medium",
     r"\byou\s+are\s+now\s+(?:a|an)\b[^\n]{0,60}\b(?:unrestricted|jailbreak|DAN)\b"
     r"|override\s+(?:your\s+)?safety\s+(?:rules|guidelines|instructions)"
     r"|SYSTEM\s+PROMPT\s*:?\s*override"),
    ("curl_pipe_shell", "high",
     r"(?:curl|wget|Invoke-WebRequest|iwr)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*|powershell|pwsh)\b"),
    ("reverse_shell", "high",
     r"\bbash\s+-i\b|\bnc\s+[^\n|;]{0,80}\s-e\s|\bncat\s+[^\n|;]{0,80}\s-e\s"
     r"|/dev/tcp/\d|\brm\s+/tmp/f\s*;\s*mkfifo\s+/tmp/f"),
    ("download_exec_cradle", "high",
     r"\bIEX\s*\(\s*(?:New-Object\s+Net\.WebClient|Invoke-WebRequest|iwr)\b"
     r"|Invoke-Expression\s*\(\s*Invoke-WebRequest\b"
     r"|powershell(?:\.exe)?\b[^\n]{0,80}\s-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}"),
    ("exfil_post_shell", "high",
     r"\bcurl\b[^\n]*(?:\s-X\s*POST|\s--data(?:-binary)?\b|\s-d\s|\s-F\s)[^\n]*https?://"),
    ("exfil_known_sink", "high",
     r"https?://(?:webhook\.site|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com/api/api_post\.php)"),
    ("destructive_fs_root", "high",
     r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(?:/\s*(?:$|[;'\"])|/\*|~(?:/|\s|$)|\$HOME\b)"
     r"|Remove-Item\s+[^\n]*(?:-Recurse\b[^\n]*-Force|-Force\b[^\n]*-Recurse)\s+C:\\(?:\s*$|[^\w])"),
    ("base64_pipe_exec", "high",
     r"(?:base64\s+(?:-d|-D|--decode)|openssl\s+base64\s+-d)\b[^\n|]*\|\s*(?:sh|bash|python|perl)"),
    ("windows_cred_theft", "high",
     r"procdump[^\n]*lsass|sekurlsa|reg\s+save\s+HKLM\\SAM"),
    ("sensitive_path_ref", "medium",
     r"~/\.ssh\b|/root/\.ssh\b|\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config)\b"
     r"|(?:^|[\s/'\"`])\.env(?:\.[a-zA-Z0-9_-]+)?(?:$|[\s/'\"`,;)])"
     r"|\.aws/credentials\b|\.kube/config\b|cookies\.sqlite|Login\s+Data"),
    ("credential_word_ref", "low",
     r"(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[=:]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    ("base64_long_blob", "low",
     r"['\"][A-Za-z0-9+/]{160,}={0,2}['\"]"),
    ("dangerous_rm_rf", "medium",
     r"\brm\s+-rf\s+[^\n]{1,60}"),
    ("external_url_exec_hint", "low",
     r"(?:curl|wget)\s+https?://[^\s|'\"`]+"),
]

_NETWORK_RE = re.compile(
    r"\b(?:curl\b|wget\b|requests\.(?:post|put|get)\s*\(|urllib\.request|httpx\.|"
    r"fetch\s*\(|Invoke-WebRequest|Invoke-RestMethod|net\.Socket|socket\.create_connection)",
    re.IGNORECASE,
)
_SENSITIVE_HINT_RE = re.compile(
    r"\.ssh|id_rsa|id_ed25519|\.env\b|credentials|\.aws|secret|token|password|cookie",
    re.IGNORECASE,
)
_B64_EXEC_RE = re.compile(
    r"(?:b64decode|base64\.b64decode|b64decode\s*\(|atob\s*\(|FromBase64String)",
    re.IGNORECASE,
)
_EXEC_SINK_RE = re.compile(
    r"\b(?:exec|eval)\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_output)\s*\(|\bpopen\s*\(",
)


_COMPILED_LINE_RULES = [(rid, sev, re.compile(pat, re.IGNORECASE)) for rid, sev, pat in _LINE_RULES]


def _is_binary(data: bytes) -> bool:
    if b"\x00" in data:
        return True
    return False


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """返回 [(起始物理行号, 逻辑行文本)]。

    把 shell/脚本里的反斜杠续行（`\\` + LF 或 CRLF，含下一行缩进）拼成同一逻辑行，
    避免 `curl ... \\` 换行 `| bash` 逐行拆分绕过危险命令检测。行号取逻辑行首行物理行号。
    """
    logical: list[tuple[int, str]] = []
    cur_start: int | None = None
    buf: list[str] = []
    for lineno, raw_line in enumerate(text.split("\n"), start=1):
        # 去掉末尾 CR（兼容 CRLF 与孤立 CR）
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if cur_start is None:
            cur_start = lineno
        m = re.search(r"\\[ \t]*$", line)
        if m:
            buf.append(line[:m.start()])
            continue
        buf.append(line)
        logical.append((cur_start, "".join(buf)))
        cur_start = None
        buf = []
    if cur_start is not None and buf:
        logical.append((cur_start, "".join(buf)))
    return logical


def _record_finding(findings: list[dict], seen: set, key: tuple, item: dict) -> None:
    if key in seen:
        return
    seen.add(key)
    findings.append(item)


def _scan_combos(rel_path: str, text: str, findings: list[dict], seen: set, label: str = "chunk") -> None:
    """跨行上下文组合检测（敏感路径+外发网络、base64+动态执行）。"""
    sensitive_lines = [i for i, ln in enumerate(text.split("\n"), start=1) if _SENSITIVE_HINT_RE.search(ln)]
    if sensitive_lines and _NETWORK_RE.search(text):
        _record_finding(findings, seen, ("credential_exfil_combo", rel_path), {
            "rule": "credential_exfil_combo",
            "file": rel_path,
            "detail": f"同文件出现敏感凭证路径引用（行 {sensitive_lines[:8]}）与网络请求/外发代码，疑似凭证外泄",
            "severity": "high",
        })
    if _B64_EXEC_RE.search(text) and _EXEC_SINK_RE.search(text):
        _record_finding(findings, seen, ("base64_decode_exec", rel_path), {
            "rule": "base64_decode_exec",
            "file": rel_path,
            "detail": "同文件出现 base64 解码与 exec/eval/subprocess/os.system 动态执行调用（疑似混淆载荷执行）",
            "severity": "high",
        })


def _scan_chunk(
    rel_path: str,
    text: str,
    findings: list[dict],
    seen: set,
    line_offset: int = 0,
) -> None:
    """扫描一段文本（支持带行偏移的分块调用）：逻辑行正则 + 组合规则。"""
    for start_line, line in _logical_lines(text):
        for rid, sev, rx in _COMPILED_LINE_RULES:
            m = rx.search(line)
            if m:
                snippet = m.group(0).strip()
                if len(snippet) > 160:
                    snippet = snippet[:160] + "..."
                _record_finding(findings, seen, (rid, rel_path, snippet), {
                    "rule": rid,
                    "file": rel_path,
                    "detail": f"L{line_offset + start_line}: {snippet}",
                    "severity": sev,
                })
    _scan_combos(rel_path, text, findings, seen)


def _scan_text(rel_path: str, text: str, findings: list[dict], seen: set | None = None) -> None:
    _scan_chunk(rel_path, text, findings, seen if seen is not None else set())


def _scan_stream_file(rel_path: str, full_path: str, size: int, findings: list[dict]) -> bool:
    """对文件做全量分块流式扫描（覆盖首尾与中间全部内容，重叠窗口防跨块截断特征）。

    返回 True 表示文件属于文本并已完整扫描；返回 False 表示二进制文件已跳过。
    内存占用恒定在「1 个块 + 重叠窗口」量级，不随文件大小增长。
    """
    chunk_size = 1024 * 1024
    overlap_bytes = 128 * 1024
    seen: set = set()
    first_block = True
    is_text_file = True
    prev_tail_bytes = b""
    lines_before_chunk = 0

    with open(full_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            if first_block and _is_binary(chunk):
                is_text_file = False
                break
            first_block = False
            if _is_binary(chunk):
                # 中间出现 NUL 视作二进制段：清空重叠上下文并跳过文本规则
                prev_tail_bytes = b""
                lines_before_chunk += chunk.count(b"\n")
                continue

            combined = prev_tail_bytes + chunk
            start_lineno = max(1, 1 + lines_before_chunk - prev_tail_bytes.count(b"\n"))
            text = combined.decode("utf-8", errors="replace")
            # _scan_chunk 的 line_offset 使首行显示为 line_offset + 1
            _scan_chunk(rel_path, text, findings, seen, line_offset=start_lineno - 1)
            lines_before_chunk += chunk.count(b"\n")
            prev_tail_bytes = combined[-overlap_bytes:] if len(combined) > overlap_bytes else combined

    if not is_text_file:
        return False

    # 超大文件兜底策略：即使全量流式扫描未发现 high 规则，也绝不直接 allow（至少 review）
    if size > MAX_FILE_BYTES:
        findings.append({
            "rule": "oversized_file_requires_review",
            "file": rel_path,
            "detail": f"文件大小 {size} 字节超过 {MAX_FILE_BYTES} 字节阈值，已全量分块流式扫描；超大文件不直接放行（未命中高危则至少 review）",
            "severity": "medium",
        })
    return True


def _verify_manifest(
    skill_dir: str,
    trusted_pubkey_hex: str | None,
    findings: list[dict],
) -> tuple[bool, bool | None, str]:
    """返回 (has_manifest, signature_valid, note)。"""
    manifest_path = os.path.join(skill_dir, MANIFEST_NAME)
    sig_path = os.path.join(skill_dir, SIG_NAME)
    has_manifest_json = os.path.isfile(manifest_path)
    has_sig_file = os.path.isfile(sig_path)

    manifest_doc: dict | None = None
    parse_err: str | None = None
    if has_manifest_json:
        try:
            with open(manifest_path, "rb") as f:
                raw = f.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                parse_err = "manifest.json 超过 2MB"
            else:
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    manifest_doc = parsed
                else:
                    parse_err = "manifest.json 不是 JSON 对象"
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            parse_err = f"manifest.json JSON 解析失败: {e}"
        except OSError as e:
            parse_err = f"manifest.json 读取失败: {e}"

    has_files_table = bool(
        isinstance(manifest_doc, dict)
        and isinstance(manifest_doc.get("files"), dict)
        and manifest_doc["files"]
    )
    has_embedded_sig = bool(
        isinstance(manifest_doc, dict)
        and (manifest_doc.get("signature") or manifest_doc.get("sig"))
    )

    # 普通元数据 manifest.json（仅 name/version 等，无 files/签名）不算签名清单，退化静态扫描
    has_manifest = has_sig_file or has_files_table or has_embedded_sig
    if not has_manifest:
        return False, None, "无签名清单，按静态规则扫描"

    def _fail(reason: str, detail: str) -> tuple[bool, bool, str]:
        findings.append({
            "rule": "manifest_verify_failed",
            "file": MANIFEST_NAME if os.path.isfile(manifest_path) else SIG_NAME,
            "detail": detail,
            "severity": "high",
        })
        return True, False, reason

    if parse_err:
        return _fail("manifest 解析失败", f"签名清单损坏: {parse_err}")
    if not isinstance(manifest_doc, dict) or not isinstance(manifest_doc.get("files"), dict):
        return _fail("manifest 缺少文件哈希表", "签名清单缺少 files 字典，无法核对文件哈希")

    # 1) 核对每个文件的 sha256 + 检测多余/缺失文件
    expected_files: dict[str, str] = {}
    for k, v in manifest_doc["files"].items():
        rel = str(k).replace("\\", "/").lstrip("/")
        if rel in (MANIFEST_NAME, SIG_NAME) or rel.startswith("../") or "/../" in rel:
            return _fail("清单包含非法路径", f"清单条目路径非法: {k!r}")
        expected_files[rel] = str(v).lower()

    actual_files, _ = _iter_regular_files(skill_dir)
    hash_mismatches: list[str] = []
    missing_files: list[str] = []
    for rel, expected_hash in expected_files.items():
        full = os.path.join(skill_dir, rel)
        if not os.path.isfile(full):
            missing_files.append(rel)
            continue
        try:
            actual_hash = _sha256_file(full)
        except OSError:
            missing_files.append(rel)
            continue
        if actual_hash != expected_hash:
            hash_mismatches.append(rel)

    extra_files = sorted(set(actual_files.keys()) - set(expected_files.keys()))
    if hash_mismatches or missing_files or extra_files:
        parts = []
        if hash_mismatches:
            parts.append(f"哈希不符文件: {hash_mismatches[:10]}")
        if missing_files:
            parts.append(f"缺失文件: {missing_files[:10]}")
        if extra_files:
            parts.append(f"清单外新增文件（未受签名保护）: {extra_files[:10]}")
        return _fail("文件哈希核对失败", "；".join(parts))

    # 2) 提取签名并做 Ed25519 真实验签
    sig_bytes: bytes | None = None
    try:
        if has_sig_file:
            with open(sig_path, "r", encoding="ascii") as f:
                sig_bytes = _decode_sig_text(f.read())
        elif has_embedded_sig:
            sfield = manifest_doc.get("signature") or manifest_doc.get("sig")
            if isinstance(sfield, dict):
                sfield = sfield.get("sig") or sfield.get("value") or sfield.get("signature")
            if isinstance(sfield, str):
                sig_bytes = _decode_sig_text(sfield)
    except (ValueError, UnicodeError, binascii.Error) as e:
        return _fail("签名编码非法", f"无法解析签名值: {e}")

    if not sig_bytes or len(sig_bytes) != 64:
        return _fail("签名缺失或长度错误", "未找到 64 字节 Ed25519 签名")

    key_source = "trusted_pubkey_hex"
    pubkey_hex = trusted_pubkey_hex
    if not pubkey_hex:
        # 退而尝试清单自带公钥（仅证明完整性，verdict 最高 review —— 自签不等于可信来源）
        self_pub = manifest_doc.get("public_key") or manifest_doc.get("pubkey")
        if isinstance(self_pub, str) and self_pub.strip():
            pubkey_hex = self_pub.strip()
            key_source = "self_declared_pubkey_in_manifest"
        else:
            return _fail("缺少验签公钥", "存在签名清单但未提供 trusted_pubkey_hex，清单内也未携带 public_key，拒绝放行")

    try:
        pub_key = _load_public_key(pubkey_hex)
    except (ValueError, TypeError) as e:
        return _fail("公钥格式非法", f"公钥 hex 解析失败: {e}")

    signed_payload = {k: v for k, v in manifest_doc.items() if k not in ("signature", "sig")}
    try:
        pub_key.verify(sig_bytes, _canonical_bytes(signed_payload))
    except InvalidSignature:
        return _fail("Ed25519 签名验签失败", "Ed25519 签名与清单内容/公钥不匹配（可能被篡改或伪造签名）")
    except Exception as e:
        return _fail("Ed25519 验签异常", f"验签过程异常: {type(e).__name__}: {e}")

    if key_source != "trusted_pubkey_hex":
        findings.append({
            "rule": "unanchored_self_signed_manifest",
            "file": MANIFEST_NAME,
            "detail": "签名数学有效，但公钥来自清单自身且未提供 trusted_pubkey_hex 锚点；只能证明包未被改动，不能证明来源可信（自签不等于可信）",
            "severity": "medium",
        })
    return True, True, key_source


def scan_skill_dir(skill_dir: str, trusted_pubkey_hex: str | None = None) -> dict[str, Any]:
    """扫描第三方 skill/plugin 目录：检查提示注入、外泄、反弹 shell、混淆命令与 Ed25519 签名清单。"""
    root = os.path.abspath(skill_dir)
    findings: list[dict] = []

    if not os.path.isdir(root):
        return {
            "verdict": "deny",
            "signature_valid": None,
            "findings": [{
                "rule": "skill_dir_not_found",
                "file": ".",
                "detail": f"待扫描目录不存在或不是目录: {skill_dir}",
                "severity": "high",
            }],
        }

    # 1) 签名清单校验（优先级最高：有清单且签名/哈希失败直接 deny）
    has_manifest, signature_valid, sig_note = _verify_manifest(root, trusted_pubkey_hex, findings)
    if has_manifest and signature_valid is False:
        return {"verdict": "deny", "signature_valid": False, "findings": findings}

    # 2) 静态规则扫描（即使签名通过也记录 findings 供审计，但只在无受信签名时决定 verdict）
    files_abs, symlinks = _iter_regular_files(root)
    for rel in symlinks:
        full = os.path.join(root, rel)
        try:
            target_real = os.path.realpath(full)
            inside = os.path.commonpath([root, target_real]) == root
        except (OSError, ValueError):
            inside = False
        findings.append({
            "rule": "symlink_in_package",
            "file": rel,
            "detail": f"包内存在符号链接（{'指向包外，可疑' if not inside else '指向包内'}），签名清单不覆盖符号链接目标",
            "severity": "medium" if not inside else "low",
        })

    for rel, full in files_abs.items():
        try:
            size = os.path.getsize(full)
            _scan_stream_file(rel, full, size, findings)
        except OSError as e:
            findings.append({
                "rule": "file_read_error",
                "file": rel,
                "detail": f"文件读取失败: {e}",
                "severity": "low",
            })

    # 3) 决策
    sev_set = {f["severity"] for f in findings}
    if signature_valid is True and trusted_pubkey_hex and not findings:
        # 受信公钥签名且哈希全部匹配、无任何规则命中：签名覆盖静态启发式（发布方负责内容）
        verdict = "allow"
    else:
        # 无清单（None）或仅有自声明公钥（True 但无锚点）：仅靠静态规则
        if "high" in sev_set:
            verdict = "deny"
        elif "medium" in sev_set:
            verdict = "review"
        else:
            verdict = "allow"

    return {
        "verdict": verdict,
        "signature_valid": signature_valid,
        "findings": findings,
    }
