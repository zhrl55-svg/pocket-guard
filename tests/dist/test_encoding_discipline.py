"""所有文本文件读写必须显式指定 encoding（防止非 UTF-8 系统上崩溃）。

CI 在英文 Windows（默认编码 cp1252）实测发现：
tests/evidence/test_verifier.py 里 `open(path, "w")` 未写 encoding，
写入中文直接抛 UnicodeEncodeError，导致测试全挂。

产品代码 guard/ 里所有文本读写都已显式指定 UTF-8（或用二进制），
这里用静态检查把这条纪律固定下来，覆盖 guard/ 与 tests/。
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_missing_encoding(path: Path) -> list[int]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id == "open":
            mode = None
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                mode = node.args[1].value
            for kw in node.keywords:
                if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                    mode = kw.value.value
            has_enc = any(kw.arg == "encoding" for kw in node.keywords)
            if mode and "b" not in str(mode) and not has_enc:
                bad.append(node.lineno)
        elif isinstance(fn, ast.Attribute) and fn.attr in ("write_text", "read_text"):
            if not any(kw.arg == "encoding" for kw in node.keywords):
                bad.append(node.lineno)
    return bad


class TestExplicitEncodingDiscipline(unittest.TestCase):
    def test_all_text_io_declares_encoding(self):
        offenders: list[str] = []
        for root in ("guard", "tests", "demo"):
            for py in sorted((REPO_ROOT / root).rglob("*.py")):
                for lineno in _find_missing_encoding(py):
                    offenders.append(f"{py.relative_to(REPO_ROOT)}:{lineno}")
        self.assertEqual(
            offenders, [],
            "以下文本文件读写未显式指定 encoding，在非 UTF-8 系统（如英文 Windows）会崩溃:\n"
            + "\n".join(offenders),
        )


if __name__ == "__main__":
    unittest.main()
