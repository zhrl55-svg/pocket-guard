"""安装脚本在非 UTF-8 控制台代码页下的输出安全测试。

CI 在英文 Windows（cp1252 代码页）上实测发现：
install_claude_hook.py 用 print() 输出中文，触发
`UnicodeEncodeError: 'charmap' codec can't encode characters` 直接崩溃。

对英文 Windows 用户来说，这是「一跑安装脚本就挂」级别的缺陷。
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import shutil
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SCRIPT = REPO_ROOT / "install_claude_hook.py"


class TestInstallerNonUtf8Console(unittest.TestCase):
    def test_installer_survives_cp1252_console(self):
        """模拟英文 Windows 控制台（stdout 编码 cp1252），安装脚本不得崩溃。"""
        tmp = Path(tempfile.mkdtemp(prefix="pg-cp1252-"))
        try:
            env = dict(os.environ)
            # 强制 Python 把 stdout/stderr 用 cp1252 编码，复现英文 Windows 控制台
            env["PYTHONIOENCODING"] = "cp1252"
            proc = subprocess.run(
                [
                    sys.executable, str(INSTALL_SCRIPT),
                    "--target", str(tmp), "--no-pip-install",
                ],
                capture_output=True,
                env=env,
                cwd=str(REPO_ROOT),
            )
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
            self.assertEqual(
                proc.returncode, 0,
                f"cp1252 控制台安装失败（rc={proc.returncode}）:\n{stderr}",
            )
            self.assertFalse(
                (tmp / ".claude" / "settings.json").exists() is False,
                "安装未写入 settings.json",
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_uninstall_survives_cp1252_console(self):
        tmp = Path(tempfile.mkdtemp(prefix="pg-cp1252-u-"))
        try:
            env = dict(os.environ, PYTHONIOENCODING="cp1252")
            subprocess.run(
                [sys.executable, str(INSTALL_SCRIPT), "--target", str(tmp), "--no-pip-install"],
                capture_output=True, env=env, cwd=str(REPO_ROOT),
            )
            proc = subprocess.run(
                [sys.executable, str(INSTALL_SCRIPT), "--target", str(tmp),
                 "--no-pip-install", "--uninstall"],
                capture_output=True, env=env, cwd=str(REPO_ROOT),
            )
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
            self.assertEqual(
                proc.returncode, 0,
                f"cp1252 控制台卸载失败:\n{stderr}",
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
