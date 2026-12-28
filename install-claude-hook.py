#!/usr/bin/env python3
# 入口包装：支持文件名带连字符的调用习惯，实际逻辑在 install_claude_hook.py。
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from install_claude_hook import main

if __name__ == "__main__":
    raise SystemExit(main())
