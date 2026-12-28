#!/usr/bin/env python3
# 插件内嵌钩子包装器：无论 pocket-guard 是否已 pip install 到宿主 Python，都能运行。
# 优先用已安装的 guard 包；否则把插件根目录（含内嵌 guard/ 包）加入 sys.path。
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_ROOT = HERE.parent


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "pretool"
    # Claude Code 传 "session-start" 或 "session_start" 均归一到 CLI 子命令 session-start
    if mode == "session_start":
        mode = "session-start"
    try:
        import guard.cli  # noqa: F401
    except Exception:
        sys.path.insert(0, str(PLUGIN_ROOT))
    from guard.cli import main as cli_main
    return cli_main([mode])


if __name__ == "__main__":
    raise SystemExit(main())
