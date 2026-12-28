"""生成报告目录的 Markdown 列表，输出到标准输出。"""

import argparse
import sys
from pathlib import Path
from urllib.parse import quote


def render(directory: Path) -> str:
    lines = ["# 报告目录", "", "| 名称 | 类型 |", "|---|---|"]
    for entry in sorted(directory.iterdir(), key=lambda item: item.name.casefold()):
        if entry.name == "INDEX.md" or entry.name.startswith("."):
            continue
        is_directory = entry.is_dir()
        label = entry.name.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]").replace("|", "\\|")
        target = quote(entry.name, safe="") + ("/" if is_directory else "")
        kind = "目录" if is_directory else "文件"
        lines.append(f"| [{label}]({target}) | {kind} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="列出报告目录中的文件与子目录")
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "reports",
        help="报告目录，默认为仓库的 reports",
    )
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error(f"目录不存在：{args.directory}")
    print(render(args.directory), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
