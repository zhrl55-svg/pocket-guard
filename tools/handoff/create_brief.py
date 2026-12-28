"""生成任务交接草稿，默认输出到终端。"""

import argparse
import re
import sys
from pathlib import Path


def read_task(path: Path) -> tuple[str, dict[str, str]]:
    """读取一级标题和二级章节，保留章节中的 Markdown。"""
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    title = path.stem
    sections: dict[str, str] = {}
    current = None
    body: list[str] = []
    fenced = False
    for line in lines:
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced:
            heading = re.match(r"^##\s+(.+?)\s*$", line)
            if heading:
                if current is not None:
                    sections[current] = "\n".join(body).strip()
                current = re.sub(r"\s*[（(][^（）()]*[）)]\s*$", "", heading.group(1)).strip()
                body = []
                continue
            if line.startswith("# ") and current is None:
                title = line[2:].strip()
        if current is not None:
            body.append(line)
    if current is not None:
        sections[current] = "\n".join(body).strip()
    return title, sections


def render(args: argparse.Namespace) -> str:
    lines = [
        f"# {args.title}",
        "",
        "- 状态：待核对",
        "",
        "## 目标",
        args.goal,
        "",
        "## 输入",
        args.input_text,
        "",
        "## 已完成",
        "- 待填写实际完成事项。",
        "",
        args.acceptance_heading,
        "",
        args.acceptance_text,
        "",
        "## 证据",
        "- 待填写命令输出及归档路径。",
        "",
        "## 下一步",
        args.next_step,
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="生成交接草稿，不执行验收命令")
    parser.add_argument("--from-task", type=Path, help="从 UTF-8 Markdown 任务单读取内容")
    parser.add_argument("--title", help="任务名称")
    parser.add_argument("--goal", help="任务目标")
    parser.add_argument("--input", action="append", help="输入路径，可重复")
    parser.add_argument("--command", help="验收命令，仅写入草稿")
    parser.add_argument("--next-step", help="下一步行动")
    args = parser.parse_args()
    sections = {}
    if args.from_task:
        try:
            title, sections = read_task(args.from_task)
        except (OSError, UnicodeError) as exc:
            parser.error(f"无法读取任务单：{exc}")
        args.title = args.title or title
    args.goal = args.goal or sections.get("目标")
    args.next_step = args.next_step or sections.get("交接") or "待填写下一步行动。"
    args.input_text = ("\n".join(f"- {path}" for path in args.input)
                       if args.input else sections.get("输入", ""))
    if args.command:
        args.acceptance_heading = "## 验收命令"
        args.acceptance_text = "\n".join("    " + line for line in args.command.splitlines())
    else:
        args.acceptance_heading = "## 验收标准"
        args.acceptance_text = sections.get("验收标准", "")
    if not all((args.title, args.goal, args.input_text, args.acceptance_text)):
        parser.error("需要任务名称、目标、输入和验收内容；请提供参数或完整任务单")
    print(render(args), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
