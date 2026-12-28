# 开发交接工具

在仓库根目录运行 Python 3.9 或更新版本。

## 生成交接草稿

按 Markdown 一级标题和“目标”“输入”“验收标准”“交接”二级章节读取任务单：

章节标题可以带括号说明，例如“输入（给路径，不给描述）”。

    python tools/handoff/create_brief.py --from-task path/to/task.md

也可以直接提供内容：

    python tools/handoff/create_brief.py --title "文档整理" --goal "整理索引" --input "README.md" --command "python --version" --next-step "核对输出"

命令输出草稿到终端。验收命令仅写入草稿；执行后由负责人填写实际输出和归档路径。缺少必要内容时程序返回退出码 2。

## 列出报告目录

    python tools/report-catalog/catalog.py --directory path/to/reports

省略目录参数时使用仓库根目录下的 reports。输出为 Markdown，链接相对于所选目录；程序不修改文件。
