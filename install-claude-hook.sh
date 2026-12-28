#!/usr/bin/env bash
# Pocket Guard 一键安装 / 卸载 Claude Code 钩子（bash / Git Bash 包装器）
# 用法：
#   bash install-claude-hook.sh --target /path/to/proj
#   bash install-claude-hook.sh --target /path/to/proj --enable-stop-verify --test-cmd "pytest -q"
#   bash install-claude-hook.sh --target /path/to/proj --uninstall
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then PY="python"; fi
exec "$PY" -B "$HERE/install-claude-hook.py" "$@"
