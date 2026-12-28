# Pocket Guard 一键安装 / 卸载 Claude Code 钩子（PowerShell 包装器）
# 示例：
#   .\install-claude-hook.ps1 -Target D:\myproj
#   .\install-claude-hook.ps1 -Target D:\myproj -EnableStopVerify -TestCmd "pytest -q"
#   .\install-claude-hook.ps1 -Target D:\myproj -Uninstall
[CmdletBinding()]
param(
    [string]$Target = ".",
    [string]$Python = "python",
    [switch]$EnableStopVerify,
    [switch]$SubagentStop,
    [string]$TestCmd = "",
    [int]$Timeout = 120,
    [switch]$Uninstall,
    [switch]$UninstallPackage
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$argsList = @("$here\install-claude-hook.py", "--target", $Target, "--python", $Python)
if ($EnableStopVerify) { $argsList += "--enable-stop-verify" }
if ($SubagentStop) { $argsList += "--subagent-stop" }
if ($TestCmd -ne "") { $argsList += @("--test-cmd", $TestCmd) }
$argsList += @("--timeout", "$Timeout")
if ($Uninstall) { $argsList += "--uninstall" }
if ($UninstallPackage) { $argsList += "--uninstall-package" }
& $Python @argsList
exit $LASTEXITCODE
