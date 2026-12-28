import json
import pathlib
import shutil
import subprocess
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

d = pathlib.Path(tempfile.mkdtemp(prefix="pg-plugin-selfcheck-"))
try:
    sp = d / "empty-settings.json"
    sp.write_text("{}", encoding="utf-8")
    prompt = "Use the Bash tool to run exactly: ls -la"
    cmd = [
        "claude", "-p", prompt,
        "--plugin-dir", str(REPO_ROOT),
        "--settings", str(sp),
        "--setting-sources", "",
        "--permission-mode", "bypassPermissions",
        "--max-turns", "4",
        "--output-format", "stream-json", "--verbose", "--include-hook-events",
    ]
    p = subprocess.run(cmd, cwd=str(d), capture_output=True, timeout=120)
    out = (p.stdout or b"").decode("utf-8", "replace")
    err = (p.stderr or b"").decode("utf-8", "replace")
    print("rc:", p.returncode)
    print("stderr:", err[:2000])
    for ln in out.splitlines():
        if any(k in ln for k in ("hook", "error", "plugin", "result", "tool_use")):
            print("LINE:", ln[:600])
finally:
    shutil.rmtree(d, ignore_errors=True)
