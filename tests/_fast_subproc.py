"""Fast POSIX `/bin/sh` & `/bin/true` subprocess helpers for sandbox-resilient tests."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
from typing import List, Tuple


def fast_true_cmd() -> List[str]:
    """Return a zero-overhead no-op success command (~2ms on POSIX, -S on Windows)."""
    if os.name != "nt":
        if Path("/bin/true").is_file():
            return ["/bin/true"]
        t = shutil.which("true")
        if t:
            return [t]
        return ["/bin/sh", "-c", "exit 0"]
    return [sys.executable, "-S", "-c", "pass"]


def make_file_witness_cmd(
    dirpath: Path,
    name: str,
    *,
    default_json: str,
    mode: str = "normal",
) -> Tuple[List[str], Path]:
    """Create a fast native `/bin/sh` (or Windows `-S` Python) witness script + state file."""
    wf = dirpath / f"{name}_state.json"
    if os.name != "nt":
        sh_p = dirpath / f"{name}.sh"
        wf_q = str(wf).replace("'", "'\"'\"'")
        def_q = default_json.replace("'", "'\"'\"'")
        if mode == "normal":
            body = (
                "#!/bin/sh\n"
                f"WF='{wf_q}'\n"
                "if [ \"$1\" = \"read\" ]; then\n"
                f"  if [ -f \"$WF\" ]; then cat \"$WF\"; else printf '%s\\n' '{def_q}'; fi\n"
                "else\n"
                "  cat > \"$WF\"\n"
                "fi\n"
            )
        elif mode == "fail_write":
            body = (
                "#!/bin/sh\n"
                f"WF='{wf_q}'\n"
                "if [ \"$1\" = \"read\" ]; then\n"
                f"  if [ -f \"$WF\" ]; then cat \"$WF\"; else printf '%s\\n' '{def_q}'; fi\n"
                "else\n"
                "  cat >/dev/null\n"
                "  exit 1\n"
                "fi\n"
            )
        elif mode == "commit_then_err":
            body = (
                "#!/bin/sh\n"
                f"WF='{wf_q}'\n"
                "if [ \"$1\" = \"read\" ]; then\n"
                f"  if [ -f \"$WF\" ]; then cat \"$WF\"; else printf '%s\\n' '{def_q}'; fi\n"
                "else\n"
                "  cat > \"$WF\"\n"
                "  exit 1\n"
                "fi\n"
            )
        elif mode == "bad_read_after_commit":
            body = (
                "#!/bin/sh\n"
                f"WF='{wf_q}'\n"
                "if [ \"$1\" = \"read\" ]; then\n"
                "  if [ -f \"$WF\" ]; then\n"
                "    CUR=$(cat \"$WF\")\n"
                f"    if [ \"$CUR\" != '{def_q}' ]; then exit 1; fi\n"
                "    printf '%s\\n' \"$CUR\"\n"
                "  else\n"
                f"    printf '%s\\n' '{def_q}'\n"
                "  fi\n"
                "else\n"
                "  cat > \"$WF\"\n"
                "  exit 1\n"
                "fi\n"
            )
        elif mode == "static_stdout":
            body = (
                "#!/bin/sh\n"
                f"printf '%s\\n' '{def_q}'\n"
            )
        else:
            raise ValueError(f"Unknown witness mode: {mode!r}")
        sh_p.write_text(body, encoding="utf-8")
        os.chmod(sh_p, 0o755)
        return ["/bin/sh", str(sh_p)], wf

    py_p = dirpath / f"{name}.py"
    if mode == "normal":
        py_body = (
            "import sys\nfrom pathlib import Path\n"
            f"wf = Path(r'{wf}')\n"
            "if sys.argv[1] == 'read':\n"
            f"    print(wf.read_text() if wf.exists() else {default_json!r})\n"
            "else:\n"
            "    wf.write_text(sys.stdin.read())\n"
        )
    elif mode == "fail_write":
        py_body = (
            "import sys\nfrom pathlib import Path\n"
            f"wf = Path(r'{wf}')\n"
            "if sys.argv[1] == 'read':\n"
            f"    print(wf.read_text() if wf.exists() else {default_json!r})\n"
            "else:\n"
            "    sys.stdin.read()\n"
            "    sys.exit(1)\n"
        )
    elif mode == "commit_then_err":
        py_body = (
            "import sys\nfrom pathlib import Path\n"
            f"wf = Path(r'{wf}')\n"
            "if sys.argv[1] == 'read':\n"
            f"    print(wf.read_text() if wf.exists() else {default_json!r})\n"
            "else:\n"
            "    wf.write_text(sys.stdin.read())\n"
            "    sys.exit(1)\n"
        )
    elif mode == "bad_read_after_commit":
        py_body = (
            "import sys\nfrom pathlib import Path\n"
            f"wf = Path(r'{wf}')\n"
            "if sys.argv[1] == 'read':\n"
            f"    if wf.exists() and wf.read_text().strip() != {default_json!r}:\n"
            "        sys.exit(1)\n"
            f"    print({default_json!r})\n"
            "else:\n"
            "    wf.write_text(sys.stdin.read())\n"
            "    sys.exit(1)\n"
        )
    elif mode == "static_stdout":
        py_body = f"print({default_json!r})\n"
    else:
        raise ValueError(f"Unknown witness mode: {mode!r}")
    py_p.write_text(py_body, encoding="utf-8")
    return [sys.executable, "-S", str(py_p)], wf
