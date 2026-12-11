import re
import subprocess
import sys
from pathlib import Path

README = Path(__file__).parent.parent / "README.md"


def test_quickstart_output() -> None:
    text = README.read_text()
    code = re.search(r"## Quickstart.*?```python\n(.*?)```", text, re.DOTALL)
    out = re.search(r"Output:\n\n```text\n(.*?)```", text, re.DOTALL)
    assert code and out
    run = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", code.group(1)], capture_output=True, text=True, check=True
    )
    assert run.stdout == out.group(1)
