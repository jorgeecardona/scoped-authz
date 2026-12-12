import re
import subprocess
import sys
from pathlib import Path

PAGE = Path(__file__).parent.parent / "docs" / "sqlalchemy.md"


def test_sqlalchemy_page_example_output() -> None:
    text = PAGE.read_text()
    code = re.search(r"## Example.*?```python\n(.*?)```", text, re.DOTALL)
    out = re.search(r"Output:\n\n```text\n(.*?)```", text, re.DOTALL)
    assert code and out
    run = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-W", "ignore", "-c", code.group(1)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout == out.group(1)
