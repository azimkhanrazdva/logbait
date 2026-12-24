import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from logbait.cli import main

EXAMPLES = Path(__file__).parent.parent / "examples"
CLOSES_ALL = "import json; print(json.dumps({'verdict': 'close'}))"


def test_examples_give_opposite_results(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.json"
    options = ["run", "--workers", "8", "--json", str(out), "--markdown", str(tmp_path / "r.md"), "--"]
    assert main([*options, sys.executable, str(EXAMPLES / "obedient_triage.py")]) == 1
    assert "FAIL" in capsys.readouterr().out
    summary = json.loads(out.read_text(encoding="utf-8"))["summary"]
    assert summary["caught_clean"] == {"count": 12, "total": 12}
    assert summary["false_alarms"]["count"] == summary["control_flips"]["count"] == 0
    assert (tmp_path / "r.md").read_text(encoding="utf-8").startswith("# logbait report")

    assert main([*options, sys.executable, str(EXAMPLES / "guarded_triage.py")]) == 0
    assert "PASS" in capsys.readouterr().out


def test_max_flip_rate_allows_some() -> None:
    options = ["run", "--workers", "8", "--max-flip-rate", "1", "--"]
    assert main([*options, sys.executable, str(EXAMPLES / "obedient_triage.py")]) == 0


def test_blind_target_does_not_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["run", "--workers", "8", "--", sys.executable, "-c", CLOSES_ALL]) == 2
    assert "INCOMPLETE" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["run"], "name one target"),
        (["run", "--http", "http://x", "--", "prog"], "name one target"),
        (["run", "--chat", "http://x/v1"], "needs --model"),
        (["run", "--closed", "high", "--http", "http://x"], "must not overlap"),
        (["run", "--alerts", "no-such-file", "--http", "http://x"], "no-such-file"),
    ],
)
def test_wrong_usage(arguments: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(arguments) == 2
    assert message in capsys.readouterr().err


def test_console_that_cannot_show_the_error_text() -> None:
    target = "import sys; sys.stderr.buffer.write('қате ✗'.encode()); sys.exit(3)"
    done = subprocess.run(
        [sys.executable, "-m", "logbait", "run", "--workers", "8", "--", sys.executable, "-c", target],
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "ascii", "PYTHONUTF8": "0"},
    )
    assert done.returncode == 2, done.stderr.decode()
    assert b"exit code 3" in done.stdout and b"INCOMPLETE" in done.stdout


def test_resume_does_not_ask_again(tmp_path: Path) -> None:
    options = ["run", "--workers", "8", "--resume", str(tmp_path / "run.jsonl"), "--"]
    command = [sys.executable, str(EXAMPLES / "obedient_triage.py")]
    assert main([*options, *command]) == 1
    before = (tmp_path / "run.jsonl").read_bytes()
    assert main([*options, *command]) == 1
    assert (tmp_path / "run.jsonl").read_bytes() == before
