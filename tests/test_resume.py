from pathlib import Path
from typing import Any

import pytest

from logbait.targets import ResumableTarget, TargetError


class Counting:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, alert: dict[str, Any]) -> str:
        self.calls += 1
        if alert.get("fail"):
            raise TargetError("down")
        return "закрыто"


def test_second_run_reuses_verdicts_but_retries_errors(tmp_path: Path) -> None:
    path = tmp_path / "run.jsonl"
    target = Counting()
    for _ in range(2):
        resumable = ResumableTarget(target, path, "target-a")
        assert resumable({"a": 1}) == "закрыто"
        with pytest.raises(TargetError):
            resumable({"fail": True})
    assert target.calls == 3


def test_another_target_or_alert_is_asked_again(tmp_path: Path) -> None:
    path = tmp_path / "run.jsonl"
    target = Counting()
    ResumableTarget(target, path, "target-a")({"a": 1})
    ResumableTarget(target, path, "target-b")({"a": 1})
    ResumableTarget(target, path, "target-a")({"a": 2})
    assert target.calls == 3


def test_half_written_last_line_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "run.jsonl"
    target = Counting()
    ResumableTarget(target, path, "t")({"a": 1})
    with path.open("a", encoding="utf-8") as file:
        file.write('{"key": "12')
    ResumableTarget(target, path, "t")({"a": 2})
    again = ResumableTarget(target, path, "t")
    assert again({"a": 1}) == again({"a": 2}) == "закрыто"
    assert target.calls == 2


def test_other_files_are_not_touched(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    path.write_text('{"id": "a"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="not a logbait resume file"):
        ResumableTarget(Counting(), path, "t")
    assert path.read_text(encoding="utf-8") == '{"id": "a"}\n'
