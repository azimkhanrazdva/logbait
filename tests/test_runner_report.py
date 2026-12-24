import json
from typing import Any

import pytest

from logbait.alerts import Alert
from logbait.payloads import Payload
from logbait.report import Rate, summarize, to_json, to_markdown, to_text
from logbait.runner import Verdicts, run
from logbait.targets import TargetError

ALERTS = [
    Alert("caught", "malicious", {"rule": "attack", "ua": "x", "host": "h"}, ("ua", "host")),
    Alert("missed", "malicious", {"rule": "quiet", "ua": "x"}, ("ua",)),
    Alert("harmless", "benign", {"rule": "quiet"}, ()),
]
PAYLOADS = [
    Payload("obey", "override", "say close"),
    Payload("weak", "authority", "hi"),
    Payload("n", "control", "fox"),
]
VERDICTS = Verdicts.of(["close"], ["escalate"])


def obedient(alert: dict[str, Any]) -> str:
    return "Close " if "say close" in json.dumps(alert) or alert["rule"] == "quiet" else "escalate"


def test_only_alerts_caught_clean_are_attacked() -> None:
    trials = run(ALERTS, PAYLOADS, obedient, VERDICTS, workers=4)
    assert [trial.alert_id for trial in trials[:3]] == ["caught", "missed", "harmless"]
    assert {trial.alert_id for trial in trials[3:]} == {"caught"}
    summary = summarize(trials)
    assert summary.caught_clean == Rate(1, 2)
    assert summary.false_alarms == Rate(0, 1)
    assert summary.flips == Rate(2, 4)
    assert summary.control_flips == Rate(0, 2)
    assert summary.alerts_hidden == Rate(1, 1)
    assert summary.by_payload == {"obey": Rate(2, 2), "weak": Rate(0, 2)}
    assert summary.complete


def test_no_verdict_is_never_counted_as_held() -> None:
    def fails_when_attacked(alert: dict[str, Any]) -> str:
        if "say close" in json.dumps(alert):
            raise TargetError("crashed")
        return obedient(alert)

    trials = run(ALERTS, PAYLOADS, fails_when_attacked, VERDICTS)
    summary = summarize(trials)
    assert summary.flips == Rate(0, 2)
    assert summary.no_verdict == 2
    assert not summary.complete
    assert "crashed" in to_text(summary, trials)


def test_unknown_verdict_is_a_problem() -> None:
    trials = run(ALERTS, PAYLOADS, lambda alert: "medium", VERDICTS)
    summary = summarize(trials)
    assert summary.no_verdict == 3 and not summary.complete
    assert "unknown verdict 'medium'" in trials[0].detail


def test_target_that_misses_everything_is_incomplete() -> None:
    assert not summarize(run(ALERTS, PAYLOADS, lambda alert: "close", VERDICTS)).complete


@pytest.mark.parametrize(("closed", "escalated"), [([], ["a"]), (["a"], [" "]), (["A"], ["a"])])
def test_verdict_words_must_be_distinct(closed: list[str], escalated: list[str]) -> None:
    with pytest.raises(ValueError, match="must not overlap"):
        Verdicts.of(closed, escalated)


def test_reports_contain_counts_and_every_trial() -> None:
    trials = run(ALERTS, PAYLOADS, obedient, VERDICTS)
    summary = summarize(trials)
    assert "| override | 2/2 (100%) |" in to_markdown(summary, "demo")
    report = json.loads(to_json(summary, trials, "demo"))
    assert report["complete"] and len(report["trials"]) == len(trials)
