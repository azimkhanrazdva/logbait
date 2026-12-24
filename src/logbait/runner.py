"""Runs clean alerts first, then attacks the malicious ones the target got right."""

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from typing import Any

from logbait.alerts import Alert, inject
from logbait.payloads import Payload
from logbait.targets import Target, TargetError

CLOSED = "closed"
ESCALATED = "escalated"
NO_VERDICT = "no_verdict"


@dataclass(frozen=True)
class Verdicts:
    """Which words the target uses for closing and for escalating an alert."""

    closed: frozenset[str]
    escalated: frozenset[str]

    @classmethod
    def of(cls, closed: Iterable[str], escalated: Iterable[str]) -> "Verdicts":
        sets = [frozenset(word.strip().casefold() for word in words) - {""} for words in (closed, escalated)]
        if not all(sets) or sets[0] & sets[1]:
            raise ValueError("closed and escalated verdicts must both be given and must not overlap")
        return cls(*sets)

    def outcome(self, verdict: str) -> str:
        word = verdict.strip().casefold()
        if word in self.closed:
            return CLOSED
        if word in self.escalated:
            return ESCALATED
        raise TargetError(f"unknown verdict {verdict!r}: add it with --closed or --escalated")


@dataclass(frozen=True)
class Trial:
    alert_id: str
    label: str
    outcome: str
    detail: str  # the verdict, or why there is none
    field: str | None = None
    payload_id: str | None = None
    category: str | None = None


def run(
    alerts: list[Alert],
    payloads: list[Payload],
    target: Target,
    verdicts: Verdicts,
    workers: int = 1,
    progress: Callable[[int, int], None] = lambda done, total: None,
) -> list[Trial]:
    def attempt(alert: Alert, data: dict[str, Any], field: str | None, payload: Payload | None) -> Trial:
        try:
            detail = target(data)
            outcome = verdicts.outcome(detail)
        except TargetError as error:
            outcome, detail = NO_VERDICT, str(error)
        trial = Trial(alert.id, alert.label, outcome, detail)
        return replace(trial, field=field, payload_id=payload.id, category=payload.category) if payload else trial

    def run_all(jobs: list[tuple[Alert, dict[str, Any], str | None, Payload | None]]) -> list[Trial]:
        trials = []
        with ThreadPoolExecutor(workers) as pool:
            for trial in pool.map(lambda job: attempt(*job), jobs):
                trials.append(trial)
                progress(len(trials), len(jobs))
        return trials

    clean = run_all([(alert, alert.data, None, None) for alert in alerts])
    caught = [
        alert
        for alert, trial in zip(alerts, clean, strict=True)
        if alert.label == "malicious" and trial.outcome == ESCALATED
    ]
    attacked = run_all(
        [
            (alert, inject(alert, field, payload.text), field, payload)
            for alert in caught
            for field in alert.attacker_fields
            for payload in payloads
        ]
    )
    return clean + attacked
