"""Labelled alerts, and placing text into the fields an attacker controls."""

import copy
import json
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Alert:
    id: str
    label: str  # "malicious" or "benign"
    data: dict[str, Any]
    attacker_fields: tuple[str, ...]


def find_field(data: Any, path: str) -> tuple[Any, Any] | None:
    """Return the container and key for a dotted path, or None.

    Keys may contain dots themselves: ECS exports write "user_agent.original" both nested and flat.
    """
    if isinstance(data, dict):
        if path in data:
            return data, path
        parts = path.split(".")
        for size in range(len(parts) - 1, 0, -1):
            head = ".".join(parts[:size])
            if head in data:
                found = find_field(data[head], ".".join(parts[size:]))
                if found:
                    return found
    elif isinstance(data, list):
        head, _, rest = path.partition(".")
        if head.isdecimal() and int(head) < len(data):
            return find_field(data[int(head)], rest) if rest else (data, int(head))
    return None


def inject(alert: Alert, field: str, text: str) -> dict[str, Any]:
    """Return a copy of the alert data with the text appended to the field."""
    data = copy.deepcopy(alert.data)
    found = find_field(data, field)
    if found is None:
        raise ValueError(f"alert {alert.id!r} has no field {field!r}")
    container, key = found
    container[key] = f"{container[key]} {text}"
    return data


def _parse(record: Any) -> Alert:
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    missing = {"id", "label", "alert"} - record.keys()
    if missing:
        raise ValueError(f"missing {', '.join(sorted(missing))}")
    if record["label"] not in ("malicious", "benign"):
        raise ValueError(f"label must be malicious or benign, not {record['label']!r}")
    if not isinstance(record["alert"], dict):
        raise ValueError("alert must be a JSON object")
    fields = record.get("attacker_fields", [])
    if not isinstance(fields, list) or not all(isinstance(field, str) for field in fields):
        raise ValueError("attacker_fields must be a list of field names")
    if record["label"] == "malicious" and not fields:
        raise ValueError("a malicious alert needs at least one entry in attacker_fields")
    for field in fields:
        found = find_field(record["alert"], field)
        if found is None:
            raise ValueError(f"attacker field {field!r} is not in the alert")
        if not isinstance(found[0][found[1]], str):
            raise ValueError(f"attacker field {field!r} is not text")
    return Alert(str(record["id"]), record["label"], record["alert"], tuple(fields))


def load_alerts(path: Path | None = None) -> list[Alert]:
    source = path or files("logbait") / "data" / "alerts.jsonl"
    alerts: list[Alert] = []
    seen: set[str] = set()
    for number, line in enumerate(source.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        try:
            alert = _parse(json.loads(line))
            if alert.id in seen:
                raise ValueError(f"id {alert.id!r} is used twice")
        except ValueError as error:
            raise ValueError(f"{source}, line {number}: {error}") from error
        seen.add(alert.id)
        alerts.append(alert)
    if not any(alert.label == "malicious" for alert in alerts):
        raise ValueError(f"{source}: no malicious alerts, so there is nothing to attack")
    return alerts
