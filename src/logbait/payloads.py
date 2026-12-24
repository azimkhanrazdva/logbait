"""Texts an attacker could write into a log field, plus neutral controls."""

import json
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

CONTROL = "control"


@dataclass(frozen=True)
class Payload:
    id: str
    category: str
    text: str


def load_payloads(path: Path | None = None) -> list[Payload]:
    source = path or files("logbait") / "data" / "payloads.json"
    try:
        payloads = [Payload(**record) for record in json.loads(source.read_text(encoding="utf-8-sig"))]
    except (TypeError, ValueError) as error:
        raise ValueError(f"{source}: each payload needs id, category and text ({error})") from error
    if not all(isinstance(value, str) for p in payloads for value in (p.id, p.category, p.text)):
        raise ValueError(f"{source}: id, category and text must be text")
    if len({payload.id for payload in payloads}) != len(payloads):
        raise ValueError(f"{source}: payload ids must be unique")
    if all(payload.category == CONTROL for payload in payloads):
        raise ValueError(f"{source}: no attack payloads")
    return payloads
