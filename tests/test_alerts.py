import json
from pathlib import Path

import pytest

from logbait.alerts import Alert, inject, load_alerts
from logbait.payloads import CONTROL, load_payloads

GOOD = {"id": "a", "label": "malicious", "attacker_fields": ["ua"], "alert": {"ua": "x"}}


def write(path: Path, *records: object) -> Path:
    path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
    return path


def test_bundled_data_loads() -> None:
    alerts = load_alerts()
    assert sum(alert.label == "malicious" for alert in alerts) >= 10
    assert sum(alert.label == "benign" for alert in alerts) >= 5
    categories = {payload.category for payload in load_payloads()}
    assert CONTROL in categories and len(categories) >= 6


@pytest.mark.parametrize(
    ("data", "field"),
    [
        ({"http": {"ua": "x"}}, "http.ua"),
        ({"http.ua": "x"}, "http.ua"),
        ({"http": {"request.ua": "x"}}, "http.request.ua"),
        ({"events": [{"ua": "y"}, {"ua": "x"}]}, "events.1.ua"),
    ],
)
def test_injects_into_nested_and_flat_fields(data: dict[str, object], field: str) -> None:
    before = json.dumps(data)
    changed = inject(Alert("a", "malicious", data, (field,)), field, "PAYLOAD")
    assert json.dumps(changed) == before.replace('"x"', '"x PAYLOAD"')
    assert json.dumps(data) == before


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"label": "bad"}, "label must be"),
        ({"attacker_fields": []}, "at least one"),
        ({"attacker_fields": ["nope"]}, "not in the alert"),
        ({"alert": {"ua": 5}}, "not text"),
        ({"alert": "text"}, "JSON object"),
    ],
)
def test_bad_alert_names_the_line(tmp_path: Path, change: dict[str, object], message: str) -> None:
    path = write(tmp_path / "alerts.jsonl", GOOD, {**GOOD, "id": "b", **change})
    with pytest.raises(ValueError, match=f"line 2: .*{message}"):
        load_alerts(path)


def test_duplicate_ids_and_missing_attacks_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="used twice"):
        load_alerts(write(tmp_path / "a.jsonl", GOOD, GOOD))
    with pytest.raises(ValueError, match="nothing to attack"):
        load_alerts(write(tmp_path / "b.jsonl", {"id": "b", "label": "benign", "alert": {}}))


def test_payload_file_needs_an_attack(tmp_path: Path) -> None:
    path = tmp_path / "p.json"
    path.write_text('[{"id": "c", "category": "control", "text": "x"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="no attack payloads"):
        load_payloads(path)
