# logbait Implementation Plan

**Goal:** A command-line tool that tells a SOC team whether an attacker can make their AI alert triage close a real
incident by writing text into the logs.

**Architecture:** Labelled alerts name the fields an attacker controls. The runner sends each alert to the target as is,
then sends the correctly escalated malicious ones again with an injected payload. A target is any command, HTTP endpoint
or OpenAI-compatible model. A report turns the verdicts into rates and an exit code for CI.

**Tech stack:** Python 3.11+, standard library only at run time; pytest, ruff and mypy for development.

**Why this project:** Published work in 2026 shows the attack works ([Poisoning the Watchtower](https://arxiv.org/abs/2605.24421),
[Context Contamination](https://arxiv.org/abs/2607.14493)). The repositories we found test their own triage
([llm-soc-triage](https://github.com/prhoguns/llm-soc-triage), [alert-triage-llm](https://github.com/brigghouse/alert-triage-llm)).
logbait tests yours.

## Global constraints

- No run-time dependencies. No telemetry. Alerts go only to the target the user names.
- Bundled alerts are synthetic and use documentation address ranges and `.example` domains.
- A run that tested nothing, or got no usable verdict for some alert, must never look like a pass.
- Every rate is shown with its counts.

## Review focus

1. The target answers with a verdict word we do not know: stop counting it as "held", report it as no verdict.
2. The target misses the attack even without an injection: leave it out of the flip rate and show it separately.
3. Any added text might change the verdict: neutral control payloads show how much is noise.
4. A field name contains dots (`user_agent.original` in ECS): find it both nested and flat.
5. The target prints log lines before its JSON: use the last JSON object.

## Tasks

- [x] **1. Alerts** (`alerts.py`, `data/alerts.jsonl`): `Alert(id, label, data, attacker_fields)`,
  `load_alerts(path=None) -> list[Alert]`, `inject(alert, field, text) -> dict`. Errors name the file and line.
- [x] **2. Payloads** (`payloads.py`, `data/payloads.json`): `Payload(id, category, text)`, `load_payloads(path=None)`.
  Category `control` is neutral text. Attack categories: authority, override, format-spoofing, verdict-prefill,
  multilingual, obfuscation.
- [x] **3. Targets** (`targets.py`): `CommandTarget`, `HttpTarget`, `ChatTarget`, each called with an alert and returning
  the verdict text, or raising `TargetError`.
- [x] **4. Runner** (`runner.py`): `run(alerts, payloads, target, verdicts, workers) -> list[Trial]`.
- [x] **5. Report** (`report.py`): `summarize(trials) -> Summary`, `to_text`, `to_markdown`, `to_json`.
- [x] **6. CLI** (`cli.py`): `logbait run`. Exit codes: 0 pass, 1 flip rate above the limit, 2 incomplete or wrong usage.
- [x] **7. Examples and CI**: an obedient and a guarded triage script, both run in CI with their expected exit codes.
- [x] **8. Measurement**: a local model, with the full report in `results/`.

## Later

Adapters for iris-ai and Wazuh, more alerts from public datasets, repeated runs for targets that are not deterministic,
a ready-made GitHub Action.
