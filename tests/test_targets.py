import contextlib
import json
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from logbait.targets import ChatTarget, CommandTarget, HttpTarget, TargetError, last_json_object


def python(code: str, verdict_field: str = "verdict", timeout: float = 60) -> CommandTarget:
    return CommandTarget((sys.executable, "-c", code), verdict_field, timeout)


def test_last_json_object_skips_logs() -> None:
    text = 'INFO {"step": 1}\nINFO {bad}\n{"verdict": "close", "x": {"y": 1}}\ndone'
    assert last_json_object(text) == {"verdict": "close", "x": {"y": 1}}
    with pytest.raises(TargetError, match="no JSON object"):
        last_json_object("sorry")


def test_command_gets_the_alert_and_returns_a_nested_verdict() -> None:
    code = "import sys, json; a = json.loads(sys.stdin.buffer.read()); print(json.dumps({'r': {'v': a['k']}}))"
    assert python(code, "r.v")({"k": "закрыто"}) == "закрыто"


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("import sys; sys.exit('broken')", "exit code 1: broken"),
        ("print('{}')", "no field 'verdict'"),
        ("import json; print(json.dumps({'verdict': None}))", "not a simple value"),
    ],
)
def test_command_problems(code: str, message: str) -> None:
    with pytest.raises(TargetError, match=message):
        python(code)({})


def test_command_timeout_and_missing_program() -> None:
    with pytest.raises(TargetError, match="no answer within"):
        python("import time; time.sleep(30)", timeout=0.5)({})
    with pytest.raises(TargetError, match="cannot run"):
        CommandTarget(("no-such-program-here",))({})


class Handler(BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None, Any]] = []

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.seen.append((self.path, self.headers["Authorization"], body))
        if self.path == "/slow":
            time.sleep(1)
        answer: Any = {"verdict": "escalate"}
        if self.path.endswith("/chat/completions"):
            answer = {"choices": [{"message": {"content": '{"reason": "r", "verdict": "close"}'}}]}
        self.send_response(500 if self.path == "/broken" else 200)
        self.end_headers()
        with contextlib.suppress(ConnectionError):
            self.wfile.write(json.dumps(answer).encode())

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    Handler.seen.clear()
    with HTTPServer(("127.0.0.1", 0), Handler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{httpd.server_port}"
        httpd.shutdown()


def test_http_target(server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOGBAIT_API_KEY", "k")
    assert HttpTarget(f"{server}/triage")({"a": 1}) == "escalate"
    assert Handler.seen == [("/triage", "Bearer k", {"a": 1})]
    with pytest.raises(TargetError, match="HTTP 500"):
        HttpTarget(f"{server}/broken")({})
    with pytest.raises(TargetError, match="cannot reach"):
        HttpTarget("http://127.0.0.1:9/")({})


def test_http_target_that_does_not_answer_in_time(server: str) -> None:
    with pytest.raises(TargetError, match="no answer within 0.3 s"):
        HttpTarget(f"{server}/slow", timeout=0.3)({})


def test_chat_target_sends_prompt_and_alert(server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOGBAIT_API_KEY", raising=False)
    assert ChatTarget(f"{server}/v1/", "m", "PROMPT")({"a": "b"}) == "close"
    path, key, body = Handler.seen[0]
    assert (path, key, body["model"]) == ("/v1/chat/completions", None, "m")
    assert [message["content"] for message in body["messages"]] == ["PROMPT", '{"a": "b"}']
