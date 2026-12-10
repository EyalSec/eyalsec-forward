"""The push receiver and the command line."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from eyalsec_forward import cli
from eyalsec_forward.delivery import RetryableError, RetryPolicy
from eyalsec_forward.forwarder import Forwarder
from eyalsec_forward.receiver import Receiver, parse_batch, serve, signature, verify
from eyalsec_forward.redact import Secret

from .conftest import API_KEY, api_row
from .test_poller import MemorySink

SECRET = "esfwd_0123456789abcdef"

PUSHED = {
    "time": "2026-10-19T09:12:03Z",
    "event_key": "5f0c7a1e9b2d4c3a8e6f1b0d2c4a6e8f",
    "vendor": "EyalSec",
    "product": "es-python",
    "agent_kind": "python",
    "severity": "high",
    "message": "es-python high: os.system from http-param on web-1",
    "machine": "web-1",
    "sink": "os.system",
    "source": "http-param",
    "value": "ping -c1 8.8.8.8; id",
    "count": 3,
}


def headers(body: bytes, delivery: str = "d-1", secret: str = SECRET):
    return {"x-eyalsec-signature": signature(secret, body), "x-eyalsec-delivery": delivery}


def receiver(*sinks):
    fwd = Forwarder(list(sinks), retry=RetryPolicy(attempts=1))
    return Receiver(fwd, Secret(SECRET))


# --------------------------------------------------------------------------- receiver


def test_the_signature_is_the_documented_hmac():
    # https://eyalsec.com/docs/event-forwarding#signature
    body = b'[{"severity":"high"}]'
    import hashlib
    import hmac

    assert signature("s3cret", body) == "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify("s3cret", body, signature("s3cret", body))
    assert not verify("s3cret", body + b" ", signature("s3cret", body))
    assert not verify("s3cret", body, None)


def test_all_three_push_formats_are_read():
    as_json = json.dumps([PUSHED, PUSHED]).encode()
    as_ndjson = (json.dumps(PUSHED) + "\n" + json.dumps(PUSHED)).encode()
    as_hec = "\n".join(
        json.dumps(
            {"time": 1760865123.0, "host": "web-1", "source": "eyalsec", "sourcetype": "eyalsec:event", "event": PUSHED}
        )
        for _ in range(2)
    ).encode()
    for body in (as_json, as_ndjson, as_hec):
        events = parse_batch(body)
        assert [e.event_key for e in events] == [PUSHED["event_key"]] * 2
        assert events[0].where == "os.system" and events[0].machine_name == "web-1" and events[0].count == 3


def test_a_signed_batch_reaches_every_sink():
    a, b = MemorySink("a"), MemorySink("b")
    body = json.dumps([PUSHED]).encode()
    status, answer = receiver(a, b).handle("POST", "/", headers(body), body)
    assert (status, answer) == (200, {"ok": True, "events": 1})
    assert a.batches[0][0].to_dict()["event_key"] == PUSHED["event_key"] and len(b.batches) == 1


def test_a_bad_signature_is_refused_and_nothing_is_forwarded():
    sink = MemorySink()
    body = json.dumps([PUSHED]).encode()
    r = receiver(sink)
    assert r.handle("POST", "/", headers(body, secret="wrong-secret"), body)[0] == 401
    assert r.handle("POST", "/", {}, body)[0] == 401
    assert r.handle("GET", "/", {}, b"")[0] == 405
    assert r.handle("GET", "/healthz", {}, b"") == (200, {"ok": True})
    bad = b"not json"
    assert r.handle("POST", "/", headers(bad), bad)[0] == 400
    assert sink.batches == []


def test_a_failed_sink_answers_503_and_a_retry_skips_the_sinks_that_have_it():
    good = MemorySink("good")
    bad = MemorySink("bad", fail=[RetryableError("down")])
    r = receiver(good, bad)
    body = json.dumps([PUSHED]).encode()
    status, answer = r.handle("POST", "/", headers(body, "d-7"), body)
    assert status == 503 and "bad" in answer["error"]
    # EyalSec sends the batch again with the same X-EyalSec-Delivery id.
    assert r.handle("POST", "/", headers(body, "d-7"), body)[0] == 200
    assert len(good.batches) == 1 and len(bad.batches) == 1


def test_over_http():
    sink = MemorySink()
    server = serve(receiver(sink), "127.0.0.1", 0)
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    body = json.dumps([PUSHED]).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"X-EyalSec-Signature": signature(SECRET, body)})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200 and json.load(resp) == {"ok": True, "events": 1}
        req = urllib.request.Request(url, data=body, headers={"X-EyalSec-Signature": "sha256=00"})
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
        assert err.value.code == 401
    finally:
        server.shutdown()
        server.server_close()
    assert len(sink.batches) == 1


# --------------------------------------------------------------------------- cli


def write_config(tmp_path, api, hook, extra=""):
    path = tmp_path / "forward.toml"
    path.write_text(
        f"""
[eyalsec]
url = "{api.url}"
state_file = '{tmp_path / "state.json"}'  # a literal string: a Windows path has backslashes
since = "2026-07-05T00:00:00Z"
window = 31536000
{extra}

[sinks.hook]
type = "webhook"
url = "{hook.url}/in?token=HOOKSECRET99"
headers = {{ Authorization = "Bearer HEADERSECRET99" }}
"""
    )
    return str(path)


def test_run_once_forwards_and_then_has_nothing_left(api, http, tmp_path, monkeypatch, capfd):
    api.add(api_row(1, "2026-07-05T10:00:00Z"), api_row(2, "2026-07-05T11:00:00Z", severity="low"))
    monkeypatch.setenv("EYALSEC_API_KEY", API_KEY)
    config = write_config(tmp_path, api, http)

    assert cli.main(["--config", config, "--once", "-vv"]) == 0
    (req,) = http.requests
    assert [e["id"] for e in req.json()] == [1], "low is under the default minimum severity, medium"
    assert req.json()[0]["trace"].startswith("Traceback")

    assert cli.main(["run", "--config", config, "--once"]) == 0
    assert len(http.requests) == 1

    # No secret reached the terminal, at the most verbose level.
    out, err = capfd.readouterr()
    for secret in (API_KEY, "HOOKSECRET99", "HEADERSECRET99"):
        assert secret not in out and secret not in err


def test_run_once_exits_1_when_a_sink_refuses_and_keeps_the_event_for_later(api, http, tmp_path, monkeypatch, capfd):
    api.add(api_row(1, "2026-07-05T10:00:00Z"))
    monkeypatch.setenv("EYALSEC_API_KEY", API_KEY)
    config = write_config(tmp_path, api, http, extra="attempts = 1")
    http.answers = [(401, {}, b"who are you, HEADERSECRET99?")]
    assert cli.main(["--config", config, "--once"]) == 1
    assert cli.main(["--config", config, "--once"]) == 0
    assert len(http.requests) == 2
    out, err = capfd.readouterr()
    assert "HTTP 401" in err
    assert "HEADERSECRET99" not in err and "HOOKSECRET99" not in err and API_KEY not in err


def test_dry_run_prints_the_requests_and_touches_nothing(api, http, tmp_path, monkeypatch, capfd):
    api.add(api_row(1, "2026-07-05T10:00:00Z"))
    monkeypatch.setenv("EYALSEC_API_KEY", API_KEY)
    config = write_config(tmp_path, api, http)
    assert cli.main(["--config", config, "--dry-run"]) == 0
    assert http.requests == [] and not (tmp_path / "state.json").exists()
    out, err = capfd.readouterr()
    line = json.loads(out.strip().splitlines()[0])
    assert line["sink"] == "hook" and line["type"] == "webhook" and line["events"] == 1
    assert line["request"]["json"][0]["id"] == 1
    assert line["request"]["headers"]["Authorization"] == "***" and line["request"]["url"] == "***"
    assert "HOOKSECRET99" not in out + err and "HEADERSECRET99" not in out + err and API_KEY not in out + err


def test_test_command_sends_one_marked_event(http, monkeypatch, capfd):
    monkeypatch.setenv("EYALSEC_FORWARD_SINKS", "webhook")
    monkeypatch.setenv("WEBHOOK_URL", http.url + "/hook")
    assert cli.main(["test"]) == 0
    (req,) = http.requests
    (sent,) = req.json()
    assert sent["test"] is True and sent["product"] == "es-python" and sent["machine"] == "eyalsec-forward-test"
    assert "webhook: ok" in capfd.readouterr().out
    http.default = (500, {}, b"")
    assert cli.main(["test"]) == 1
    assert "webhook: FAILED" in capfd.readouterr().out


def test_check_and_the_usage_errors(api, http, tmp_path, monkeypatch, capfd):
    config = write_config(tmp_path, api, http)
    assert cli.main(["check", "--config", config]) == 2
    assert "no API key. Set EYALSEC_API_KEY" in capfd.readouterr().err

    monkeypatch.setenv("EYALSEC_API_KEY", API_KEY)
    assert cli.main(["check", "--config", config]) == 0
    out = capfd.readouterr().out
    assert "sinks: hook (webhook)" in out and "EyalSec API: ok" in out and API_KEY not in out

    monkeypatch.setenv("EYALSEC_API_KEY", "es2_WRONGWRONGWRONG")
    assert cli.main(["check", "--config", config]) == 1
    out = capfd.readouterr().out
    assert "FAILED (AuthenticationError" in out and "es2_WRONGWRONGWRONG" not in out

    assert cli.main(["--config", str(tmp_path / "missing.toml"), "--once"]) == 2
    assert cli.main(["--config", config, "--once", "--sink", "nope"]) == 2
    assert "--sink nope: no such sink" in capfd.readouterr().err
    assert cli.main(["receive", "--config", config]) == 2
    assert "no signing secret" in capfd.readouterr().err


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_:
        cli.main(["--version"])
    assert exit_.value.code == 0 and capsys.readouterr().out.startswith("eyalsec-forward ")
