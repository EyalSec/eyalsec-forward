from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from eyalsec_forward import config as cfg
from eyalsec_forward.config import ConfigError, Options
from eyalsec_forward.delivery import PermanentError, RetryableError, RetryPolicy, describe, http_client, post
from eyalsec_forward.events import from_api_row
from eyalsec_forward.redact import Secret, scrub
from eyalsec_forward.sinks import build, build_all
from eyalsec_forward.state import SinkCursor, State

from .conftest import api_row

T0 = datetime(2026, 7, 5, 12, 0, tzinfo=timezone.utc)

# --------------------------------------------------------------------------- state


def test_state_round_trips_and_is_private(tmp_path):
    path = tmp_path / "dir" / "state.json"
    state = State.load(str(path))
    cursor = state.cursor("splunk", T0)
    ev = from_api_row(api_row(5, "2026-07-05T12:00:09Z"))
    cursor.mark([ev], timedelta(seconds=300))
    state.save()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    again = State.load(str(path))
    assert again.sinks["splunk"].watermark == ev.created_at
    assert not again.sinks["splunk"].wants(ev)
    assert [p.name for p in path.parent.iterdir()] == ["state.json"], "no temporary file is left"


def test_seen_keys_outside_the_overlap_are_dropped():
    cursor = SinkCursor(T0)
    old = from_api_row(api_row(1, "2026-07-05T12:00:00Z"))
    new = from_api_row(api_row(2, "2026-07-05T12:30:00Z"))
    cursor.mark([old], timedelta(seconds=300))
    cursor.mark([new], timedelta(seconds=300))
    assert set(cursor.seen) == {"2"}
    assert cursor.watermark == new.created_at


def test_a_foreign_state_file_is_refused(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"version": 99}')
    with pytest.raises(ValueError):
        State.load(str(path))


# --------------------------------------------------------------------------- config


def write(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    return str(path)


def test_file_and_environment_are_merged_and_the_environment_wins(tmp_path):
    path = write(
        tmp_path,
        """
[eyalsec]
min_severity = "high"
poll_interval = 10
view = "python"

[sinks.splunk]
url = "https://splunk.example.com:8088"
token = "env:MY_HEC_TOKEN"
index = "security"

[sinks.soc]
type = "webhook"
url = "https://soc.example.com/hook"
""",
    )
    env = {
        "EYALSEC_API_KEY": "es2_k1k1k1k1k1",
        "MY_HEC_TOKEN": "hec-token-1",
        "EYALSEC_FORWARD_MIN_SEVERITY": "critical",
        "EYALSEC_FORWARD_SPLUNK_INDEX": "main",
    }
    c = cfg.load(path, env)
    assert c.settings.min_severity == "critical" and c.settings.poll_interval == 10.0 and c.settings.view == "python"
    assert c.settings.api_key.reveal() == "es2_k1k1k1k1k1"
    sinks = build_all(c.sinks, env)
    assert [(s.name, s.type) for s in sinks] == [("splunk", "splunk"), ("soc", "webhook")]
    assert sinks[0].token.reveal() == "hec-token-1" and sinks[0].index == "main"
    assert sinks[0].url == "https://splunk.example.com:8088/services/collector/event"


def test_environment_only_configuration():
    env = {
        "EYALSEC_API_KEY": "es2_k2k2k2k2k2",
        "EYALSEC_FORWARD_SINKS": "datadog, syslog",
        "DD_API_KEY": "dd-key-123456",
        "DD_SITE": "datadoghq.eu",
        "EYALSEC_FORWARD_SYSLOG_ADDRESS": "logs.example.com:6514",
        "EYALSEC_FORWARD_SYSLOG_PROTOCOL": "tls",
    }
    c = cfg.load(None, env)
    dd, sl = build_all(c.sinks, env)
    assert dd.logs_url == "https://http-intake.logs.datadoghq.eu/api/v2/logs"
    assert (sl.host, sl.port, sl.protocol) == ("logs.example.com", 6514, "tls")


def test_the_api_key_may_not_be_written_in_the_file(tmp_path):
    path = write(tmp_path, '[eyalsec]\napi_key = "es2_plainkey0000"\n')
    with pytest.raises(ConfigError, match="must not hold the key itself"):
        cfg.load(path, {})
    path = write(tmp_path, '[eyalsec]\napi_key = "env:MY_KEY"\n')
    assert cfg.load(path, {"MY_KEY": "es2_fromenv0000"}).settings.api_key.reveal() == "es2_fromenv0000"


def test_secret_from_a_file(tmp_path):
    secret = tmp_path / "token"
    secret.write_text("file-token-9\n")
    sink = build("splunk", {"url": "https://s.example.com:8088", "token": f"file:{secret}"}, {})
    assert sink.token.reveal() == "file-token-9"


@pytest.mark.parametrize(
    "text, message",
    [
        ('[eyalsec]\nmin_severity = "urgent"\n', "min_severity"),
        ('[eyalsec]\nbucket = "everything"\n', "bucket"),
        ("[eyalsec]\npoll_intervall = 5\n", "unknown setting poll_intervall"),
        ('[eyalsec]\nsince = "yesterday"\n', "since"),
        ("[forwarding]\n", "unknown table forwarding"),
        ("this is not toml", "config.toml"),
    ],
)
def test_mistakes_are_named(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        cfg.load(write(tmp_path, text), {})


def test_sink_mistakes_are_named():
    with pytest.raises(ConfigError, match="unknown setting tokn"):
        build("splunk", {"url": "https://s.example.com", "token": "t-123456", "tokn": "x"}, {})
    with pytest.raises(ConfigError, match=r"sinks.splunk.token is required \(or set SPLUNK_HEC_TOKEN\)"):
        build("splunk", {"url": "https://s.example.com"}, {})
    with pytest.raises(ConfigError, match="unknown sink type 'kafka'"):
        build("kafka", {}, {})
    with pytest.raises(ConfigError, match="MISSING is not set"):
        build("splunk", {"url": "https://s.example.com", "token": "env:MISSING"}, {})
    with pytest.raises(ConfigError, match="no sink is configured"):
        build_all({}, {})


def test_options_table_from_text():
    o = Options("otlp", {}, {"EYALSEC_FORWARD_OTLP_HEADERS": "Authorization=Bearer abc, X-Scope-OrgID=1"})
    assert o.table("headers") == {"Authorization": "Bearer abc", "X-Scope-OrgID": "1"}


# --------------------------------------------------------------------------- secrets


def test_secret_never_prints():
    s = Secret("hunter2-hunter2")
    assert "hunter2" not in repr(s) and "hunter2" not in str(s) and "hunter2" not in f"{s}"
    assert scrub("token=hunter2-hunter2&x=1") == "token=***&x=1"


def test_describe_masks_credential_headers():
    out = describe(
        {"url": "u", "headers": {"Authorization": "Splunk abc", "DD-API-KEY": "k", "Content-Type": "application/json"}}
    )
    assert out["headers"] == {"Authorization": "***", "DD-API-KEY": "***", "Content-Type": "application/json"}


# --------------------------------------------------------------------------- delivery


def test_backoff_doubles_and_is_capped():
    policy = RetryPolicy(attempts=5, base=1.0, cap=5.0, rand=lambda: 0.0)
    assert [policy.wait(n) for n in (1, 2, 3, 4, 5)] == [1.0, 2.0, 4.0, 5.0, 5.0]
    assert policy.wait(1, retry_after=7) == 7.0
    assert policy.wait(1, retry_after=600) == 60.0


def test_retry_stops_on_success_on_a_permanent_error_and_after_attempts():
    slept = []
    policy = RetryPolicy(attempts=3, base=1.0, sleep=slept.append, rand=lambda: 0.0)

    calls = iter([RetryableError("a"), RetryableError("b", retry_after=3), "done"])

    def flaky():
        value = next(calls)
        if isinstance(value, Exception):
            raise value
        return value

    assert policy.run("x", flaky) == "done" and slept == [1.0, 3.0]

    count = []

    def permanent():
        count.append(1)
        raise PermanentError("401")

    with pytest.raises(PermanentError):
        policy.run("x", permanent)
    assert len(count) == 1

    def always():
        count.append(1)
        raise RetryableError("503")

    del count[:]
    with pytest.raises(RetryableError):
        policy.run("x", always)
    assert len(count) == 3


@pytest.mark.parametrize("status, kind", [(500, RetryableError), (503, RetryableError), (429, RetryableError),
                                          (408, RetryableError), (400, PermanentError), (401, PermanentError),
                                          (403, PermanentError), (404, PermanentError), (302, PermanentError)])  # fmt: skip
def test_http_answers_are_sorted_into_retryable_and_permanent(http, status, kind):
    http.default = (status, {"Retry-After": "2"}, b"nope")
    with http_client() as client, pytest.raises(kind) as err:
        post(
            client,
            http.url + "/x?token=SECRETVALUE",
            content=b"{}",
            headers={"Authorization": "Bearer SECRETVALUE"},
            what="t",
        )
    assert f"HTTP {status}" in str(err.value)
    assert "SECRETVALUE" not in str(err.value) and "127.0.0.1" not in str(err.value)
    if kind is RetryableError:
        assert err.value.retry_after == 2.0


def test_a_refused_connection_is_retryable_and_names_no_address():
    with http_client(timeout=2) as client, pytest.raises(RetryableError) as err:
        post(client, "http://127.0.0.1:9/x?token=SECRETVALUE", content=b"{}", headers={}, what="t")
    assert "SECRETVALUE" not in str(err.value)
    assert "127.0.0.1" not in str(err.value)
