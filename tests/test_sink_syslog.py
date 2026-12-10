"""The syslog sink against local UDP and TCP sockets."""

from __future__ import annotations

import json
import re
import socket
import threading

import pytest

from eyalsec_forward.config import ConfigError
from eyalsec_forward.delivery import RetryableError
from eyalsec_forward.sinks import build

from .test_sinks_http import EVENT_JSON

# RFC 5424 section 6: HEADER SP STRUCTURED-DATA SP MSG
RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z) (?P<host>[!-~]{1,255}) "
    r"(?P<app>[!-~]{1,48}) (?P<procid>[!-~]{1,128}) (?P<msgid>[!-~]{1,32}) (?P<sd>-|\[.*?[^\\]\]) (?P<msg>.*)$",
    re.S,
)


def test_udp_message_is_rfc5424(event):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(5)
    sink = build("syslog", {"address": f"127.0.0.1:{server.getsockname()[1]}"}, {})
    sink.send([event])
    data, _ = server.recvfrom(65535)
    sink.close()
    server.close()

    m = RFC5424.match(data.decode("ascii"))
    assert m, data
    assert int(m["pri"]) == 16 * 8 + 3  # local0, Error
    assert m["ts"] == "2026-07-05T12:00:00.000000Z"
    assert (m["host"], m["app"], m["procid"], m["msgid"], m["sd"]) == ("web-01", "es-python", "-", "eyalsec", "-")
    assert json.loads(m["msg"]) == EVENT_JSON


def test_priority_per_severity_and_facility(event):
    sink = build("syslog", {"address": "127.0.0.1:514", "facility": "authpriv"}, {})
    pri = {}
    for sev in ("info", "low", "medium", "high", "critical"):
        event.severity = sev
        pri[sev] = int(sink.message(event).split(b">")[0][1:])
    assert pri == {"info": 86, "low": 85, "medium": 84, "high": 83, "critical": 82}


def test_structured_data_with_an_enterprise_number_and_text_format(event):
    event.where = 'exec "x" [y]'
    sink = build("syslog", {"address": "127.0.0.1:514", "enterprise_id": "32473", "format": "text"}, {})
    text = sink.message(event).decode()
    m = RFC5424.match(text)
    assert m["sd"] == (
        '[eyalsec@32473 id="12345" severity="high" product="es-python" '
        'sink="exec \\"x\\" [y\\]" source="socket" count="1" exploit="unproven"]'
    )
    assert m["msg"] == 'es-python high: exec "x" [y] from socket on web-01'


def test_header_fields_are_made_safe(event):
    event.machine_name = "web 01 é"
    sink = build("syslog", {"address": "127.0.0.1:514"}, {})
    m = RFC5424.match(sink.message(event).decode("ascii"))
    assert m["host"] == "web_01__"
    event.machine_name = ""
    assert RFC5424.match(sink.message(event).decode("ascii"))["host"] == "-"


def test_a_long_event_stays_valid_json_under_max_size(event):
    event.trace = "x" * 20000
    event.str_repr = "v" * 20000
    sink = build("syslog", {"address": "127.0.0.1:514", "max_size": 2048}, {})
    data = sink.message(event)
    assert len(data) <= 2048
    body = json.loads(RFC5424.match(data.decode("ascii"))["msg"])
    assert body["truncated"] is True and "trace" not in body and body["id"] == 12345


def _tcp_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    received = []

    def accept():
        conn, _ = server.accept()
        conn.settimeout(5)
        chunks = b""
        try:
            while True:
                data = conn.recv(65535)
                if not data:
                    break
                chunks += data
        except OSError:
            pass
        received.append(chunks)
        conn.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    return server, thread, received


def test_tcp_octet_counting_framing(event):
    server, thread, received = _tcp_server()
    sink = build("syslog", {"address": f"127.0.0.1:{server.getsockname()[1]}", "protocol": "tcp"}, {})
    sink.send([event, event])
    sink.close()
    thread.join(5)
    server.close()
    stream = received[0]
    messages = []
    while stream:
        length, _, rest = stream.partition(b" ")
        messages.append(rest[: int(length)])
        stream = rest[int(length) :]
    assert len(messages) == 2
    assert all(RFC5424.match(m.decode("ascii")) for m in messages)
    assert messages[0] == sink.message(event)


def test_tcp_newline_framing(event):
    server, thread, received = _tcp_server()
    sink = build(
        "syslog", {"address": f"127.0.0.1:{server.getsockname()[1]}", "protocol": "tcp", "framing": "newline"}, {}
    )
    sink.send([event])
    sink.close()
    thread.join(5)
    server.close()
    assert received[0] == sink.message(event) + b"\n"
    assert received[0].count(b"\n") == 1


def test_an_unreachable_tcp_server_is_retryable(event):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    sink = build("syslog", {"address": f"127.0.0.1:{port}", "protocol": "tcp", "timeout": 2}, {})
    with pytest.raises(RetryableError):
        sink.send([event])


def test_settings_are_checked():
    for bad in (
        {"protocol": "sctp"},
        {"facility": "local9"},
        {"format": "cef"},
        {"framing": "lf"},
        {"enterprise_id": "abc"},
    ):
        with pytest.raises(ConfigError):
            build("syslog", dict({"address": "127.0.0.1:514"}, **bad), {})
    sink = build("syslog", {"address": "logs.example.com", "protocol": "tls"}, {})
    assert (sink.host, sink.port) == ("logs.example.com", 6514)
