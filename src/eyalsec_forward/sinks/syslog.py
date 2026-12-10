"""Syslog, in the RFC 5424 message format.

``<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG``

* PRI is ``facility * 8 + severity``. critical maps to 2 (Critical), high to 3
  (Error), medium to 4 (Warning), low to 5 (Notice), info to 6 (Informational).
* HOSTNAME is the machine that reported the event and APP-NAME the product.
* MSG is the event as one line of ASCII JSON (``format = "json"``) or the
  readable message line (``format = "text"``).
* STRUCTURED-DATA is ``-`` unless ``enterprise_id`` is set to your IANA private
  enterprise number, in which case the main fields are also sent as
  ``[eyalsec@<enterprise_id> severity="..." sink="..." ...]``.

Transports: UDP (RFC 5426), TCP with octet counting or newline framing
(RFC 6587), and TLS (RFC 5425).
"""

from __future__ import annotations

import json
import socket
import ssl
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..config import ConfigError, Options
from ..delivery import RetryableError
from ..events import SecurityEvent
from . import Request, Sink

FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
    "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13, "alert": 14, "clock": 15,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}  # fmt: skip

SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}

#: Dropped in this order when one message would pass ``max_size``.
_LARGE_FIELDS = ("source_code", "sink_code", "trace", "repr_created", "origin", "cmdline", "context")


def header_token(text: str, limit: int) -> str:
    """A header field: printable ASCII with no space, or ``-`` when empty."""
    out = "".join(c if 33 <= ord(c) <= 126 else "_" for c in (text or ""))[:limit]
    return out or "-"


def sd_value(text: str) -> str:
    """A PARAM-VALUE: ``"``, ``\\`` and ``]`` are escaped."""
    return str(text).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _parse_address(address: str, default_port: int) -> Tuple[str, int]:
    host, sep, port = address.rpartition(":")
    if not sep or not port.isdigit():
        return address.strip("[]"), default_port
    return host.strip("[]"), int(port)


class SyslogSink(Sink):
    type = "syslog"
    max_batch = 100

    def __init__(self, name: str, options: Options) -> None:
        super().__init__(name, options)
        self.protocol = options.str("protocol", "udp").lower()
        if self.protocol not in ("udp", "tcp", "tls"):
            raise ConfigError(f"sinks.{name}.protocol: expected udp, tcp or tls, got {self.protocol!r}")
        address = options.str("address", env=("SYSLOG_ADDRESS",), required=True)
        self.host, self.port = _parse_address(address, 6514 if self.protocol == "tls" else 514)
        facility = options.str("facility", "local0").lower()
        if facility.isdigit() and 0 <= int(facility) <= 23:
            self.facility = int(facility)
        elif facility in FACILITIES:
            self.facility = FACILITIES[facility]
        else:
            raise ConfigError(f"sinks.{name}.facility: expected a name such as local0 or a number from 0 to 23")
        self.format = options.str("format", "json")
        if self.format not in ("json", "text"):
            raise ConfigError(f"sinks.{name}.format: expected json or text, got {self.format!r}")
        self.framing = options.str("framing", "octet-counting")
        if self.framing not in ("octet-counting", "newline"):
            raise ConfigError(f"sinks.{name}.framing: expected octet-counting or newline")
        self.msgid = header_token(options.str("msgid", "eyalsec"), 32)
        self.enterprise_id = options.str("enterprise_id")
        if self.enterprise_id and not self.enterprise_id.replace(".", "").isdigit():
            raise ConfigError(f"sinks.{name}.enterprise_id: expected your IANA private enterprise number")
        self.max_size = options.int("max_size", 8192)
        self.timeout = options.float("timeout", 10.0)
        self.ca_file = options.str("ca_file")
        self.verify_tls = options.bool("verify_tls", True)
        self._sock: Optional[socket.socket] = None

    # ------------------------------------------------------------------ format

    def _structured_data(self, event: SecurityEvent) -> str:
        if not self.enterprise_id:
            return "-"
        params = {
            "id": event.key,
            "severity": event.severity,
            "product": event.product,
            "sink": event.where,
            "source": event.source,
            "count": str(event.count),
            "exploit": event.exploit,
        }
        body = " ".join(f'{k}="{sd_value(v)}"' for k, v in params.items() if v)
        return f"[eyalsec@{self.enterprise_id} {body}]"

    def _msg(self, event: SecurityEvent, room: int) -> str:
        if self.format == "text":
            text = event.message.encode("ascii", "backslashreplace").decode()
            return text.replace("\n", " ")[: max(room, 0)]
        data: Dict[str, Any] = event.to_dict()
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
        for name in _LARGE_FIELDS:
            if len(text) <= room:
                break
            if data.pop(name, None) is not None:
                data["truncated"] = True
                text = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
        if len(text) > room and "value" in data:
            over = len(text) - room
            data["value"] = str(data["value"])[: max(0, len(str(data["value"])) - over - 16)]
            data["truncated"] = True
            text = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
        return text

    def message(self, event: SecurityEvent) -> bytes:
        """One complete RFC 5424 message, as the bytes put on the wire."""
        pri = self.facility * 8 + SEVERITY.get(event.severity, 6)
        timestamp = event.created_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        header = " ".join(
            [
                f"<{pri}>1",
                timestamp,
                header_token(event.machine_name, 255),
                header_token(event.product, 48),
                "-",
                self.msgid,
                self._structured_data(event),
            ]
        )
        room = self.max_size - len(header.encode()) - 1
        return (header + " " + self._msg(event, room)).encode("ascii", "backslashreplace")

    def frame(self, message: bytes) -> bytes:
        if self.protocol == "udp":
            return message
        if self.framing == "newline":
            return message.replace(b"\n", b" ") + b"\n"
        return str(len(message)).encode() + b" " + message

    # ------------------------------------------------------------------ sink

    def render(self, events: Sequence[SecurityEvent]) -> List[Request]:
        return [
            {
                "method": self.protocol,
                "address": f"{self.host}:{self.port}",
                "messages": [self.frame(self.message(e)).decode("ascii") for e in events],
            }
        ]

    def _connect(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        if self.protocol == "udp":
            info = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
            sock = socket.socket(info[0], socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.connect(info[4])
        else:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            if self.protocol == "tls":
                context = ssl.create_default_context(cafile=self.ca_file or None)
                if not self.verify_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=self.host)
        self._sock = sock
        return sock

    def send(self, events: Sequence[SecurityEvent]) -> None:
        try:
            sock = self._connect()
            for event in events:
                data = self.frame(self.message(event))
                if self.protocol == "udp":
                    sock.send(data)
                else:
                    sock.sendall(data)
        except (OSError, ssl.SSLError) as exc:
            self.close()
            raise RetryableError(f"{self.name}: could not send to the syslog server ({type(exc).__name__})") from None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
