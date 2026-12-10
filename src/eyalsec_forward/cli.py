"""The ``eyalsec-forward`` command."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from typing import List, Optional, Sequence

from . import __version__
from .config import Config, ConfigError, load, resolve_reference
from .delivery import RetryPolicy
from .events import sample_event
from .forwarder import Forwarder
from .redact import Secret, setup_logging
from .sinks import SINK_TYPES, Sink, build_all
from .state import State

log = logging.getLogger("eyalsec_forward")

COMMANDS = ("run", "receive", "test", "check")

EPILOG = """\
commands:
  run       poll the EyalSec events API and forward what is new (the default)
  receive   accept events pushed by EyalSec event forwarding and forward them
  test      send one made-up event, marked "test", to every sink
  check     read the configuration, call the EyalSec API once, and report

EYALSEC_API_KEY holds the API key (a read-only key is enough).
Docs: https://github.com/EyalSec/eyalsec-forward
"""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eyalsec-forward",
        description="Forward es-python security events from EyalSec to OpenTelemetry, Datadog, Sentry, "
        "Splunk, Elasticsearch, syslog or a webhook.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("command", nargs="?", default="run", choices=COMMANDS, help=argparse.SUPPRESS)
    p.add_argument("-c", "--config", help="TOML file (default: $EYALSEC_FORWARD_CONFIG)")
    p.add_argument("--sink", action="append", default=[], metavar="NAME", help="use only this sink (repeatable)")
    p.add_argument("--once", action="store_true", help="forward what is new, then exit (0 when all was delivered)")
    p.add_argument("--dry-run", action="store_true", help="print what would be sent; send nothing, save nothing")
    p.add_argument("--since", metavar="TIME", help="first run only: start from this date or RFC 3339 time")
    p.add_argument("--state-file", metavar="PATH", help="where the cursor is kept")
    p.add_argument("--listen", metavar="HOST:PORT", help="receive: address to listen on (default 127.0.0.1:8080)")
    p.add_argument("--tls-cert", metavar="PEM", help="receive: serve HTTPS with this certificate chain")
    p.add_argument("--tls-key", metavar="PEM", help="receive: the private key of --tls-cert")
    p.add_argument("-v", "--verbose", action="count", default=0, help="more logging (-vv for library logs too)")
    p.add_argument("-q", "--quiet", action="store_true", help="log warnings and errors only")
    p.add_argument("--version", action="version", version=f"eyalsec-forward {__version__}")
    return p


def _sinks(config: Config, only: Sequence[str]) -> List[Sink]:
    tables = config.sinks
    if only:
        unknown = [n for n in only if n not in tables and n not in SINK_TYPES]
        if unknown:
            raise ConfigError(f"--sink {unknown[0]}: no such sink in the configuration")
        tables = {n: tables.get(n, {}) for n in only}
    return build_all(tables)


def _retry(config: Config) -> RetryPolicy:
    return RetryPolicy(attempts=config.settings.attempts)


def _client(config: Config):  # type: ignore[no-untyped-def]
    import eyalsec

    if not config.settings.api_key:
        raise ConfigError(
            "no API key. Set EYALSEC_API_KEY. Create a key on your EyalSec dashboard under "
            "Settings > API access; a read-only key is enough."
        )
    try:
        return eyalsec.EyalSec(
            config.settings.api_key.reveal(),
            base_url=config.settings.url or None,
            timeout=config.settings.timeout,
            max_retries=max(0, config.settings.attempts - 1),
        )
    except eyalsec.ConfigurationError as exc:
        raise ConfigError(str(exc)) from None


def _stop_on_signal() -> threading.Event:
    stop = threading.Event()

    def handler(signum: int, frame: object) -> None:
        stop.set()

    for name in ("SIGINT", "SIGTERM"):
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), handler)
            except ValueError:  # not the main thread
                pass
    return stop


def cmd_run(args: argparse.Namespace, config: Config) -> int:
    from .poller import Poller

    sinks = _sinks(config, args.sink)
    client = _client(config)
    state = State(None) if args.dry_run else State.load(config.settings.state_file)
    fwd = Forwarder(
        sinks,
        state,
        retry=_retry(config),
        batch_size=config.settings.batch_size,
        overlap=config.settings.overlap,
        dry_run=args.dry_run,
    )
    poller = Poller(client, config.settings, fwd)
    try:
        if args.once or args.dry_run:
            result = poller.poll_once()
            log.info(
                "read %d events; %s",
                result.fetched,
                "; ".join(f"{k}: {v}" for k, v in result.delivered.items()) or "nothing new",
            )
            return 0 if result.ok else 1
        poller.run(_stop_on_signal())
        return 0
    finally:
        fwd.close()
        client.close()


def cmd_receive(args: argparse.Namespace, config: Config) -> int:
    from .receiver import Receiver, serve

    table = dict(config.receive)
    unknown = sorted(set(table) - {"signing_secret", "listen", "path", "tls_cert", "tls_key"})
    if unknown:
        raise ConfigError(f"receive: unknown setting {', '.join(unknown)}")
    secret = Secret(
        os.environ.get("EYALSEC_FORWARD_SIGNING_SECRET", "")
        or str(resolve_reference(table.get("signing_secret", ""), os.environ, "receive.signing_secret"))
    )
    listen = args.listen or os.environ.get("EYALSEC_FORWARD_LISTEN", "") or str(table.get("listen", "127.0.0.1:8080"))
    path = str(table.get("path", "/"))
    tls_cert = args.tls_cert or str(table.get("tls_cert", ""))
    tls_key = args.tls_key or str(table.get("tls_key", ""))
    if not secret:
        raise ConfigError(
            "no signing secret. Set EYALSEC_FORWARD_SIGNING_SECRET to the signing secret EyalSec showed "
            "when you added the destination (Settings > Event forwarding)."
        )
    host, _, port = listen.rpartition(":")
    if not port.isdigit():
        raise ConfigError(f"--listen: expected HOST:PORT, got {listen!r}")
    sinks = _sinks(config, args.sink)
    fwd = Forwarder(sinks, retry=RetryPolicy(attempts=2, base=0.5), batch_size=500, dry_run=args.dry_run)
    server = serve(Receiver(fwd, secret, path), host or "127.0.0.1", int(port), tls_cert, tls_key)
    stop = _stop_on_signal()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log.info(
        "listening on %s (%s); sinks: %s", listen, "https" if tls_cert else "http", ", ".join(s.name for s in sinks)
    )
    try:
        stop.wait()
    finally:
        server.shutdown()
        server.server_close()
        fwd.close()
    return 0


def cmd_test(args: argparse.Namespace, config: Config) -> int:
    sinks = _sinks(config, args.sink)
    fwd = Forwarder(sinks, retry=RetryPolicy(attempts=1), dry_run=args.dry_run)
    event = sample_event(config.settings.url or "https://eyalsec.com")
    failed = [s.name for s in sinks if not fwd.try_send(s, [event])]
    fwd.close()
    for sink in sinks:
        print(f"{sink.name}: {'FAILED' if sink.name in failed else 'ok'}")
    return 1 if failed else 0


def cmd_check(args: argparse.Namespace, config: Config) -> int:
    import eyalsec

    sinks = _sinks(config, args.sink)
    print("sinks: " + ", ".join(f"{s.name} ({s.type})" for s in sinks))
    print(f"state file: {config.settings.state_file}")
    client = _client(config)
    try:
        page = client.query_events(view=config.settings.view or None, bucket=config.settings.bucket)
    except eyalsec.EyalSecError as exc:
        print(f"EyalSec API: FAILED ({type(exc).__name__}: {exc})")
        return 1
    finally:
        client.close()
        for sink in sinks:
            sink.close()
    print(f"EyalSec API: ok ({client.base_url}, {len(page.events)} events on the first page)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parser().parse_args(argv)
    setup_logging(-1 if args.quiet else args.verbose)
    try:
        config = load(args.config)
        if args.since:
            config.settings.since = args.since
        if args.state_file:
            config.settings.state_file = args.state_file
        config.settings.validate()
        handler = {"run": cmd_run, "receive": cmd_receive, "test": cmd_test, "check": cmd_check}[args.command]
        return handler(args, config)
    except ConfigError as exc:
        print(f"eyalsec-forward: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
