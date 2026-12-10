"""The files under contrib/ and examples/ are well-formed and match the code."""

from __future__ import annotations

import configparser
import csv
import json
import re
from pathlib import Path

import pytest

from eyalsec_forward import __version__, config
from eyalsec_forward.sinks import SINK_TYPES, build_all
from eyalsec_forward.sinks.elastic import document

ROOT = Path(__file__).resolve().parent.parent
CONTRIB = ROOT / "contrib"

pytestmark = pytest.mark.skipif(not CONTRIB.is_dir(), reason="contrib/ is not part of the sdist")


def test_grafana_dashboard_follows_the_dashboard_json_model():
    dash = json.loads((CONTRIB / "grafana" / "dashboard.json").read_text())
    for key in ("uid", "title", "schemaVersion", "panels", "templating", "time", "tags"):
        assert key in dash, key
    assert isinstance(dash["schemaVersion"], int) and dash["schemaVersion"] >= 36
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", dash["uid"])
    variables = {v["name"] for v in dash["templating"]["list"]}
    assert {"datasource", "service", "severity", "machine"} <= variables
    ids = [p["id"] for p in dash["panels"]]
    assert len(ids) == len(set(ids)) and len(ids) >= 6
    known = {"stat", "timeseries", "bargauge", "logs", "table"}
    for panel in dash["panels"]:
        assert panel["type"] in known, panel["type"]
        grid = panel["gridPos"]
        assert 0 <= grid["x"] and grid["x"] + grid["w"] <= 24 and grid["h"] > 0
        assert panel["datasource"] == {"type": "loki", "uid": "${datasource}"}
        for target in panel["targets"]:
            expr = target["expr"]
            assert target["refId"] and expr.count("{") == expr.count("}") and expr.count("(") == expr.count(")")
            # Every variable a query uses is defined on the dashboard.
            used = set(re.findall(r"\$\{?(\w+)", expr)) - {"__range", "__auto", "__interval"}
            assert used <= variables, used
            # Every structured-metadata key a query reads is one the OTLP sink writes.
            for key in set(re.findall(r"\b(eyalsec_\w+)", expr)):
                assert key in {"eyalsec_sink", "eyalsec_source", "eyalsec_machine", "eyalsec_severity"}, key


def test_collector_config_is_yaml_with_a_complete_logs_pipeline():
    yaml = pytest.importorskip("yaml")
    conf = yaml.safe_load((CONTRIB / "otel-collector" / "config.yaml").read_text())
    pipeline = conf["service"]["pipelines"]["logs"]
    for kind in ("receivers", "processors", "exporters"):
        assert pipeline[kind] and set(pipeline[kind]) <= set(conf[kind]), kind
    assert conf["receivers"]["otlp"]["protocols"]["http"]["endpoint"].endswith(":4318")


def test_elastic_index_template_maps_every_field_the_sink_sends(event):
    template = json.loads((CONTRIB / "elastic" / "index-template.json").read_text())
    assert template["index_patterns"] == ["logs-eyalsec.events-*"] and template["data_stream"] == {}
    properties = template["template"]["mappings"]["properties"]

    def mapped(path):
        node = properties
        for part in path:
            node = node.get(part) or node.get("properties", {}).get(part)
            if node is None:
                return False
            node = node if "properties" not in node else node["properties"]
        return True

    event.event_key, event.context, event.extension, event.test, event.suppressed = "k", "c", "e", True, True
    event.detail = "d"

    def walk(value, path=()):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from walk(v, path + (k,))
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            for item in value:
                yield from walk(item, path)
        else:
            yield path

    missing = sorted({".".join(p) for p in walk(document(event)) if not mapped(p)})
    assert missing == []


def test_splunk_addon_files_parse_and_agree_with_the_sink():
    app = CONTRIB / "splunk" / "TA-eyalsec"
    parsed = {}
    for name in ("app.conf", "props.conf", "transforms.conf", "eventtypes.conf", "tags.conf"):
        parser = configparser.RawConfigParser(strict=True)
        parser.optionxform = str
        parser.read_string((app / "default" / name).read_text())
        parsed[name] = parser
    assert parsed["props.conf"].has_section("eyalsec:event")  # the sink's default sourcetype
    assert parsed["props.conf"]["eyalsec:event"]["KV_MODE"] == "json"
    lookup = parsed["transforms.conf"]["eyalsec_severity"]["filename"]
    rows = list(csv.DictReader((app / "lookups" / lookup).open()))
    assert [r["eyalsec_severity"] for r in rows] == ["critical", "high", "medium", "low", "info"]
    assert parsed["eventtypes.conf"]["eyalsec_event"]["search"] == 'sourcetype="eyalsec:event"'
    assert parsed["app.conf"]["launcher"]["version"] == __version__


def test_the_example_config_loads_and_builds_every_sink():
    pytest.importorskip("opentelemetry.sdk")
    pytest.importorskip("sentry_sdk")
    env = {
        "EYALSEC_API_KEY": "es2_examplekey00000000",
        "DD_API_KEY": "dd-example-key",
        "SENTRY_DSN": "https://examplekey@o0.ingest.sentry.io/1",
        "SPLUNK_HEC_TOKEN": "hec-example-token",
        "ELASTICSEARCH_API_KEY": "ZXhhbXBsZTprZXk=",
        "WEBHOOK_URL": "https://hooks.example.com/eyalsec",
        "WEBHOOK_SIGNING_SECRET": "example-signing-secret",
        "EYALSEC_FORWARD_SIGNING_SECRET": "esfwd_example",
    }
    conf = config.load(str(ROOT / "examples" / "config.toml"), env)
    sinks = build_all(conf.sinks, env)
    assert sorted(s.type for s in sinks) == sorted(SINK_TYPES)
    for sink in sinks:
        sink.close()
    assert conf.receive["listen"] == "127.0.0.1:8080"


def test_readme_names_every_sink_and_opens_with_what_es_python_is():
    readme = (ROOT / "README.md").read_text()
    first = [line for line in readme.splitlines() if line and not line.startswith(("#", "[!"))][0]
    assert "runtime application self-protection (RASP)" in first and "made by [EyalSec]" in first
    for kind in SINK_TYPES:
        assert f"[`{kind}`]" in readme
    assert chr(0x2014) not in readme
