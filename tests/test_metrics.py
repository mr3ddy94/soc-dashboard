import json
from datetime import datetime, timezone
from pathlib import Path

from socmetrics.generate import generate
from socmetrics.metrics import ROOT, compute, load_alerts, main, parse, severity, window


def test_severity_bands():
    assert [severity(lvl) for lvl in (0, 4, 5, 7, 8, 11, 12, 15)] == [
        "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def test_parse_wazuh_timestamp():
    assert parse("2026-12-01T10:00:00.000+0000") == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)


def test_generator_is_deterministic_and_wazuh_shaped():
    a1, i1 = generate(seed=1)
    a2, _ = generate(seed=1)
    assert a1 == a2 and a1 and i1
    first = a1[0]
    assert {"timestamp", "rule", "agent"} <= first.keys()
    assert {"id", "level", "description", "mitre"} <= first["rule"].keys()


def test_compute_known_values():
    alerts = [
        {"timestamp": "2026-12-01T10:00:00.000+0000", "rule": {"id": "1", "level": 12, "description": "x", "mitre": {"tactic": ["Execution"]}}, "agent": {"name": "h1"}},
        {"timestamp": "2026-12-01T11:00:00.000+0000", "rule": {"id": "2", "level": 3, "description": "y"}, "agent": {"name": "h1"}},
    ]
    incidents = [
        {"severity": "Critical", "status": "Closed", "first_seen": "2026-12-01T10:00:00+00:00",
         "detected": "2026-12-01T10:30:00+00:00", "resolved": "2026-12-01T13:30:00+00:00", "false_positive": False},
        {"severity": "High", "status": "Closed", "first_seen": "2026-12-01T10:00:00+00:00",
         "detected": "2026-12-01T10:10:00+00:00", "resolved": "2026-12-01T20:10:00+00:00", "false_positive": True},
        {"severity": "High", "status": "Open", "first_seen": "2026-12-01T12:00:00+00:00",
         "detected": "2026-12-01T12:20:00+00:00", "resolved": None},
    ]
    m = compute(alerts, incidents)
    assert m["by_severity"] == {"Critical": 1, "High": 0, "Medium": 0, "Low": 1}
    assert m["mttd_min"] == 20.0                     # (30 + 10 + 20) / 3
    assert m["mttr_min"] == 390.0                    # (180 + 600) / 2
    assert m["sla_pct"] == 50.0                      # critical 3h <= 4h met; high 10h > 8h breached
    assert m["false_positive_pct"] == 50.0
    assert m["open_incidents"] == 1
    assert m["tactics"] == [("Execution", 1)]


def test_sample_data_window_and_report(capsys):
    alerts = load_alerts(ROOT / "data" / "alerts.json")
    incidents = json.loads((ROOT / "data" / "incidents.json").read_text())
    a, i, start, end = window(alerts, incidents, 7)
    assert a and all(start < parse(x["timestamp"]) <= end for x in a)
    assert main(["--days", "7"]) == 0
    assert "SOC Weekly Report" in capsys.readouterr().out


def test_dashboard_sample_matches_data_files():
    js = (ROOT / "dashboard" / "sample-data.js").read_text()
    data = json.loads(js[js.index("{"): js.rindex("}") + 1])
    assert len(data["alerts"]) == len(load_alerts(ROOT / "data" / "alerts.json"))
