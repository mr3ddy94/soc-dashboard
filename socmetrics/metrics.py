"""SOC metric calculations (the dashboard's JavaScript mirrors these).

Definitions used throughout:

* **Severity** from Wazuh rule level: 12-15 critical, 8-11 high, 5-7 medium, 0-4 low.
* **MTTD** (mean time to detect): ``detected - first_seen`` per incident.
* **MTTR** (mean time to respond/resolve): ``resolved - detected`` per closed incident.
* **False-positive rate**: closed incidents marked ``false_positive`` / closed incidents.
* **SLA**: resolve within 4h (critical), 8h (high), 24h (medium).

    python -m socmetrics.metrics --days 7 > weekly-report.md
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parent.parent
SLA_MINUTES = {"Critical": 240, "High": 480, "Medium": 1440, "Low": 2880}


def severity(level: int) -> str:
    return "Critical" if level >= 12 else "High" if level >= 8 else "Medium" if level >= 5 else "Low"


def parse(ts: str) -> datetime:
    # Wazuh writes "+0000"; fromisoformat on 3.10 needs "+00:00"
    if len(ts) >= 5 and ts[-5] in "+-" and ts[-3] != ":":
        ts = ts[:-2] + ":" + ts[-2:]
    return datetime.fromisoformat(ts)


def load_alerts(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def window(alerts: list[dict], incidents: list[dict], days: int, end: datetime | None = None):
    end = end or max(parse(a["timestamp"]) for a in alerts)
    start = end - timedelta(days=days)
    a = [x for x in alerts if start < parse(x["timestamp"]) <= end]
    i = [x for x in incidents if start < parse(x["first_seen"]) <= end]
    return a, i, start, end


def compute(alerts: list[dict], incidents: list[dict]) -> dict:
    sev = Counter(severity(a["rule"]["level"]) for a in alerts)
    rules = Counter((a["rule"]["id"], a["rule"]["description"]) for a in alerts)
    agents = Counter(a["agent"]["name"] for a in alerts)
    tactics = Counter(t for a in alerts for t in a["rule"].get("mitre", {}).get("tactic", []))

    mttd = [(parse(i["detected"]) - parse(i["first_seen"])).total_seconds() / 60 for i in incidents]
    closed = [i for i in incidents if i["status"] == "Closed" and i.get("resolved")]
    mttr = [(parse(i["resolved"]) - parse(i["detected"])).total_seconds() / 60 for i in closed]
    within_sla = [
        (parse(i["resolved"]) - parse(i["detected"])).total_seconds() / 60 <= SLA_MINUTES[i["severity"]] for i in closed
    ]
    fp = [i for i in closed if i.get("false_positive")]

    return {
        "alerts": len(alerts),
        "by_severity": {k: sev.get(k, 0) for k in ["Critical", "High", "Medium", "Low"]},
        "top_rules": [{"id": rid, "description": d, "count": c} for (rid, d), c in rules.most_common(10)],
        "top_agents": agents.most_common(10),
        "tactics": tactics.most_common(),
        "incidents": len(incidents),
        "open_incidents": sum(1 for i in incidents if i["status"] != "Closed"),
        "mttd_min": round(mean(mttd), 1) if mttd else None,
        "mttd_median_min": round(median(mttd), 1) if mttd else None,
        "mttr_min": round(mean(mttr), 1) if mttr else None,
        "mttr_median_min": round(median(mttr), 1) if mttr else None,
        "sla_pct": round(100 * sum(within_sla) / len(within_sla), 1) if within_sla else None,
        "false_positive_pct": round(100 * len(fp) / len(closed), 1) if closed else None,
        "alerts_per_incident": round(len(alerts) / len(incidents), 1) if incidents else None,
    }


def _fmt_minutes(m: float | None) -> str:
    if m is None:
        return "-"
    return f"{m:.0f} min" if m < 90 else f"{m / 60:.1f} h"


def markdown(m: dict, start: datetime, end: datetime, prev: dict | None = None) -> str:
    def delta(key: str) -> str:
        if not prev or prev.get(key) in (None, 0) or m.get(key) is None:
            return ""
        change = (m[key] - prev[key]) / prev[key] * 100
        return f" ({'+' if change >= 0 else ''}{change:.0f}% vs previous period)"

    sev = m["by_severity"]
    lines = [
        f"# SOC Weekly Report - {start:%d %b} to {end:%d %b %Y}",
        "",
        "## Headline metrics",
        "| Metric | Value |",
        "|---|---|",
        f"| Alerts | {m['alerts']}{delta('alerts')} |",
        f"| Critical / High alerts | {sev['Critical']} / {sev['High']} |",
        f"| Incidents raised | {m['incidents']}{delta('incidents')} |",
        f"| Open incidents | {m['open_incidents']} |",
        f"| MTTD (mean / median) | {_fmt_minutes(m['mttd_min'])} / {_fmt_minutes(m['mttd_median_min'])} |",
        f"| MTTR (mean / median) | {_fmt_minutes(m['mttr_min'])} / {_fmt_minutes(m['mttr_median_min'])} |",
        f"| Resolved within SLA | {m['sla_pct'] if m['sla_pct'] is not None else '-'}% |",
        f"| False-positive rate | {m['false_positive_pct'] if m['false_positive_pct'] is not None else '-'}% |",
        "",
        "## Top detection rules",
        "| Rule | Description | Alerts |",
        "|---|---|---:|",
        *[f"| {r['id']} | {r['description']} | {r['count']} |" for r in m["top_rules"][:5]],
        "",
        "## MITRE ATT&CK tactics observed",
        *[f"- {t}: {c}" for t, c in m["tactics"]],
        "",
        "## Most active hosts",
        *[f"- {a}: {c} alerts" for a, c in m["top_agents"][:5]],
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compute SOC metrics and print a Markdown report.")
    ap.add_argument("--alerts", default=str(ROOT / "data" / "alerts.json"), help="Wazuh alerts.json (JSON lines)")
    ap.add_argument("--incidents", default=str(ROOT / "data" / "incidents.json"))
    ap.add_argument("--days", type=int, default=7, help="reporting window in days (default 7)")
    ap.add_argument("--json", action="store_true", help="print metrics as JSON instead of Markdown")
    args = ap.parse_args(argv)

    alerts = load_alerts(Path(args.alerts))
    incidents = json.loads(Path(args.incidents).read_text()) if Path(args.incidents).exists() else []
    a, i, start, end = window(alerts, incidents, args.days)
    pa, pi, _, _ = window(alerts, incidents, args.days, end=start)
    current, previous = compute(a, i), compute(pa, pi) if pa else None
    print(json.dumps(current, indent=2) if args.json else markdown(current, start, end, previous))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
