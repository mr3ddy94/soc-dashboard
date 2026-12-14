"""Generate a synthetic 30-day SOC dataset.

Alerts follow the shape of Wazuh's ``alerts.json`` (one JSON object per line:
``timestamp``, ``rule.{id,level,description,groups,mitre}``, ``agent.{id,name}``)
so the dashboard can load a real export unchanged. Incidents use a small,
documented schema (see README). Everything is fictional and seeded, so the
output is reproducible.

    python -m socmetrics.generate            # writes data/ and dashboard/sample-data.js
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
END = datetime(2026, 12, 13, 23, 59, tzinfo=timezone.utc)
DAYS = 30

AGENTS = [
    ("001", "ubuntu-web01"),
    ("002", "win10-client01"),
    ("003", "metasploitable2"),
    ("004", "ubuntu-db01"),
    ("005", "win-dc01"),
]

# (rule id, level, description, groups, mitre tactic, mitre technique, base weight, agents)
RULES = [
    ("5710", 5, "sshd: Attempt to login using a non-existent user", ["sshd", "authentication_failed"], "Credential Access", "T1110", 30, ["001", "003", "004"]),
    ("5712", 10, "sshd: brute force trying to get access to the system", ["sshd", "authentication_failures"], "Credential Access", "T1110", 4, ["001", "003"]),
    ("5715", 3, "sshd: authentication success", ["sshd", "authentication_success"], "Initial Access", "T1078", 18, ["001", "003", "004"]),
    ("5402", 3, "Successful sudo to ROOT executed", ["sudo"], "Privilege Escalation", "T1548.003", 10, ["001", "004"]),
    ("31101", 5, "Web server 400 error code", ["web", "accesslog"], "Reconnaissance", "T1595", 22, ["001", "003"]),
    ("31151", 10, "Multiple web server 400 error codes from same source ip", ["web", "recon"], "Reconnaissance", "T1595.002", 3, ["001", "003"]),
    ("31103", 7, "SQL injection attempt", ["web", "attack", "sql_injection"], "Initial Access", "T1190", 5, ["001", "003"]),
    ("550", 7, "Integrity checksum changed", ["ossec", "syscheck"], "Defense Evasion", "T1565.001", 9, ["001", "002", "004", "005"]),
    ("554", 5, "File added to the system", ["ossec", "syscheck"], "Persistence", "T1105", 8, ["001", "002", "004"]),
    ("60122", 5, "Logon failure - Unknown user or bad password", ["windows", "authentication_failed"], "Credential Access", "T1110", 16, ["002", "005"]),
    ("60204", 10, "Multiple Windows logon failures", ["windows", "authentication_failures"], "Credential Access", "T1110", 2, ["002", "005"]),
    ("92213", 12, "Executable dropped in folder commonly used by malware", ["sysmon", "attack"], "Execution", "T1204", 1, ["002"]),
    ("100200", 8, "Custom: Nmap SYN scan detected against monitored host", ["local", "recon"], "Discovery", "T1046", 3, ["001", "003", "004"]),
    ("100210", 12, "Custom: Suspicious program executed - possible reverse shell tooling", ["local", "audit", "attack"], "Execution", "T1059.004", 0.4, ["001", "004"]),
    ("100220", 13, "Custom: New member added to Domain Admins", ["local", "windows", "privilege"], "Persistence", "T1098", 0.2, ["005"]),
]

INCIDENT_TYPES = {
    "5712": "Brute force", "60204": "Brute force", "31103": "Web attack", "31151": "Reconnaissance",
    "92213": "Malware", "100200": "Reconnaissance", "100210": "Execution", "100220": "Privilege abuse",
}
ANALYSTS = ["Analyst A", "Analyst B", "Analyst C"]


def _hour_weight(dt: datetime) -> float:
    """Business-hours peak plus a nightly scanning bump - gives the heatmap shape."""
    h, weekend = dt.hour, dt.weekday() >= 5
    base = 1.6 if 8 <= h <= 18 else 0.7
    if 1 <= h <= 4:
        base += 0.6  # automated overnight scanning
    return base * (0.55 if weekend else 1.0)


def generate(seed: int = 42) -> tuple[list[dict], list[dict]]:
    rnd = random.Random(seed)
    start = END - timedelta(days=DAYS)
    alerts: list[dict] = []
    weights = [r[6] for r in RULES]
    for hour in range(DAYS * 24):
        slot = start + timedelta(hours=hour)
        # gentle upward trend + a spike (simulated campaign) in week 3
        trend = 1 + hour / (DAYS * 24) * 0.25
        spike = 2.2 if 17 * 24 <= hour < 19 * 24 else 1.0
        n = int(rnd.gauss(3.2 * _hour_weight(slot) * trend * spike, 1.2))
        for _ in range(max(n, 0)):
            rid, level, desc, groups, tactic, tech, _, agents = rnd.choices(RULES, weights)[0]
            aid = rnd.choice(agents)
            ts = slot + timedelta(seconds=rnd.randint(0, 3599))
            alerts.append({
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                "rule": {"id": rid, "level": level, "description": desc, "groups": groups,
                         "mitre": {"tactic": [tactic], "id": [tech]}},
                "agent": {"id": aid, "name": dict(AGENTS)[aid]},
                "id": f"{int(ts.timestamp())}.{rnd.randint(100000, 999999)}",
            })
    alerts.sort(key=lambda a: a["timestamp"])

    # Incidents: escalate a subset of high-level alerts
    incidents: list[dict] = []
    for a in alerts:
        rule = a["rule"]
        if rule["id"] not in INCIDENT_TYPES:
            continue
        chance = 0.3 if rule["level"] >= 12 else 0.1
        if rnd.random() > chance:
            continue
        first = datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.000%z")
        sev = "Critical" if rule["level"] >= 12 else "High" if rule["level"] >= 8 else "Medium"
        mttd = rnd.lognormvariate(2.6 if sev == "Critical" else 3.3, 0.6)          # minutes
        mttr = rnd.lognormvariate(4.9 if sev == "Critical" else 5.7, 0.75)         # minutes
        detected = first + timedelta(minutes=mttd)
        resolved = detected + timedelta(minutes=mttr)
        recent = first > END - timedelta(days=3)
        status = "Closed" if resolved < END - timedelta(hours=6) and not (recent and rnd.random() < 0.5) else rnd.choice(["Open", "In progress"])
        incidents.append({
            "id": f"INC-{1040 + len(incidents)}",
            "title": f"{INCIDENT_TYPES[rule['id']]} on {a['agent']['name']}",
            "severity": sev,
            "category": INCIDENT_TYPES[rule["id"]],
            "rule_id": rule["id"],
            "agent": a["agent"]["name"],
            "first_seen": first.isoformat(),
            "detected": detected.isoformat(),
            "resolved": resolved.isoformat() if status == "Closed" else None,
            "status": status,
            "owner": rnd.choice(ANALYSTS),
            "false_positive": rnd.random() < (0.05 if sev == "Critical" else 0.28),
        })
    return alerts, incidents


def main() -> None:
    alerts, incidents = generate()
    (ROOT / "data").mkdir(exist_ok=True)
    with open(ROOT / "data" / "alerts.json", "w") as fh:  # Wazuh-style JSON lines
        for a in alerts:
            fh.write(json.dumps(a, separators=(",", ":")) + "\n")
    (ROOT / "data" / "incidents.json").write_text(json.dumps(incidents, indent=1))
    js = "window.SOC_SAMPLE = " + json.dumps({"alerts": alerts, "incidents": incidents}, separators=(",", ":")) + ";\n"
    (ROOT / "dashboard" / "sample-data.js").write_text(js)
    print(f"{len(alerts)} alerts, {len(incidents)} incidents -> data/, dashboard/sample-data.js")


if __name__ == "__main__":
    main()
