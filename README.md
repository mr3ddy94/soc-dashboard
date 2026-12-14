# SOC Dashboard

[![CI](https://github.com/mr3ddy94/soc-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/mr3ddy94/soc-dashboard/actions/workflows/ci.yml)
[![Pages](https://github.com/mr3ddy94/soc-dashboard/actions/workflows/pages.yml/badge.svg)](https://mr3ddy94.github.io/soc-dashboard/)

**Live demo → https://mr3ddy94.github.io/soc-dashboard/**

A SOC metrics dashboard that turns **Wazuh alerts** and **incident records** into the numbers a security operations lead reports on: alert volume and severity, noisy detection rules, MITRE ATT&CK coverage, when attacks happen, MTTD/MTTR, SLA compliance and false-positive rate. It comes with a Python module that produces the same metrics as a **weekly Markdown report** for management.

![Dashboard (dark)](docs/dashboard-dark.png)

## What it shows

| Panel | Question it answers |
|---|---|
| **KPI tiles** | How busy were we, and are detection and response getting faster or slower? Each tile shows the change vs the previous period of the same length. |
| **Alert volume by day** | Is volume trending up? Was there a spike (campaign, misconfiguration, new noisy rule)? Stacked by severity. |
| **Top detection rules** | Which rules generate the most noise (tuning candidates)? |
| **MITRE ATT&CK tactics** | Which stages of the attack lifecycle are we actually seeing? |
| **Weekday × hour heatmap** | When do alerts happen? Business hours vs overnight automated scanning. |
| **Alerts by host** | Which assets attract the most attention? |
| **Response time vs SLA** | Is the mean time to resolve within the SLA target for each severity? |
| **Incident table** | Live queue: status, time to detect, time to resolve, SLA met or breached, owner. |

Filters for time range (7/14/30 days), severity and host apply to every panel at once. Every chart has hover tooltips, the daily chart has a data-table view, and there are light and dark themes.

### Bring your own Wazuh data

Click **Load alerts.json** and select an export of Wazuh's `/var/ossec/logs/alerts/alerts.json` (JSON lines). The file is parsed **in your browser and never uploaded**, so it's safe to try with real lab data. Incident data is optional (**Load incidents**, schema below).

## Metric definitions

| Metric | Definition |
|---|---|
| Severity | From Wazuh `rule.level`: 12–15 **critical**, 8–11 **high**, 5–7 **medium**, 0–4 **low** |
| MTTD | Mean of `detected − first_seen` across incidents |
| MTTR | Mean of `resolved − detected` across closed incidents |
| SLA | Resolve within 4h (critical), 8h (high), 24h (medium), 48h (low) |
| False-positive rate | Closed incidents marked `false_positive` ÷ closed incidents |

The same definitions are implemented in Python (`socmetrics/metrics.py`) and in the dashboard's JavaScript, and the tests pin them with hand-computed values.

## Quick start

```bash
git clone https://github.com/mr3ddy94/soc-dashboard.git
cd soc-dashboard

# Dashboard: just open the file, no server or build step
open dashboard/index.html          # Windows: start dashboard\index.html

# Python metrics + weekly report
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
socmetrics --days 7                                   # Markdown report (see docs/example-weekly-report.md)
socmetrics --alerts /path/to/alerts.json --days 30 --json
python -m socmetrics.generate                         # regenerate the synthetic dataset
pytest -q
```

## Data formats

**Alerts:** Wazuh's native `alerts.json` format, one JSON object per line. The fields used are:

```json
{"timestamp":"2026-12-02T03:14:07.000+0000",
 "rule":{"id":"5712","level":10,"description":"sshd: brute force trying to get access to the system",
         "mitre":{"tactic":["Credential Access"],"id":["T1110"]}},
 "agent":{"id":"001","name":"ubuntu-web01"}}
```

**Incidents** (`incidents.json`): a JSON array exported from a ticketing system or case-management tool:

```json
{"id":"INC-1066","title":"Malware on win10-client01","severity":"Critical","status":"Closed",
 "first_seen":"2026-12-09T03:03:00+00:00","detected":"2026-12-09T03:27:00+00:00",
 "resolved":"2026-12-09T04:01:00+00:00","owner":"Analyst B","agent":"win10-client01","false_positive":false}
```

## About the sample data

`data/` and `dashboard/sample-data.js` hold a **synthetic, seeded 30-day dataset** of about 2,600 alerts and 34 incidents from five lab hosts. These are the same host names used in my [homelab-security-lab](https://github.com/mr3ddy94/homelab-security-lab). It is modelled to look realistic:

- a business-hours peak, plus an overnight bump from automated scanning;
- a two-day spike (simulated brute-force/recon campaign) around 1–2 Dec;
- rule IDs and descriptions modelled on the Wazuh ruleset, plus custom `100xxx` rules from the homelab (Nmap scan detection, reverse shell, Domain Admins change);
- response times drawn from a log-normal distribution, so a realistic share of incidents breach their SLA.

## Design notes

- **No framework, no chart library, no build step.** It is one HTML file with hand-written SVG charts, so it loads instantly, works offline, and deploys to GitHub Pages as a static site.
- Colours were validated for colour-vision deficiency. Severity is always shown with a **shape icon and label** (▲ ◆ ● ○) as well as colour, so it is never encoded by colour alone.
- The Python module uses the standard library only.

## Roadmap

- [ ] Pull alerts live from the Wazuh Indexer (OpenSearch) API instead of a file export
- [ ] Detection-coverage view: ATT&CK techniques with *no* alerts in the period
- [ ] Analyst workload panel (incidents per owner, ageing of open incidents)
- [ ] Scheduled weekly report as a GitHub Action artifact

## Licence

MIT
