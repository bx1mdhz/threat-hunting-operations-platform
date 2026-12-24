# Threat Hunting Operations Platform

BIG: threat-hunting operations platform — charter, telemetry coverage, hypotheses, ATT&CK mapping, detection conversion and metrics, with dashboard, history and reports. Flask + SQLite.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (45)

- [medium] No threat-hunting charter / mandate (governance)
- [medium] No named hunt lead (governance)
- [high] No hypothesis backlog (hypotheses)
- [medium] Threat intel not feeding hunts (hypotheses)
- [medium] Hunts not mapped to MITRE ATT&CK (hypotheses)
- [high] No telemetry inventory (telemetry)
- [high] EDR coverage not measured (telemetry)
- [high] No DNS query logging for hunts (telemetry)
- [medium] No proxy / egress logging (telemetry)
- [high] Authentication logs incomplete (telemetry)
- [high] Cloud audit logs not hunted (telemetry)
- [medium] Log retention under 90 days (telemetry)
- [low] Log time synchronisation not verified (telemetry)
- [medium] No dedicated hunt environment / notebook (tooling)
- [medium] No reusable hunt query library (tooling)
- [medium] Hunters blocked waiting for data access (tooling)
- [medium] No normal-behaviour baselines (detection)
- [high] Hunt findings not converted to detections (detection)
- [medium] Detections from hunts not tested (detection)
- [low] No false-positive tuning loop (detection)
- [medium] No regular hunt cadence (governance)
- [medium] Hunts not written up (investigation)
- [medium] No evidence handling procedure (investigation)
- [high] No handoff path from hunt to incident response (investigation)
- [medium] Hunting privacy/legal review missing (governance)
- [medium] No purple-team validation of hunts (detection)
- [low] Hunters lack asset criticality context (telemetry)
- [low] Hunters lack identity context (telemetry)
- [low] No hunt metrics reported (metrics)
- [medium] No ATT&CK coverage map maintained (metrics)
- [low] No hunter skills / training plan (governance)
- [medium] No lab to reproduce attacker techniques (tooling)
- [low] Repetitive hunt steps not automated (tooling)
- [medium] Hunts not driven by threat models (hypotheses)
- [medium] No hunts for supply-chain / SaaS abuse (hypotheses)
- [medium] No insider-risk hunts (hypotheses)
- [high] No ransomware-precursor hunts (hypotheses)
- [high] No cloud IAM abuse hunts (hypotheses)
- [low] Hunt results not reviewed with leadership (metrics)
- [high] Telemetry gaps found by hunts not tracked to closure (telemetry)
- [medium] Fewer than 4 hunts per quarter (metrics)
- [medium] Under half of hunt findings become detections (detection)
- [high] EDR coverage under 95% (telemetry)
- [medium] Hot log retention under 90 days (telemetry)
- [low] Average hunt takes over 30 days (metrics)

## License

MIT — see [LICENSE](LICENSE).
