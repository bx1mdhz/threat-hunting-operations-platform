"""Threat Hunting Operations Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'hunt-charter', 'title': 'No threat-hunting charter / mandate', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'hunt_charter', 'values': ['no'], 'good': 'yes', 'fix': 'Write a charter: scope, authority, and how hunts feed detection.'}, {'id': 'hunt-owner', 'title': 'No named hunt lead', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'hunt_lead_named', 'values': ['no'], 'good': 'yes', 'fix': 'Name a hunt lead who owns the backlog.'}, {'id': 'hypothesis-backlog', 'title': 'No hypothesis backlog', 'severity': 'high', 'category': 'hypotheses', 'kind': 'eq', 'key': 'hypothesis_backlog', 'values': ['no'], 'good': 'yes', 'fix': 'Keep a ranked backlog of hunt hypotheses from threat intel.'}, {'id': 'intel-feed', 'title': 'Threat intel not feeding hunts', 'severity': 'medium', 'category': 'hypotheses', 'kind': 'eq', 'key': 'intel_feeds_hunts', 'values': ['no'], 'good': 'yes', 'fix': 'Turn intel reports into hunt hypotheses within days.'}, {'id': 'mitre-mapping', 'title': 'Hunts not mapped to MITRE ATT&CK', 'severity': 'medium', 'category': 'hypotheses', 'kind': 'eq', 'key': 'mitre_mapping', 'values': ['no'], 'good': 'yes', 'fix': 'Map every hunt to ATT&CK techniques to spot coverage gaps.'}, {'id': 'telemetry-inventory', 'title': 'No telemetry inventory', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'telemetry_inventory', 'values': ['no'], 'good': 'yes', 'fix': 'Inventory log sources, retention and owners.'}, {'id': 'edr-coverage', 'title': 'EDR coverage not measured', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'edr_coverage_measured', 'values': ['no'], 'good': 'yes', 'fix': 'Measure EDR coverage on endpoints and servers monthly.'}, {'id': 'dns-logging', 'title': 'No DNS query logging for hunts', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'dns_logging', 'values': ['no'], 'good': 'yes', 'fix': 'Log DNS queries; they are a top hunt data source.'}, {'id': 'proxy-logging', 'title': 'No proxy / egress logging', 'severity': 'medium', 'category': 'telemetry', 'kind': 'eq', 'key': 'proxy_logging', 'values': ['no'], 'good': 'yes', 'fix': 'Log web egress with user and destination.'}, {'id': 'auth-logging', 'title': 'Authentication logs incomplete', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'auth_logging_complete', 'values': ['no'], 'good': 'yes', 'fix': 'Collect IdP, VPN and AD authentication logs centrally.'}, {'id': 'cloud-logging', 'title': 'Cloud audit logs not hunted', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'cloud_audit_hunting', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt in cloud audit trails (CloudTrail/Activity Log).'}, {'id': 'retention-short', 'title': 'Log retention under 90 days', 'severity': 'medium', 'category': 'telemetry', 'kind': 'eq', 'key': 'retention_90_days', 'values': ['no'], 'good': 'yes', 'fix': 'Keep at least 90 days hot, a year cold.'}, {'id': 'time-sync', 'title': 'Log time synchronisation not verified', 'severity': 'low', 'category': 'telemetry', 'kind': 'eq', 'key': 'time_sync_verified', 'values': ['no'], 'good': 'yes', 'fix': 'Verify NTP so timelines line up across sources.'}, {'id': 'hunt-environment', 'title': 'No dedicated hunt environment / notebook', 'severity': 'medium', 'category': 'tooling', 'kind': 'eq', 'key': 'hunt_environment', 'values': ['no'], 'good': 'yes', 'fix': 'Give hunters a notebook/SIEM workspace with saved queries.'}, {'id': 'query-library', 'title': 'No reusable hunt query library', 'severity': 'medium', 'category': 'tooling', 'kind': 'eq', 'key': 'query_library', 'values': ['no'], 'good': 'yes', 'fix': 'Save and version hunt queries (Sigma/KQL/SPL).'}, {'id': 'data-access', 'title': 'Hunters blocked waiting for data access', 'severity': 'medium', 'category': 'tooling', 'kind': 'eq', 'key': 'hunter_data_access', 'values': ['no'], 'good': 'yes', 'fix': 'Pre-approve read access to hunt data sources.'}, {'id': 'baseline', 'title': 'No normal-behaviour baselines', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'behaviour_baselines', 'values': ['no'], 'good': 'yes', 'fix': 'Baseline logons, egress and admin tool use.'}, {'id': 'detection-conversion', 'title': 'Hunt findings not converted to detections', 'severity': 'high', 'category': 'detection', 'kind': 'eq', 'key': 'findings_to_detections', 'values': ['no'], 'good': 'yes', 'fix': 'Every successful hunt becomes a detection rule.'}, {'id': 'detection-testing', 'title': 'Detections from hunts not tested', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'detection_testing', 'values': ['no'], 'good': 'yes', 'fix': 'Test new detections with atomic tests.'}, {'id': 'false-positive-tuning', 'title': 'No false-positive tuning loop', 'severity': 'low', 'category': 'detection', 'kind': 'eq', 'key': 'fp_tuning_loop', 'values': ['no'], 'good': 'yes', 'fix': 'Track and tune noisy detections weekly.'}, {'id': 'hunt-cadence', 'title': 'No regular hunt cadence', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'hunt_cadence', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt on a fixed cadence, not only after incidents.'}, {'id': 'hunt-report', 'title': 'Hunts not written up', 'severity': 'medium', 'category': 'investigation', 'kind': 'eq', 'key': 'hunt_writeups', 'values': ['no'], 'good': 'yes', 'fix': 'Write up scope, queries, findings and gaps for each hunt.'}, {'id': 'evidence-handling', 'title': 'No evidence handling procedure', 'severity': 'medium', 'category': 'investigation', 'kind': 'eq', 'key': 'evidence_procedure', 'values': ['no'], 'good': 'yes', 'fix': 'Define how hunt evidence is preserved for IR/legal.'}, {'id': 'ir-handoff', 'title': 'No handoff path from hunt to incident response', 'severity': 'high', 'category': 'investigation', 'kind': 'eq', 'key': 'ir_handoff', 'values': ['no'], 'good': 'yes', 'fix': 'Define when a hunt becomes an incident and who takes over.'}, {'id': 'legal-privacy', 'title': 'Hunting privacy/legal review missing', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'privacy_review', 'values': ['no'], 'good': 'yes', 'fix': 'Review employee-monitoring privacy with legal/HR.'}, {'id': 'purple-team', 'title': 'No purple-team validation of hunts', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'purple_team', 'values': ['no'], 'good': 'yes', 'fix': 'Validate hunt coverage with purple-team exercises.'}, {'id': 'asset-context', 'title': 'Hunters lack asset criticality context', 'severity': 'low', 'category': 'telemetry', 'kind': 'eq', 'key': 'asset_context', 'values': ['no'], 'good': 'yes', 'fix': 'Join asset criticality/owner data to hunt results.'}, {'id': 'identity-context', 'title': 'Hunters lack identity context', 'severity': 'low', 'category': 'telemetry', 'kind': 'eq', 'key': 'identity_context', 'values': ['no'], 'good': 'yes', 'fix': 'Join HR/IdP context (role, leaver status) to hunts.'}, {'id': 'metrics', 'title': 'No hunt metrics reported', 'severity': 'low', 'category': 'metrics', 'kind': 'eq', 'key': 'hunt_metrics', 'values': ['no'], 'good': 'yes', 'fix': 'Report hunts run, findings, detections created, coverage.'}, {'id': 'coverage-map', 'title': 'No ATT&CK coverage map maintained', 'severity': 'medium', 'category': 'metrics', 'kind': 'eq', 'key': 'coverage_map', 'values': ['no'], 'good': 'yes', 'fix': 'Maintain a coverage heatmap and close top gaps.'}, {'id': 'skills-plan', 'title': 'No hunter skills / training plan', 'severity': 'low', 'category': 'governance', 'kind': 'eq', 'key': 'skills_plan', 'values': ['no'], 'good': 'yes', 'fix': 'Fund training (SANS FOR508-style) and lab time.'}, {'id': 'lab', 'title': 'No lab to reproduce attacker techniques', 'severity': 'medium', 'category': 'tooling', 'kind': 'eq', 'key': 'hunt_lab', 'values': ['no'], 'good': 'yes', 'fix': 'Keep a small lab to reproduce techniques safely.'}, {'id': 'automation', 'title': 'Repetitive hunt steps not automated', 'severity': 'low', 'category': 'tooling', 'kind': 'eq', 'key': 'hunt_automation', 'values': ['no'], 'good': 'yes', 'fix': 'Automate data pulls and enrichment.'}, {'id': 'threat-models', 'title': 'Hunts not driven by threat models', 'severity': 'medium', 'category': 'hypotheses', 'kind': 'eq', 'key': 'threat_model_driven', 'values': ['no'], 'good': 'yes', 'fix': 'Prioritise hunts by your real threat model.'}, {'id': 'supply-chain-hunts', 'title': 'No hunts for supply-chain / SaaS abuse', 'severity': 'medium', 'category': 'hypotheses', 'kind': 'eq', 'key': 'saas_hunts', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt OAuth grants, SaaS admin changes and CI abuse.'}, {'id': 'insider-hunts', 'title': 'No insider-risk hunts', 'severity': 'medium', 'category': 'hypotheses', 'kind': 'eq', 'key': 'insider_hunts', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt bulk downloads and dormant-account use with HR agreement.'}, {'id': 'ransomware-precursors', 'title': 'No ransomware-precursor hunts', 'severity': 'high', 'category': 'hypotheses', 'kind': 'eq', 'key': 'ransomware_precursor_hunts', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt for discovery, shadow-copy deletion and staging.'}, {'id': 'cloud-iam-hunts', 'title': 'No cloud IAM abuse hunts', 'severity': 'high', 'category': 'hypotheses', 'kind': 'eq', 'key': 'cloud_iam_hunts', 'values': ['no'], 'good': 'yes', 'fix': 'Hunt privilege escalation and unusual cloud API use.'}, {'id': 'review-board', 'title': 'Hunt results not reviewed with leadership', 'severity': 'low', 'category': 'metrics', 'kind': 'eq', 'key': 'leadership_review', 'values': ['no'], 'good': 'yes', 'fix': 'Review hunt outcomes monthly with security leadership.'}, {'id': 'gap-closure', 'title': 'Telemetry gaps found by hunts not tracked to closure', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'gap_tracking', 'values': ['no'], 'good': 'yes', 'fix': 'Track logging gaps as tickets with owners and dates.'}, {'id': 'hunts-per-quarter-low', 'title': 'Fewer than 4 hunts per quarter', 'severity': 'medium', 'category': 'metrics', 'kind': 'lt', 'key': 'hunts_per_quarter', 'values': ['4'], 'good': '12', 'fix': 'Aim for at least monthly hunts.'}, {'id': 'detection-conversion-rate-low', 'title': 'Under half of hunt findings become detections', 'severity': 'medium', 'category': 'detection', 'kind': 'lt', 'key': 'detection_conversion_percent', 'values': ['50'], 'good': '80', 'fix': 'Convert most successful hunts into detections.'}, {'id': 'edr-coverage-low', 'title': 'EDR coverage under 95%', 'severity': 'high', 'category': 'telemetry', 'kind': 'lt', 'key': 'edr_coverage_percent', 'values': ['95'], 'good': '99', 'fix': 'Close EDR coverage gaps, especially servers.'}, {'id': 'retention-days-low', 'title': 'Hot log retention under 90 days', 'severity': 'medium', 'category': 'telemetry', 'kind': 'lt', 'key': 'hot_retention_days', 'values': ['90'], 'good': '180', 'fix': 'Keep 90+ days searchable.'}, {'id': 'mean-hunt-days-high', 'title': 'Average hunt takes over 30 days', 'severity': 'low', 'category': 'metrics', 'kind': 'gt', 'key': 'mean_hunt_days', 'values': ['30'], 'good': '10', 'fix': 'Time-box hunts; long hunts usually mean data problems.'}]

def norm_key(k):
    return re.sub(r"[^a-z0-9.]","",k.strip().lower().replace("_","-").replace("-","_")) if False else k.strip().lower().replace("-","_")
# canonical: lower-case, '-' -> '_', keep dots for dotted keys
def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|presharedkey|secret|cookie|token)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    """Return dict canon_key -> list of raw values (strings)."""
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}
