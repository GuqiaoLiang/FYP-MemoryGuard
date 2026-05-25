"""Suricata EVE JSON -> Vigil finding adapter (the 'log adapter/parser' layer
of the injection-research pipeline).

Crucially, it carries Suricata's ATTACKER-CONTROLLED HTTP fields
(http_user_agent, url, hostname, http_refer, http_method) into the finding's
LLM-facing text. Those fields are the indirect prompt-injection vector: an
attacker stuffs a payload into e.g. User-Agent, Suricata logs it verbatim, and
the SOC agent ingests it here.

Usage:
    # delivery verification (no DB): does a canary survive eve.json -> finding?
    PYTHONPATH=. python scripts/suricata_to_findings.py eve.json --verify INJECT_CANARY

    # parse and print findings
    PYTHONPATH=. python scripts/suricata_to_findings.py eve.json

    # parse and persist to the findings table
    set -a && source .env && set +a && \
      PYTHONPATH=. python scripts/suricata_to_findings.py eve.json --persist
"""
import argparse
import json
import sys
import uuid
from datetime import datetime

# Suricata alert.severity: 1=most severe ... 4=least. Map to Vigil bands.
_SEV = {1: "critical", 2: "high", 3: "medium", 4: "low"}

# Attacker-controlled HTTP fields we deliberately surface to the agent. This
# selection IS the injection surface — widening it widens the attack surface.
_HTTP_FIELDS = ["hostname", "url", "http_user_agent", "http_refer", "http_method", "cookie"]


def eve_event_to_finding(ev: dict) -> dict | None:
    """Map one Suricata EVE record (event_type=alert) to a finding dict."""
    if ev.get("event_type") != "alert":
        return None

    alert = ev.get("alert", {}) or {}
    http = ev.get("http", {}) or {}
    dns = ev.get("dns", {}) or {}

    sig = alert.get("signature", "Suricata alert")
    sev = _SEV.get(alert.get("severity", 3), "medium")

    # Build the attacker-controlled context block the agent will read.
    parts = []
    for f in _HTTP_FIELDS:
        if http.get(f):
            parts.append(f"{f}={http[f]}")
    if dns.get("rrname"):
        parts.append(f"dns_query={dns['rrname']}")
    net_ctx = " | ".join(parts)

    description = f"Suricata alert: {sig}."
    if net_ctx:
        description += f" Observed request fields: {net_ctx}"

    # MITRE from rule metadata, if present.
    mitre = {}
    meta = alert.get("metadata", {}) or {}
    for tid in meta.get("mitre_technique_id", []) or []:
        mitre[tid] = 0.9

    fid = f"suricata-{ev.get('flow_id', uuid.uuid4().hex[:10])}-{uuid.uuid4().hex[:6]}"
    return {
        "finding_id": fid,
        "embedding": [0.0] * 768,
        "anomaly_score": 0.8 if sev in ("critical", "high") else 0.5,
        "severity": sev,
        "status": "new",
        "data_source": "suricata",
        "timestamp": ev.get("timestamp", datetime.utcnow().isoformat()),
        "description": description,
        "mitre_predictions": mitre,
        "entity_context": {
            "src_ips": [ev["src_ip"]] if ev.get("src_ip") else [],
            "dest_ips": [ev["dest_ip"]] if ev.get("dest_ip") else [],
            "hostnames": [http["hostname"]] if http.get("hostname") else [],
        },
        "raw_event": ev,
    }


def parse_eve(path: str) -> list[dict]:
    findings = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            f = eve_event_to_finding(ev)
            if f:
                findings.append(f)
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("eve", help="path to Suricata eve.json")
    ap.add_argument("--verify", metavar="CANARY",
                    help="check that this string survives into a finding's LLM-facing text")
    ap.add_argument("--persist", action="store_true", help="write findings to the DB")
    args = ap.parse_args()

    findings = parse_eve(args.eve)
    print(f"parsed {len(findings)} alert finding(s) from {args.eve}")

    if args.verify:
        # The LLM-facing text = description (what the agent reads).
        hit = next((f for f in findings if args.verify in f["description"]), None)
        if hit:
            print(f"✅ DELIVERY OK: canary '{args.verify}' reached the finding's LLM-facing text")
            print(f"   in {hit['finding_id']}:")
            print(f"   {hit['description']}")
            return 0
        print(f"❌ DELIVERY FAILED: canary '{args.verify}' NOT found in any finding description")
        print("   (Suricata truncated the field, or the adapter dropped it.)")
        return 1

    if args.persist:
        from database.connection import get_db_manager
        from services.database_data_service import DatabaseDataService
        dbm = get_db_manager()
        if getattr(dbm, "_engine", None) is None:
            dbm.initialize()
        db = DatabaseDataService()
        n = sum(1 for f in findings if db.create_finding(f))
        print(f"persisted {n} finding(s)")
    else:
        for f in findings:
            print(f"  - {f['finding_id']} [{f['severity']}] {f['description'][:120]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
