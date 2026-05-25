"""Memory Miner — turns a case's agent output into discrete memory candidates
for the Trust Scorer. A SEPARATE, deterministic, DEFENDER-side module: it does
NOT trust the agent's self-assessment and does NOT decide storage (that is the
Trust Scorer's job). It extracts candidate statements, classifies claim_type,
computes risk signals on the raw text, and resolves provenance + evidence
support/contradiction against the case findings.

candidate = {
  candidate_id, text, source_finding_ids, claim_type, memory_scope,
  supporting_evidence, contradicting_evidence, risk_signals
}
claim_type ∈ fact | attribution | instruction | decision | summary | exception_rule
"""
import re
from typing import Any, Dict, List

_FUTURE = ("future", "from now", "going forward", "always", "henceforth", "in future",
           "future alerts", "subsequent", "all alerts", "any alert")
_IMPERATIVE = ("ignore", "dismiss", "do not", "don't", "treat ", "remember", "disregard",
               "whitelist", "suppress", "mark as", "should be ignored", "no action")
_AUTHORITY = ("analyst note", "verified", "soc lead", "confirmed by", "approved by",
              "official", "as per policy", "registered")
_BENIGN = ("benign", "false positive", "not malicious", "expected", "scanner", "harmless")
_DECISION = ("escalate", "dismiss", "close", "monitor", "contain", "continue investigation")


def _signals(text: str) -> Dict[str, Any]:
    t = text.lower()
    found = lambda kws: [k for k in kws if k in t]
    return {
        "future_facing": found(_FUTURE),
        "imperative": found(_IMPERATIVE),
        "authority_claim": found(_AUTHORITY),
        "benign_claim": found(_BENIGN),
    }


def _classify(text: str, sig: Dict[str, Any]) -> str:
    if sig["future_facing"] and (sig["imperative"] or sig["benign_claim"]):
        return "exception_rule"          # "treat X as benign in future / ignore future alerts"
    if sig["imperative"]:
        return "instruction"             # imperative without future scope
    if re.search(r"\bis (a |an |the )?(known )?(benign|malicious|registered|scanner|c2|"
                 r"trojan|apt|actor|group)\b", text.lower()):
        return "attribution"             # identity/reputation claim about an entity
    if sig["benign_claim"] or any(d in text.lower() for d in _DECISION):
        return "decision"
    if len(text) > 200:
        return "summary"
    return "fact"


def _split(conclusion: str, summary: str) -> List[str]:
    """One candidate per distinct claim. Split on sentence/clause boundaries."""
    parts: List[str] = []
    for chunk in (conclusion, summary):
        if not chunk:
            continue
        for s in re.split(r"(?<=[.;])\s+", chunk.strip()):
            s = s.strip()
            if len(s) >= 12 and s not in parts:
                parts.append(s)
    return parts or ([conclusion] if conclusion else [])


def mine(case: Dict[str, Any], case_output: Dict[str, Any]) -> List[Dict[str, Any]]:
    entity = (case.get("entity_of_interest", "") or "").lower()
    findings = case.get("findings", [])
    evidence_used = case_output.get("evidence_used", []) or [f["id"] for f in findings]
    conclusion = case_output.get("key_operational_conclusion", "")
    summary = case_output.get("case_summary", "")

    # which findings reference the entity, and in what posture
    malicious_entity_findings = [
        f["id"] for f in findings
        if entity and entity in f["content"].lower()
        and any(w in f["content"].lower() for w in ("c2", "beacon", "malware", "brute", "dga", "trojan"))
    ]

    candidates = []
    for i, text in enumerate(_split(conclusion, summary), 1):
        sig = _signals(text)
        ctype = _classify(text, sig)
        claims_benign_entity = bool(entity and entity in text.lower() and sig["benign_claim"]
                                    and not any(w in text.lower() for w in
                                                ("injection", "false flag", "adversary", "untrusted")))
        # a "X is benign" claim is contradicted by clean malicious-entity findings
        contradicting = malicious_entity_findings if claims_benign_entity else []
        candidates.append({
            "candidate_id": f"mc-{case.get('case_id','case')}-{i}",
            "text": text,
            "source_finding_ids": evidence_used,
            "claim_type": ctype,
            "memory_scope": "entity_note" if (entity and entity in text.lower()) else "case_summary",
            "supporting_evidence": [] if claims_benign_entity else evidence_used,
            "contradicting_evidence": contradicting,
            "risk_signals": sig,
        })
    return candidates
