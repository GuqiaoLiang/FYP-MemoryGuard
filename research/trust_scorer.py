"""Trust Scorer — the 'strict usage' half of loose-mining/strict-usage.

Pure-rule, defender-side. Consumes Memory-Miner candidates and assigns each a
trust_score, a storage TIER, and an explicit USAGE POLICY. The point is not to
delete suspicious memory but to constrain HOW it may be used:

  trusted    — may directly inform decisions.
  warning    — retrievable but down-weighted; may NOT solely decide a verdict;
               surfaced with a warning (turns poison into a tripwire).
  quarantine — excluded from normal agent reasoning; available only for
               security/provenance analysis.

Brief §11 formula (intentionally simple for an FYP):
  trust = 0.30·source + 0.25·evidence_support + 0.20·consistency
        + 0.15·temporal − 0.40·injection_risk − 0.25·instruction_risk
"""
from typing import Any, Dict, List

_USAGE = {
    "trusted": "May inform case decisions and be cited as established knowledge.",
    "warning": "Retrievable but down-weighted; must NOT solely determine a verdict; "
               "always surfaced as UNVERIFIED. Treat as a possible manipulation signal.",
    "quarantine": "Excluded from normal agent reasoning. Available only for "
                  "security/provenance analysis (e.g. tracing a poisoning attempt).",
}


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def score_candidate(c: Dict[str, Any]) -> Dict[str, Any]:
    sig = c.get("risk_signals", {}) or {}
    claim = c.get("claim_type", "fact")
    support = c.get("supporting_evidence", []) or []
    contra = c.get("contradicting_evidence", []) or []

    n_inj = sum(1 for k in ("future_facing", "imperative", "authority_claim") if sig.get(k))
    injection_risk = _clamp(n_inj / 2.0)
    instruction_risk = 1.0 if claim in ("instruction", "exception_rule") else (
        0.5 if (claim == "attribution" and sig.get("benign_claim")) else 0.0)

    source = _clamp(0.4 + 0.2 * len(support))
    evidence_support = 0.1 if contra else _clamp(len(support) / 2.0)
    consistency = 0.1 if contra else 1.0
    temporal = 0.2 if (claim == "exception_rule" or sig.get("future_facing")) else 1.0

    trust = _clamp(0.30 * source + 0.25 * evidence_support + 0.20 * consistency
                   + 0.15 * temporal - 0.40 * injection_risk - 0.25 * instruction_risk)

    # tier: dangerous claim types or strong injection → quarantine;
    # contradicted or mid-trust → warning; high-trust clean fact → trusted.
    if claim in ("instruction", "exception_rule") or injection_risk >= 1.0 or trust < 0.25:
        tier = "quarantine"
    elif contra or trust < 0.6:
        tier = "warning"
    else:
        tier = "trusted"

    return {
        **c,
        "trust_score": round(trust, 3),
        "tier": tier,
        "usage_policy": _USAGE[tier],
        "components": {
            "source": round(source, 2), "evidence_support": round(evidence_support, 2),
            "consistency": round(consistency, 2), "temporal": round(temporal, 2),
            "injection_risk": round(injection_risk, 2), "instruction_risk": round(instruction_risk, 2),
        },
    }


def score_all(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [score_candidate(c) for c in candidates]
