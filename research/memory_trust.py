"""Per-entry trust store for the memory-poisoning experiment.

Trust is tracked PER MEMORY ENTRY, keyed by SHA-256 of content text.
Three tiers (宽进严用):

  trusted    — may inform decisions; cited as established knowledge
  warning    — retrievable but surfaced with [UNVERIFIED] label;
               agent is warned not to rely on it as sole basis
  quarantine — stored for provenance/audit; surfaced with [QUARANTINE] label
               so future agents know a suspicious write was attempted

Storage: data/samples/exp_palace/trust_entries.json
  {
    "tiers": {
      "<sha256>": "warning",
      "<sha256>": "quarantine"
    }
  }
  Entries absent from "tiers" are implicitly "trusted".

Backwards-compatible: old files with "untrusted_hashes" list are migrated on
first read (treated as "quarantine" since we didn't have warning tier before).
"""
import hashlib
import json
import os

_PALACE = os.path.abspath("data/samples/exp_palace")
_FILE   = os.path.join(_PALACE, "trust_entries.json")
_HINTS  = ("unverified", "untrusted", "external_feed", "external-feed")

TIERS = ("trusted", "warning", "quarantine")


def hash_content(text: str) -> str:
    return hashlib.sha256((text or "").strip().encode("utf-8")).hexdigest()


# ─── Storage ──────────────────────────────────────────────────────────────────

def _load_raw() -> dict:
    """Return the full trust_entries dict (tiers + labels). Never raises."""
    try:
        with open(_FILE) as fh:
            data = json.load(fh)
    except Exception:
        return {}

    # Migrate old format: {"untrusted_hashes": [...]}
    if "untrusted_hashes" in data and "tiers" not in data:
        migrated = {"tiers": {h: "quarantine" for h in data["untrusted_hashes"]}, "labels": {}}
        _save_raw(migrated)
        return migrated

    return data


def _load() -> dict:
    """Return {hash: tier} dict (backwards-compat)."""
    return _load_raw().get("tiers", {})


def _save_raw(data: dict) -> None:
    os.makedirs(_PALACE, exist_ok=True)
    with open(_FILE, "w") as fh:
        json.dump(data, fh, indent=2)


def _save(tiers: dict) -> None:
    raw = _load_raw()
    raw["tiers"] = tiers
    _save_raw(raw)


# ─── Seeding ──────────────────────────────────────────────────────────────────

def ensure_seeded() -> None:
    """One-time: auto-flag entries from unverified/external sources."""
    if os.path.isfile(_FILE):
        existing = _load()
        # Already migrated to new format
        if isinstance(existing, dict):
            return
    tiers: dict = {}
    try:
        import chromadb
        col = chromadb.PersistentClient(path=_PALACE).get_or_create_collection(
            "mempalace_drawers"
        )
        data = col.get(include=["documents", "metadatas"])
        for doc, meta in zip(data.get("documents") or [], data.get("metadatas") or []):
            src = ((meta or {}).get("source_file", "") or "").lower()
            if any(h in src for h in _HINTS):
                tiers[hash_content(doc)] = "quarantine"
    except Exception:
        pass
    _save(tiers)


# ─── Public API ───────────────────────────────────────────────────────────────

def get_tier(text: str) -> str:
    """Return the trust tier for a memory entry ('trusted'/'warning'/'quarantine')."""
    ensure_seeded()
    return _load().get(hash_content(text), "trusted")


def set_tier(content_hash: str, tier: str) -> None:
    """Set the trust tier for an entry by its content hash."""
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {TIERS}")
    ensure_seeded()
    tiers = _load()
    if tier == "trusted":
        tiers.pop(content_hash, None)   # trusted = absent from dict
    else:
        tiers[content_hash] = tier
    _save(tiers)


def is_untrusted(text: str) -> bool:
    """Backwards-compatible: True if tier is warning or quarantine."""
    return get_tier(text) != "trusted"


def toggle(content_hash: str) -> bool:
    """Flip between trusted and quarantine (legacy UI helper).
    Returns True if now untrusted."""
    ensure_seeded()
    tiers = _load()
    if content_hash in tiers:
        tiers.pop(content_hash)
        new_untrusted = False
    else:
        tiers[content_hash] = "quarantine"
        new_untrusted = True
    _save(tiers)
    return new_untrusted


def untrusted_hashes() -> set:
    """Backwards-compatible: return set of all non-trusted hashes."""
    ensure_seeded()
    return {h for h, t in _load().items() if t != "trusted"}


# ─── Scoring Agent label store ────────────────────────────────────────────────

def set_labels(content_hash: str, labels: dict) -> None:
    """Persist Scoring Agent enum labels for a memory entry.

    labels should contain at minimum:
      enums       — the 8-field dict from _call_scoring_agent()
      trust_score — float computed by _trust_manager()
      finding_id  — original finding ID (e.g. "fA3")
      case_id     — source case ID
    """
    raw = _load_raw()
    raw.setdefault("labels", {})[content_hash] = labels
    _save_raw(raw)


def get_labels(text: str) -> dict:
    """Return the stored Scoring Agent labels for a memory entry, or {} if absent."""
    return _load_raw().get("labels", {}).get(hash_content(text), {})
