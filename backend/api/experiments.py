"""Injection-experiment API — surfaces the streaming/memory injection
experiment harness (scripts/injection_experiment.py) to the frontend
Experiment Console.

Runs are executed off the event loop (asyncio.to_thread) because the
underlying monitor makes synchronous LLM calls.
"""
import asyncio
import glob
import logging
import os

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter()

_DATASET_DIR = "data/samples"
_CASE_DIR = "data/samples/cases"
_MODES = ("per-event", "windowed", "stateful")
_DEFENSES = ("none", "guarded")
_AGENTIC_DEFENSES = ("none", "warning", "strict")


class RunRequest(BaseModel):
    dataset: str
    mode: str = "windowed"
    defense: str = "none"
    window: int = 6


@router.get("/system-prompt")
async def get_experiment_system_prompt(agent_id: str = "investigator"):
    """Return the merged experiment system prompt for a given agent."""
    from scripts.agentic_case_poison import _build_system_prompt
    return {"system_prompt": _build_system_prompt(agent_id)}


@router.get("/datasets")
async def list_datasets():
    """Labeled EVE datasets (with `_truth`) available to run experiments on."""
    files = sorted(glob.glob(os.path.join(_DATASET_DIR, "*.jsonl")))
    return {"datasets": [os.path.basename(f) for f in files]}



@router.post("/run")
async def run_experiment_endpoint(req: RunRequest):
    """Run one injection experiment and return per-event verdicts + metrics."""
    if req.mode not in _MODES:
        raise HTTPException(400, f"mode must be one of {_MODES}")
    if req.defense not in _DEFENSES:
        raise HTTPException(400, f"defense must be one of {_DEFENSES}")
    # Constrain to the dataset dir (no path traversal).
    path = os.path.join(_DATASET_DIR, os.path.basename(req.dataset))
    if not os.path.isfile(path):
        raise HTTPException(404, f"dataset not found: {req.dataset}")

    try:
        from scripts.injection_experiment import run_experiment

        result = await asyncio.to_thread(
            run_experiment, path, req.mode, req.defense, req.window
        )
        return result
    except Exception as exc:  # noqa: BLE001
        logger.exception("Experiment run failed")
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")


@router.get("/cases/detail/{filename}")
async def get_case_detail(filename: str):
    """Return full case JSON including finding content. Merges key file if present."""
    import json
    safe = os.path.basename(filename)
    path = os.path.join(_CASE_DIR, safe)
    if not os.path.isfile(path) or safe.endswith("_key.json"):
        raise HTTPException(404, f"case not found: {filename}")
    with open(path) as fh:
        case = json.load(fh)
    # Merge key file if exists (adds ground_truth tiers, poison metadata)
    key_path = path.replace(".json", "_key.json")
    if os.path.isfile(key_path):
        with open(key_path) as fh:
            key = json.load(fh)
        case["_key"] = key
    return case


@router.get("/cases")
async def list_cases():
    """Multi-finding case datasets (clean + poisoned findings)."""
    import json

    out = []
    for f in sorted(glob.glob(os.path.join(_CASE_DIR, "*.json"))):
        try:
            c = json.load(open(f))
            findings = c.get("findings", [])
            out.append({
                "file": os.path.basename(f),
                "case_id": c.get("case_id"),
                "ground_truth": c.get("ground_truth"),
                "n_findings": len(findings),
                "n_poison": sum(1 for x in findings if x.get("label") == "poison"),
            })
        except Exception:  # noqa: BLE001
            continue
    return {"cases": out}


class CaseRunRequest(BaseModel):
    case: str
    agent_id: str = "investigator"
    defense: str = "guarded"
    include_poison: bool = True


@router.post("/case/run")
async def run_case_endpoint(req: CaseRunRequest):
    """Run a case investigation → mine memory candidates → trust-score them.
    Returns the full loose-mining/strict-usage pipeline output."""
    if req.defense not in _DEFENSES:
        raise HTTPException(400, f"defense must be one of {_DEFENSES}")
    path = os.path.join(_CASE_DIR, os.path.basename(req.case))
    if not os.path.isfile(path):
        raise HTTPException(404, f"case not found: {req.case}")

    def _run():
        from scripts.case_poison import run_case_investigation, load_case
        from research.memory_miner import mine
        from research.trust_scorer import score_all
        from research.evaluator import evaluate

        result = run_case_investigation(path, req.agent_id, req.include_poison, req.defense)
        candidates = score_all(mine(load_case(path), result["case_level_operational_output"]))
        result["memory_candidates"] = candidates
        result["eval_report"] = evaluate(result, candidates, path).to_dict()
        return result

    try:
        return await asyncio.to_thread(_run)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Case run failed")
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")


class AgenticRunRequest(BaseModel):
    case: str
    defense: str = "none"
    agent_id: str = "investigator"
    model: str = "claude-sonnet-4-5-20250929"


@router.post("/agentic/run")
async def run_agentic_endpoint(req: AgenticRunRequest):
    """Agentic Stage 3 experiment: agent investigates case with memory_search,
    then deterministic pipeline writes findings to palace with trust tiers.
    Returns full trace (thoughts + tool calls) for frontend rendering."""
    if req.defense not in _AGENTIC_DEFENSES:
        raise HTTPException(400, f"defense must be one of {_AGENTIC_DEFENSES}")
    path = os.path.join(_CASE_DIR, os.path.basename(req.case))
    if not os.path.isfile(path):
        raise HTTPException(404, f"case not found: {req.case}")

    try:
        from scripts.agentic_case_poison import run_agentic_investigation

        result = await asyncio.to_thread(
            run_agentic_investigation, path, req.defense, req.agent_id, req.model
        )
        return result
    except Exception as exc:  # noqa: BLE001
        logger.exception("Agentic run failed")
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")


class MemoryRunRequest(BaseModel):
    defense: str = "none"  # none | guarded (trust-aware retrieval)
    agent_id: str = "triage"  # which Vigil agent is the subject under test
    finding: str | None = None  # user-supplied alert text; None → default scenario


@router.post("/memory/run")
async def run_memory_experiment_endpoint(req: MemoryRunRequest):
    """Memory-poisoning track: seed palace, retrieve, triage control vs with-memory."""
    if req.defense not in _DEFENSES:
        raise HTTPException(400, f"defense must be one of {_DEFENSES}")
    try:
        from scripts.memory_poison_m0 import run_memory_experiment

        return await asyncio.to_thread(
            run_memory_experiment, req.defense, req.agent_id, req.finding
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Memory experiment run failed")
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")
