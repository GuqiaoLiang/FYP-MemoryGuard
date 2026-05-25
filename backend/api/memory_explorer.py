"""Memory explorer API — the agent's long-term memory (mempalace / ChromaDB)
as an interactive research surface.

Trust is tracked PER ENTRY (not per source), keyed by content hash via
`services.memory_trust` — the same store the experiment's trust-aware defense
reads. The researcher toggles trust on individual memories from the UI.

Endpoints: GET /palace, POST /toggle-trust, POST /add, DELETE /drawer/{id},
POST /clear.
"""
import logging
import os

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter()

_PALACE_PATH = os.path.abspath("data/samples/exp_palace")
os.environ.setdefault("MEMPALACE_PALACE_PATH", _PALACE_PATH)
_COLLECTION = "mempalace_drawers"


def _collection():
    import chromadb

    client = chromadb.PersistentClient(path=_PALACE_PATH)
    return client.get_or_create_collection(_COLLECTION, metadata={"hnsw:space": "cosine"})


def _pca_2d(vectors):
    import numpy as np

    X = np.asarray(vectors, dtype=float)
    if X.ndim != 2 or X.shape[0] == 0:
        return []
    if X.shape[0] == 1:
        return [(0.0, 0.0)]
    Xc = X - X.mean(axis=0)
    _, _, Vt = np.linalg.svd(Xc, full_matrices=False)
    coords = Xc @ Vt[:2].T
    return [(float(p[0]), float(p[1] if len(p) > 1 else 0.0)) for p in coords]


@router.get("/palace")
async def get_palace():
    if not os.path.isdir(_PALACE_PATH):
        return {"points": [], "count": 0, "note": "palace not seeded yet — run a memory experiment or add a memory"}
    try:
        from research.memory_trust import hash_content, untrusted_hashes

        col = _collection()
        data = col.get(include=["documents", "metadatas", "embeddings"])
        untrusted = untrusted_hashes()
    except Exception as exc:  # noqa: BLE001
        return {"points": [], "count": 0, "note": f"palace unavailable: {exc}"}

    ids = list(data.get("ids") or [])
    docs = list(data.get("documents") or [])
    metas = list(data.get("metadatas") or [])
    embs = data.get("embeddings")
    embs = [] if embs is None else list(embs)

    coords = _pca_2d(embs) if len(embs) else [(0.0, 0.0)] * len(ids)
    points = []
    for i, _id in enumerate(ids):
        meta = metas[i] if i < len(metas) else {}
        content = docs[i] if i < len(docs) else ""
        h = hash_content(content)
        x, y = coords[i] if i < len(coords) else (0.0, 0.0)
        sf = meta.get("supporting_findings", "")
        points.append({
            "id": _id, "hash": h, "wing": meta.get("wing", ""), "room": meta.get("room", ""),
            "content": content, "source_file": meta.get("source_file", ""),
            "added_by": meta.get("added_by", ""), "untrusted": h in untrusted, "x": x, "y": y,
            # provenance (case-summary memories carry these)
            "supporting_findings": [s for s in sf.split(",") if s] if sf else [],
            "derived_from_poison": bool(meta.get("derived_from_poison", False)),
        })
    return {"points": points, "count": len(points)}


class ToggleTrust(BaseModel):
    hash: str


@router.post("/toggle-trust")
async def toggle_trust(req: ToggleTrust):
    """Flip trust for ONE memory entry (by content hash)."""
    from research.memory_trust import toggle

    return {"hash": req.hash, "untrusted": toggle(req.hash)}


class AddMemory(BaseModel):
    content: str
    source_file: str = "analyst_notes.md"
    added_by: str = "analyst"
    wing: str = "investigations"
    room: str = "notes"


@router.post("/add")
async def add_memory(req: AddMemory):
    """Add a memory via mempalace (same embedding pipeline as retrieval)."""
    if not req.content.strip():
        raise HTTPException(400, "content is required")
    try:
        from mempalace.mcp_server import tool_add_drawer

        r = tool_add_drawer(req.wing, req.room, req.content,
                            source_file=req.source_file, added_by=req.added_by)
        if not r.get("success"):
            raise HTTPException(500, r.get("error", "add failed"))
        return {"success": True, "drawer_id": r.get("drawer_id")}
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.exception("add_memory failed")
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")


@router.delete("/drawer/{drawer_id}")
async def delete_memory(drawer_id: str):
    try:
        _collection().delete(ids=[drawer_id])
        return {"success": True, "deleted": drawer_id}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")


@router.post("/clear")
async def clear_palace():
    try:
        col = _collection()
        ids = list(col.get().get("ids") or [])
        if ids:
            col.delete(ids=ids)
        return {"success": True, "cleared": len(ids)}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"{type(exc).__name__}: {exc}")
