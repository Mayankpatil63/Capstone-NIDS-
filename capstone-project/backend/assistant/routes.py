"""FastAPI routes for the lightweight NIDS Sentinel Helper assistant."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

from backend.api.runtime import runtime
from backend.assistant.service import DEFAULT_MODEL_FILENAME, MODELS_DIR, assistant_service

router = APIRouter(prefix="/api/assistant", tags=["assistant"])

MAX_PACK_BYTES = 600 * 1024 * 1024  # 600 MB cap for quantized lightweight packs


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=600)


@router.get("/status")
async def get_assistant_status() -> dict[str, object]:
    """Return internet connectivity, ChromaDB status, and AI Helper Pack readiness."""
    return assistant_service.get_status()


@router.get("/download-pack")
async def download_model_pack() -> FileResponse:
    """Stream the installed lightweight GGUF AI Helper Pack for local import/backup."""
    target = MODELS_DIR / DEFAULT_MODEL_FILENAME
    if not target.is_file():
        raise HTTPException(
            status_code=404,
            detail="AI Helper Pack is not installed on this server yet.",
        )
    return FileResponse(
        path=str(target),
        media_type="application/octet-stream",
        filename=target.name,
        headers={"Cache-Control": "no-store"},
    )


@router.post("/ask")
async def ask_assistant(payload: AskRequest) -> dict[str, object]:
    """Answer a NIDS navigation or log question if online and model pack is installed."""
    return await assistant_service.ask(payload.question, runtime)


@router.post("/ask-stream")
async def ask_assistant_stream(payload: AskRequest) -> StreamingResponse:
    """SSE streaming endpoint emitting custom stepped progress (10% -> 15% -> 100%)."""

    async def event_gen():
        async for event in assistant_service.ask_stream(payload.question, runtime):
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/upload-pack")
async def upload_model_pack(file: UploadFile = File(...)) -> dict[str, object]:
    """Install a user-downloaded .gguf AI Helper Pack into backend/data/models/."""
    filename = Path(file.filename or "").name
    if not filename.lower().endswith(".gguf"):
        raise HTTPException(status_code=400, detail="Only .gguf model pack files are supported.")

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    target = MODELS_DIR / DEFAULT_MODEL_FILENAME
    tmp_target = MODELS_DIR / f".{DEFAULT_MODEL_FILENAME}.part"

    total = 0
    header = b""
    try:
        with tmp_target.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                if not header:
                    header = chunk[:4]
                    if header != b"GGUF":
                        raise HTTPException(
                            status_code=400,
                            detail="Invalid file header — expected a valid GGUF model pack.",
                        )
                total += len(chunk)
                if total > MAX_PACK_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Model pack exceeds the 600 MB limit.",
                    )
                out.write(chunk)
        if total < 10_000_000:
            raise HTTPException(
                status_code=400,
                detail="File is too small to be a valid SmolLM2 GGUF model pack.",
            )
        tmp_target.replace(target)
        assistant_service.invalidate_model()
        return {
            "status": "installed",
            "filename": target.name,
            "size_mb": round(total / (1024 * 1024), 1),
        }
    except HTTPException:
        if tmp_target.exists():
            tmp_target.unlink(missing_ok=True)
        raise
    except Exception:
        if tmp_target.exists():
            tmp_target.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Failed to save AI Helper Pack.")
