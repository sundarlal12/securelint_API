# Attack Vision screenshot evidence upload.
#
# Receives a staged screenshot from the extension's local outbox
# (qualbit_user_side_22: utils/attack-timeline.js stageScreenshot /
# background.js uploadAttackVisionScreenshot) and stores the actual JPEG
# bytes in Supabase Storage — never inline in Postgres. Returns an assetId
# the extension attaches to its incident row as screenshotAttachmentId
# (see app/routes/incidents.py's promotion of that field to
# screenshot_attachment_id).
#
# Requires migrations/003_attack_graph.sql to have been run first (the
# incident_screenshots table and the 'attack-vision' storage bucket).

import base64
import os
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from supabase import create_client

from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.core.supabase_jwt import verify_supabase_jwt

router = APIRouter()
supabase = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)

# Storage writes need the service-role key to bypass RLS on the private
# bucket — same requirement as every other admin-side write in this
# codebase (see incidents.py/admin.py's own _SERVICE_KEY pattern).
_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY", "")
supabase_service = create_client(SUPABASE_URL, _SERVICE_KEY) if _SERVICE_KEY else supabase

BUCKET = "attack-vision"
MAX_IMAGE_BYTES = 5 * 1024 * 1024


class ScreenshotRequest(BaseModel):
    captureId: str
    image: str  # data URL: "data:image/jpeg;base64,...."


def _err(status: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"success": False, "detail": message})


@router.post("/evidence/screenshot")
def upload_screenshot(data: ScreenshotRequest, user=Depends(verify_supabase_jwt)):
    if not _SERVICE_KEY:
        return _err(500, "Screenshot storage is not configured (SUPABASE_SERVICE_KEY missing)")

    raw = data.image
    if raw.startswith("data:"):
        try:
            raw = raw.split(",", 1)[1]
        except IndexError:
            return _err(400, "Malformed image data URL")

    try:
        image_bytes = base64.b64decode(raw)
    except Exception:
        return _err(400, "Could not decode image")

    if len(image_bytes) > MAX_IMAGE_BYTES:
        return _err(413, "Screenshot too large")

    # Namespaced by user id so one user's storage path can never collide
    # with — or be guessed to overwrite — another's.
    storage_path = f"{user.get('sub')}/{data.captureId}.jpg"

    try:
        supabase_service.storage.from_(BUCKET).upload(
            storage_path,
            image_bytes,
            {"content-type": "image/jpeg", "upsert": "true"},
        )
    except Exception as e:
        return _err(500, f"Upload failed: {str(e)}")

    try:
        supabase_service.table("incident_screenshots").upsert({
            "capture_id": data.captureId,
            "storage_path": storage_path,
            "content_type": "image/jpeg",
            "byte_size": len(image_bytes),
        }).execute()
    except Exception as e:
        return _err(500, f"Failed to record screenshot metadata: {str(e)}")

    return {"success": True, "assetId": data.captureId}
