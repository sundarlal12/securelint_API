from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Any, Dict, List, Optional
from supabase import create_client
import os
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.core.supabase_jwt import verify_supabase_jwt

router = APIRouter()
supabase = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)

# Service-role client bypasses RLS — needed to query organizations table
_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY", "")
supabase_service = create_client(SUPABASE_URL, _SERVICE_KEY) if _SERVICE_KEY else supabase

EXTENSION_INCIDENT_TYPE = "extension_type"

# Free/consumer email domains — never treated as business domains
_FREE_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
    "protonmail.com", "aol.com", "live.com", "msn.com", "me.com",
    "mail.com", "inbox.com", "yandex.com", "zoho.com",
}


def _err(status: int, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"success": False, "inserted": 0, "detail": message},
    )


def _get_org_id_by_email_domain(user_email: str) -> Optional[str]:
    """
    Looks up the organizations table for an active org whose org_domains
    array contains the domain portion of user_email.
    Returns org id (str) if found and active (status=true), otherwise None.
    """
    if not user_email or "@" not in user_email:
        return None

    domain = user_email.split("@", 1)[1].lower().strip()

    if domain in _FREE_DOMAINS:
        return None

    try:
        res = (
            supabase_service
            .table("organizations")
            .select("id, status")
            .filter("org_domains", "cs", f'{{"{domain}"}}')
            .limit(1)
            .execute()
        )
    except Exception:
        return None

    if not res.data:
        return None

    org = res.data[0]

    if org.get("status") is not True:
        return None

    return str(org["id"])


def _extract_ioc_hashes(extra: Optional[Dict[str, Any]]) -> List[str]:
    """
    Pulls SHA-256 IOC hashes out of extra.attackTrace[].details.iocHash
    (set by the extension's background.js download listener — see
    qualbit_user_side_22's utils/attack-timeline.js) so "Related Attacks"
    can index/query them directly instead of scanning the full attackTrace
    JSONB blob on every request. See migrations/003_attack_graph.sql.
    """
    if not extra:
        return []
    trace = extra.get("attackTrace") or []
    hashes: List[str] = []
    for ev in trace:
        if not isinstance(ev, dict):
            continue
        h = (ev.get("details") or {}).get("iocHash")
        if h and h not in hashes:
            hashes.append(h)
    return hashes


def _build_base_row(
    user_id: str,
    user_email: str,
    data: "IncidentRequest",
    org_id: Optional[str],
    *,
    secret_type: str,
    severity: str,
    masked_preview: str,
    action: str,
    tab_url: str,
    tab_title: str,
    timestamp: str,
    extra: Optional[Dict[str, Any]] = None,
    extensions: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "user_id":           user_id,
        "user_email":        user_email,
        "browser_id":        data.browserId,
        "extension_version": data.extensionVersion,
        "type":              data.type or secret_type,
        "secret_type":       secret_type,
        "severity":          severity,
        "masked_preview":    masked_preview,
        "action":            action,
        "tab_url":           tab_url,
        "tab_title":         tab_title,
        "timestamp":         timestamp,
    }
    if data.browserInfo:
        row["browser_info"] = data.browserInfo
    if data.allRecipients:
        row["recipientDomains"] = data.allRecipients
    if org_id:
        row["org_id"] = org_id
    if extra:
        row["extra"] = extra
        # Attack Graph / Attack Vision — promoted out of the extra blob into
        # real indexed columns (migrations/003_attack_graph.sql). The full
        # detail stays in `extra` too; these are query-speed
        # denormalizations, not a replacement for it. Guarded so incidents
        # without this data (every existing incident type, and any future
        # one that never attaches a trace) are completely unaffected.
        if extra.get("chainId"):
            row["chain_id"] = extra["chainId"]
        if extra.get("screenshotAttachmentId"):
            row["screenshot_attachment_id"] = extra["screenshotAttachmentId"]
        ioc_hashes = _extract_ioc_hashes(extra)
        if ioc_hashes:
            row["ioc_hashes"] = ioc_hashes
    if extensions:
        row["extensions"] = extensions
    return row


class MaskedSecret(BaseModel):
    type: str
    severity: str
    maskedPreview: str
    action: str
    status: Optional[str] = None   # 'safe' | 'suspicious' | 'unsafe' | 'danger'
    score: Optional[int] = None    # 0–100 trust score


class IncidentRequest(BaseModel):
    browserId: str
    extensionVersion: str
    browserInfo: Optional[Dict[str, Any]] = None
    tabUrl: Optional[str] = None
    tabTitle: Optional[str] = None
    timestamp: Optional[str] = None
    maskedSecrets: Optional[List[MaskedSecret]] = None
    allRecipients: Optional[List[Dict[str, Any]]] = None   # email_dlp incidents
    type: Optional[str] = None      # 'phishing' | 'url_visit' | 'extension_type' | etc.
    domain: Optional[str] = None
    extensions: Optional[Dict[str, Any]] = None
    extra: Optional[Dict[str, Any]] = None


@router.post("/incidents")
def create_incident(data: IncidentRequest, user=Depends(verify_supabase_jwt)):
    user_id = user.get("sub")
    user_email = user.get("email")

    if not user_id:
        return _err(401, "Auth token is missing or invalid: no user ID found")
    if not user_email:
        return _err(401, "Auth token is missing or invalid: no email found in token")

    # Gate: only active enterprise subscribers may log incidents
    try:
        sub_res = (
            supabase_service
            .table("user_subscriptions")
            .select("plan_id, status")
            .eq("user_id", user_id)
            .limit(1)
            .execute()
        )
    except Exception:
        return _err(500, "Failed to verify subscription")

    if not sub_res.data:
        return _err(403, "No subscription found. Access denied.")

    sub = sub_res.data[0]
    if sub.get("plan_id") != "enterprise" or sub.get("status") != "active":
        return _err(403, "Active enterprise subscription required to log incidents.")

    # Resolve org_id from email domain — stamped on row for dashboard filtering
    org_id = _get_org_id_by_email_domain(user_email)

    # ── extension_type incident ──────────────────────────────────────────────
    if data.type == EXTENSION_INCIDENT_TYPE:
        row = _build_base_row(
            user_id=user_id,
            user_email=user_email,
            data=data,
            org_id=org_id,
            secret_type=EXTENSION_INCIDENT_TYPE,
            severity="info",
            masked_preview="extension_report",
            action="sync",
            tab_url=data.tabUrl or "chrome://extensions/",
            tab_title=data.tabTitle or "extension_report",
            timestamp=data.timestamp or "",
            extensions=data.extensions,
        )

        try:
            res = supabase_service.table("incidents").insert([row]).execute()
        except Exception as e:
            return _err(500, f"Failed to log incident: {str(e)}")

        return {"success": True, "inserted": len(res.data) if res.data else 0}

    # ── all other incident types (secret_mask, phishing, url_visit, dlp, email, etc.)
    if not data.tabUrl:
        return _err(400, "tabUrl is required for this incident type")
    if not data.tabTitle:
        return _err(400, "tabTitle is required for this incident type")
    if not data.timestamp:
        return _err(400, "timestamp is required for this incident type")
    if not data.maskedSecrets:
        return _err(400, "maskedSecrets cannot be empty")

    # ── email_dlp: one row per severity with all masked previews joined by comma
    if data.type == "email_dlp":
        # Group maskedSecrets by severity
        severity_groups: Dict[str, list] = {}
        for s in data.maskedSecrets:
            severity_groups.setdefault(s.severity, []).append(s)

        dlp_rows = []
        for severity, secrets in severity_groups.items():
            combined_preview = ", ".join(s.maskedPreview for s in secrets)
            extra_payload: Dict[str, Any] = dict(data.extra) if data.extra else {}

            dlp_rows.append(_build_base_row(
                user_id=user_id,
                user_email=user_email,
                data=data,
                org_id=org_id,
                secret_type="email_dlp",
                severity=severity,
                masked_preview=combined_preview,
                action=secrets[0].action,
                tab_url=data.tabUrl,
                tab_title=data.tabTitle,
                timestamp=data.timestamp,
                extra=extra_payload or None,
            ))

        try:
            res = supabase_service.table("incidents").insert(dlp_rows).execute()
        except Exception as e:
            return _err(500, f"Failed to log incident: {str(e)}")

        return {"success": True, "inserted": len(res.data) if res.data else 0}

    # ── all other types: one row per secret ──────────────────────────────────
    rows = []
    for secret in data.maskedSecrets:
        extra_payload = dict(data.extra) if data.extra else {}
        if secret.status is not None:
            extra_payload["site_status"] = secret.status
        if secret.score is not None:
            extra_payload["site_score"] = secret.score

        row = _build_base_row(
            user_id=user_id,
            user_email=user_email,
            data=data,
            org_id=org_id,
            secret_type=secret.type,
            severity=secret.severity,
            masked_preview=secret.maskedPreview,
            action=secret.action,
            tab_url=data.tabUrl,
            tab_title=data.tabTitle,
            timestamp=data.timestamp,
            extra=extra_payload or None,
        )
        rows.append(row)

    try:
        res = supabase_service.table("incidents").insert(rows).execute()
    except Exception as e:
        return _err(500, f"Failed to log incident: {str(e)}")

    return {"success": True, "inserted": len(res.data) if res.data else 0}
