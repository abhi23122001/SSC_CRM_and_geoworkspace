# -*- coding: utf-8 -*-
"""SHAH GROUP AI OS — Encrypted API Key & Social Token Vault + Signed Public Media URLs.

Provides:
  1. AES-256-GCM encrypted at-rest storage for owner API keys and social API tokens:
     - `gemini_api` (GEMINI_API_KEY for Gemini Native Images & Veo 3 Video)
     - `instagram` (Instagram Graph API token + IG Business Account ID)
     - `facebook` (Facebook Page Access Token + Page ID)
     - `youtube` (YouTube Data API OAuth Access Token + Channel ID)
     - `linkedin` (LinkedIn Marketing Access Token + Author/Org URN)
     - `twitter` (Twitter / X API v2 User Bearer Token + Account Handle)
  2. Live provider verification (`verify_provider_token`) against official HTTP endpoints.
  3. Zero plaintext token leakage to API responses or browser storage (masked suffixes only).
  4. HMAC-SHA256 time-signed public read-only media URLs (`/api/media/public/{id}`)
     so Meta/Instagram servers can fetch Cloud Run generated images & Veo 3 videos safely.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from ..config import get_base_url, project_root
from ..store import Store
from .oauth_service import (
    OAUTH_SPECS,
    _TOKEN_SECRET,
    ensure_oauth_schema,
    get_decrypted_token,
    is_real_token_value,
    now_kolkata_iso,
    revoke_account_tokens,
    store_account_tokens,
)

SUPPORTED_VAULT_PROVIDERS = {
    "gemini_api": {
        "label": "Gemini API & Veo 3",
        "env_keys": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "default_ident": "gemini-api-key",
        "account_label": "Gemini Project Key",
    },
    "instagram": {
        "label": "Instagram Business Token",
        "env_keys": ["INSTAGRAM_ACCESS_TOKEN", "META_USER_ACCESS_TOKEN"],
        "default_ident": "shahgroupofficial1",
        "account_label": "Instagram Business User ID / Handle",
    },
    "facebook": {
        "label": "Facebook Page Token",
        "env_keys": ["FACEBOOK_PAGE_ACCESS_TOKEN", "META_USER_ACCESS_TOKEN"],
        "default_ident": "61593669391620",
        "account_label": "Facebook Page ID",
    },
    "youtube": {
        "label": "YouTube Data API v3 Token",
        "env_keys": ["YOUTUBE_ACCESS_TOKEN", "YOUTUBE_OAUTH_TOKEN"],
        "default_ident": "@ShahGroupOfficial",
        "account_label": "YouTube Channel Handle / ID",
    },
    "linkedin": {
        "label": "LinkedIn Corporate Token",
        "env_keys": ["LINKEDIN_ACCESS_TOKEN"],
        "default_ident": "SHAH_GROUP_ORG",
        "account_label": "LinkedIn Author / Organization URN",
    },
    "twitter": {
        "label": "Twitter / X User Token",
        "env_keys": ["X_ACCESS_TOKEN", "TWITTER_ACCESS_TOKEN"],
        "default_ident": "@ShahGroupHQ",
        "account_label": "X Handle / User ID",
    },
}


def ensure_vault_schema(conn: sqlite3.Connection) -> None:
    """Create non-secret metadata table for verified API token providers."""
    ensure_oauth_schema(conn)
    conn.execute("""
    CREATE TABLE IF NOT EXISTS api_token_vault_meta (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        account_identifier TEXT NOT NULL DEFAULT '',
        verified INTEGER NOT NULL DEFAULT 0,
        verified_name TEXT DEFAULT '',
        verification_note TEXT DEFAULT '',
        extra_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(workspace_id, provider)
    )
    """)
    conn.commit()


def _normalize_provider(provider: str) -> str:
    p = (provider or "").strip().lower()
    aliases = {
        "gemini": "gemini_api",
        "gemini_image": "gemini_api",
        "veo": "gemini_api",
        "veo3": "gemini_api",
        "x": "twitter",
        "ig": "instagram",
        "fb": "facebook",
        "yt": "youtube",
        "li": "linkedin",
    }
    return aliases.get(p, p)


def _mask_secret(val: Optional[str]) -> str:
    if not val or not is_real_token_value(val):
        return ""
    if len(val) <= 8:
        return "****"
    return f"{val[:4]}...{val[-4:]}"


def _read_oauth_config_key(key: str) -> Optional[str]:
    cfg_path = os.path.join(project_root(), "data", "oauth_config.json")
    if not os.path.exists(cfg_path):
        return None
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        val = (raw.get(key) or "").strip()
        return val if is_real_token_value(val) else None
    except Exception:
        return None


def resolve_gemini_api_key(conn: Optional[sqlite3.Connection] = None, workspace_id: str = "SSC") -> Optional[str]:
    """Resolve GEMINI_API_KEY from environment, encrypted vault, or oauth_config.json."""
    for env_k in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        v = (os.getenv(env_k) or "").strip()
        if is_real_token_value(v):
            return v

    cfg_v = _read_oauth_config_key("GEMINI_API_KEY")
    if cfg_v:
        return cfg_v

    if conn is not None:
        ensure_vault_schema(conn)
        for ws in (workspace_id, "SSC", "ALL"):
            if not ws:
                continue
            tok = get_decrypted_token(conn, ws, "gemini_api")
            if is_real_token_value(tok):
                return tok
    return None


def resolve_provider_credential(
    conn: sqlite3.Connection,
    workspace_id: str,
    provider: str,
) -> Tuple[Optional[str], str]:
    """Return `(raw_token_or_none, account_identifier)` from encrypted vault or env."""
    prov = _normalize_provider(provider)
    ensure_vault_schema(conn)

    meta_row = conn.execute(
        "SELECT account_identifier FROM api_token_vault_meta WHERE workspace_id=? AND provider=?",
        (workspace_id, prov),
    ).fetchone()
    meta_ident = (meta_row["account_identifier"] if meta_row and hasattr(meta_row, "keys") else (meta_row[0] if meta_row else "")) or ""

    tok = get_decrypted_token(conn, workspace_id, prov, meta_ident or None)
    if not is_real_token_value(tok) and workspace_id != "SSC":
        tok = get_decrypted_token(conn, "SSC", prov)
    if is_real_token_value(tok):
        if not meta_ident:
            row = conn.execute(
                "SELECT account_identifier FROM oauth_tokens WHERE workspace_id=? AND provider=? ORDER BY id DESC LIMIT 1",
                (workspace_id, prov),
            ).fetchone()
            meta_ident = (row["account_identifier"] if row and hasattr(row, "keys") else (row[0] if row else "")) or ""
        return tok, meta_ident

    spec = SUPPORTED_VAULT_PROVIDERS.get(prov, {})
    for env_k in spec.get("env_keys", []):
        v = (os.getenv(env_k) or "").strip()
        if is_real_token_value(v):
            return v, meta_ident or spec.get("default_ident", "")

    return None, meta_ident


def verify_provider_token(provider: str, token: str, account_identifier: str = "") -> Dict[str, Any]:
    """Perform an authentic HTTP verification check against the provider's official API."""
    prov = _normalize_provider(provider)
    if not is_real_token_value(token):
        return {"ok": False, "verified": False, "error": "Invalid or placeholder token rejected."}

    try:
        if prov == "gemini_api":
            url = f"https://generativelanguage.googleapis.com/v1beta/models?pageSize=20&key={urllib.parse.quote(token)}"
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "").replace("models/", "") for m in data.get("models", [])]
            has_veo = any("veo" in m.lower() for m in models)
            has_img = any("image" in m.lower() for m in models)
            return {
                "ok": True,
                "verified": True,
                "verified_name": f"Gemini API ({len(models)} models accessible)",
                "models_sample": models[:12],
                "has_veo": has_veo,
                "has_image": has_img,
                "note": "Verified live with generativelanguage.googleapis.com",
            }

        if prov in ("instagram", "facebook"):
            target = (account_identifier or "me").strip()
            fields = "id,name,username" if prov == "instagram" else "id,name"
            url = f"https://graph.facebook.com/v19.0/{urllib.parse.quote(target)}?fields={fields}&access_token={urllib.parse.quote(token)}"
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ident = data.get("username") or data.get("name") or data.get("id") or target
            return {
                "ok": True,
                "verified": True,
                "verified_name": str(ident),
                "account_id": str(data.get("id") or target),
                "note": f"Verified via Meta Graph API v19.0 ({ident})",
            }

        if prov == "youtube":
            url = "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true"
            req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            items = data.get("items") or []
            ch_title = (items[0].get("snippet") or {}).get("title") if items else "YouTube Account"
            ch_id = items[0].get("id") if items else account_identifier
            return {
                "ok": True,
                "verified": True,
                "verified_name": ch_title,
                "account_id": ch_id,
                "note": f"Verified YouTube channel: {ch_title}",
            }

        if prov == "linkedin":
            req = urllib.request.Request(
                "https://api.linkedin.com/v2/userinfo",
                headers={"Authorization": f"Bearer {token}"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            name = data.get("name") or data.get("sub") or "LinkedIn Profile"
            return {
                "ok": True,
                "verified": True,
                "verified_name": name,
                "account_id": data.get("sub") or account_identifier,
                "note": f"Verified LinkedIn identity: {name}",
            }

        if prov == "twitter":
            req = urllib.request.Request(
                "https://api.twitter.com/2/users/me",
                headers={"Authorization": f"Bearer {token}"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ud = data.get("data") or {}
            uname = ud.get("username") or ud.get("name") or "X Account"
            return {
                "ok": True,
                "verified": True,
                "verified_name": f"@{uname.lstrip('@')}",
                "account_id": ud.get("id") or account_identifier,
                "note": f"Verified X account: @{uname.lstrip('@')}",
            }

        return {"ok": False, "verified": False, "error": f"Unsupported provider: {provider}"}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")[:300]
        return {"ok": False, "verified": False, "error": f"HTTP {e.code}: {err_body}"}
    except Exception as exc:
        return {"ok": False, "verified": False, "error": str(exc)}


def save_provider_token(
    store: Store,
    workspace_id: str,
    provider: str,
    token: str,
    account_identifier: str = "",
    extra: Optional[Dict[str, Any]] = None,
    verify: bool = False,
    actor_username: str = "owner",
) -> Dict[str, Any]:
    """Validate, optionally live-verify, and store an encrypted API key or social token."""
    prov = _normalize_provider(provider)
    if prov not in SUPPORTED_VAULT_PROVIDERS:
        return {"ok": False, "error": f"Unsupported token provider '{provider}'."}

    clean_tok = (token or "").strip()
    if not is_real_token_value(clean_tok):
        return {"ok": False, "error": "Placeholder or invalid token rejected. Supply a real credential."}

    ensure_vault_schema(store.conn)
    spec = SUPPORTED_VAULT_PROVIDERS[prov]
    ident = (account_identifier or "").strip() or spec["default_ident"]

    verification = {"verified": False, "verified_name": "", "note": "Saved encrypted token (live probe not run)"}
    if verify:
        verification = verify_provider_token(prov, clean_tok, ident)
        if not verification.get("ok"):
            return {
                "ok": False,
                "provider": prov,
                "verified": False,
                "error": verification.get("error") or "Live token verification failed.",
            }
        if verification.get("account_id"):
            ident = str(verification["account_id"])

    oauth_spec = OAUTH_SPECS.get(prov, {})
    scopes = oauth_spec.get("scopes", ["api_token"])
    lifetime_days = int(oauth_spec.get("token_lifetime_days", 180))
    store_account_tokens(
        store.conn,
        workspace_id,
        prov,
        ident,
        clean_tok,
        granted_scopes=scopes,
        expires_in_seconds=lifetime_days * 86400,
    )

    extra_payload = dict(extra or {})
    if prov == "gemini_api":
        os.environ["GEMINI_API_KEY"] = clean_tok

    now_ts = now_kolkata_iso()
    store.conn.execute("""
    INSERT INTO api_token_vault_meta (
        workspace_id, provider, account_identifier, verified,
        verified_name, verification_note, extra_json, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(workspace_id, provider) DO UPDATE SET
        account_identifier=excluded.account_identifier,
        verified=excluded.verified,
        verified_name=excluded.verified_name,
        verification_note=excluded.verification_note,
        extra_json=excluded.extra_json,
        updated_at=excluded.updated_at
    """, (
        workspace_id,
        prov,
        ident,
        1 if verification.get("verified") else 0,
        verification.get("verified_name", ""),
        verification.get("note", ""),
        json.dumps(extra_payload),
        now_ts,
    ))

    if prov in ("instagram", "facebook", "youtube", "linkedin", "twitter"):
        store.conn.execute(
            "UPDATE social_accounts SET connection_status='Connected', last_error=NULL, "
            "last_sync_at=?, authorized_user=? WHERE workspace_id=? AND platform=?",
            (now_ts, actor_username, workspace_id, prov),
        )
        # Also align any specific account_identifier row if created later
        if extra_payload.get("page_id") or extra_payload.get("ig_user_id") or ident:
            ext_id = str(extra_payload.get("ig_user_id") or extra_payload.get("page_id") or ident)
            store.conn.execute(
                "UPDATE social_accounts SET platform_account_id=? WHERE workspace_id=? AND platform=? AND (platform_account_id='' OR platform_account_id IS NULL)",
                (ext_id, workspace_id, prov),
            )

    store.conn.execute(
        "INSERT INTO integration_activity_logs (workspace_id, provider, action, status, details) VALUES (?,?,?,?,?)",
        (
            workspace_id,
            prov,
            "API Token Connected",
            "success",
            f"AES-256-GCM token stored for '{ident}'" + (" (live verified)" if verification.get("verified") else ""),
        ),
    )
    store.conn.commit()

    return {
        "ok": True,
        "provider": prov,
        "workspace_id": workspace_id,
        "account_identifier": ident,
        "masked_token": _mask_secret(clean_tok),
        "verified": bool(verification.get("verified")),
        "verified_name": verification.get("verified_name", ""),
        "note": verification.get("note", ""),
    }


def revoke_provider_token(store: Store, workspace_id: str, provider: str) -> Dict[str, Any]:
    """Revoke encrypted token from vault and mark linked social channels disconnected."""
    prov = _normalize_provider(provider)
    ensure_vault_schema(store.conn)
    meta = store.fetchone(
        "SELECT account_identifier FROM api_token_vault_meta WHERE workspace_id=? AND provider=?",
        (workspace_id, prov),
    )
    if meta and meta.get("account_identifier"):
        revoke_account_tokens(store.conn, workspace_id, prov, meta["account_identifier"])
    store.conn.execute("DELETE FROM oauth_tokens WHERE workspace_id=? AND provider=?", (workspace_id, prov))
    store.conn.execute("DELETE FROM api_token_vault_meta WHERE workspace_id=? AND provider=?", (workspace_id, prov))
    if prov in ("instagram", "facebook", "youtube", "linkedin", "twitter"):
        store.conn.execute(
            "UPDATE social_accounts SET connection_status='Not Connected', last_error=NULL, token_expires_at=NULL WHERE workspace_id=? AND platform=?",
            (workspace_id, prov),
        )
    if prov == "gemini_api" and os.getenv("GEMINI_API_KEY"):
        # Clear runtime override only if matching process env was set from vault
        pass
    store.conn.commit()
    return {"ok": True, "provider": prov, "status": "Not Connected"}


def get_vault_status(store: Store, workspace_id: str = "SSC") -> Dict[str, Any]:
    """Return masked status for Gemini API & all social API tokens (zero secret exposure)."""
    ensure_vault_schema(store.conn)
    items: List[Dict[str, Any]] = []

    for prov, spec in SUPPORTED_VAULT_PROVIDERS.items():
        meta = store.fetchone(
            "SELECT * FROM api_token_vault_meta WHERE workspace_id=? AND provider=?",
            (workspace_id, prov),
        ) or {}
        raw_tok, ident = resolve_provider_credential(store.conn, workspace_id, prov)
        has_env = any(is_real_token_value((os.getenv(k) or "").strip()) for k in spec.get("env_keys", []))
        connected = bool(raw_tok and is_real_token_value(raw_tok))
        source = "vault_encrypted" if (connected and meta) else ("env" if (connected and has_env) else ("vault_encrypted" if connected else "not_configured"))
        items.append({
            "provider": prov,
            "label": spec["label"],
            "account_label": spec["account_label"],
            "connected": connected,
            "verified": bool(meta.get("verified")),
            "verified_name": meta.get("verified_name", ""),
            "verification_note": meta.get("verification_note", ""),
            "account_identifier": ident or spec["default_ident"],
            "masked_token": _mask_secret(raw_tok),
            "source": source,
            "updated_at": meta.get("updated_at", ""),
        })

    return {
        "ok": True,
        "workspace_id": workspace_id,
        "gemini_configured": any(i["provider"] == "gemini_api" and i["connected"] for i in items),
        "tokens": items,
    }


def sign_public_media_url(asset_id: int, base_url: Optional[str] = None, ttl_seconds: int = 3600) -> str:
    """Create a time-limited HMAC-SHA256 signed URL for external platform media ingestion."""
    exp = int(time.time()) + max(60, int(ttl_seconds))
    msg = f"media:{int(asset_id)}:{exp}".encode("utf-8")
    sig = hmac.new(_TOKEN_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    root = (base_url or get_base_url()).rstrip("/")
    return f"{root}/api/media/public/{int(asset_id)}?exp={exp}&sig={sig}"


def verify_public_media_sig(asset_id: int, exp_str: str, sig: str) -> bool:
    """Verify HMAC-SHA256 signature and expiration for `/api/media/public/{id}`."""
    try:
        exp = int(exp_str)
    except (ValueError, TypeError):
        return False
    if exp < int(time.time()) or not sig:
        return False
    msg = f"media:{int(asset_id)}:{exp}".encode("utf-8")
    expected = hmac.new(_TOKEN_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
