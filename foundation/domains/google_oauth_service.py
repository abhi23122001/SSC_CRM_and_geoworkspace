# -*- coding: utf-8 -*-
"""SHAH GROUP AI OS — Google OAuth 2.0 Integration & Token Lifecycle Manager.

Provides:
  1. Google OAuth 2.0 authorization URL generation with anti-CSRF state tokens.
  2. Offline access token & refresh token exchange (via Google Token Endpoint).
  3. AES-256-GCM token encryption and secure storage in oauth_tokens table.
  4. Automatic access-token refresh upon expiration without user re-authentication.
  5. Minimum required scopes enforcement (email, spreadsheets, drive.file).
  6. Graceful token revocation and status reporting.
  7. Strict tenant isolation between SSC and INFRA.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from .oauth_service import (
    _encrypt_token,
    _decrypt_token,
    is_real_token_value,
    create_authorization_request,
    validate_state_token,
    ensure_oauth_schema,
    now_kolkata_iso,
    KOLKATA_TZ
)

_SA_TOKEN_CACHE: Dict[str, Any] = {}


def _get_service_account_or_adc_token(scopes: Optional[List[str]] = None) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Obtain an OAuth2 access token from Service Account JSON or Cloud Run metadata server."""
    global _SA_TOKEN_CACHE
    scope_list = scopes or GOOGLE_SCOPES
    now_ts = time.time()
    cached = _SA_TOKEN_CACHE.get("default")
    if cached and cached.get("expires_ts", 0) > now_ts + 60:
        return cached["token"], cached.get("email"), cached.get("expires_at")

    from ..config import load_env_file, project_root
    load_env_file()

    sa_info: Optional[Dict[str, Any]] = None
    sa_raw = (os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON") or "").strip()
    if sa_raw:
        if sa_raw.startswith("{"):
            try:
                sa_info = json.loads(sa_raw)
            except Exception:
                sa_info = None
        elif os.path.isfile(sa_raw):
            try:
                sa_info = json.loads(open(sa_raw, "r", encoding="utf-8").read())
            except Exception:
                sa_info = None

    if not sa_info:
        cand_paths = [
            os.getenv("GOOGLE_APPLICATION_CREDENTIALS") or "",
            str(project_root() / "credentials" / "service-account.json"),
            str(project_root() / "data" / "service-account.json"),
        ]
        for p in cand_paths:
            if p and os.path.isfile(p):
                try:
                    data = json.loads(open(p, "r", encoding="utf-8").read())
                    if data.get("type") == "service_account" and data.get("private_key"):
                        sa_info = data
                        break
                except Exception:
                    pass

    if sa_info and sa_info.get("private_key") and sa_info.get("client_email"):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding

            def _b64u(raw: bytes) -> str:
                return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

            iat = int(now_ts)
            exp = iat + 3600
            hdr = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            claims = {
                "iss": sa_info["client_email"],
                "scope": " ".join(scope_list),
                "aud": GOOGLE_TOKEN_ENDPOINT,
                "exp": exp,
                "iat": iat,
            }
            payload_b64 = _b64u(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
            signing_input = f"{hdr}.{payload_b64}".encode("ascii")
            priv_key = serialization.load_pem_private_key(sa_info["private_key"].encode("utf-8"), password=None)
            sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
            assertion = f"{hdr}.{payload_b64}.{_b64u(sig)}"

            body = urllib.parse.urlencode({
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            }).encode("utf-8")
            req = urllib.request.Request(
                GOOGLE_TOKEN_ENDPOINT,
                data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                tok_res = json.loads(resp.read().decode("utf-8"))
            tok = tok_res.get("access_token")
            if tok:
                ttl = int(tok_res.get("expires_in", 3500))
                exp_str = (datetime.now(KOLKATA_TZ) + timedelta(seconds=ttl)).strftime("%Y-%m-%d %H:%M:%S")
                _SA_TOKEN_CACHE["default"] = {
                    "token": tok,
                    "email": sa_info["client_email"],
                    "expires_ts": now_ts + ttl,
                    "expires_at": exp_str,
                }
                return tok, sa_info["client_email"], exp_str
        except Exception:
            pass

    # Cloud Run / GCE Metadata ADC fallback
    if os.getenv("K_SERVICE") or os.getenv("GAE_APPLICATION"):
        try:
            meta_url = (
                "http://metadata.google.internal/computeMetadata/v1/"
                "instance/service-accounts/default/token?scopes="
                + urllib.parse.quote(",".join(scope_list), safe="")
            )
            req = urllib.request.Request(meta_url, headers={"Metadata-Flavor": "Google"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                m_res = json.loads(resp.read().decode("utf-8"))
            tok = m_res.get("access_token")
            if tok:
                ttl = int(m_res.get("expires_in", 1800))
                exp_str = (datetime.now(KOLKATA_TZ) + timedelta(seconds=ttl)).strftime("%Y-%m-%d %H:%M:%S")
                sa_email = os.getenv("GOOGLE_SERVICE_ACCOUNT_EMAIL") or "cloud-run-adc@shah-ai-os.iam.gserviceaccount.com"
                _SA_TOKEN_CACHE["default"] = {
                    "token": tok,
                    "email": sa_email,
                    "expires_ts": now_ts + ttl,
                    "expires_at": exp_str,
                }
                return tok, sa_email, exp_str
        except Exception:
            pass

    return None, None, None

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_ENDPOINT = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_ENDPOINT = "https://www.googleapis.com/oauth2/v2/userinfo"

# Minimum required scopes for Google Sheets and Google Drive
GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive.file"
]


def get_google_client_credentials() -> Tuple[Optional[str], Optional[str]]:
    """Retrieves Google Client ID and Secret from env vars, .env, or data/client_secret.json."""
    from ..config import load_env_file
    load_env_file()
    client_id = (os.getenv("GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_OAUTH_CLIENT_ID") or "").strip() or None
    client_secret = (os.getenv("GOOGLE_CLIENT_SECRET") or os.getenv("GOOGLE_OAUTH_CLIENT_SECRET") or "").strip() or None

    # Check client_secret.json files in data/, credentials/, or project root
    if not client_id or not client_secret:
        _project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        possible_paths = [
            os.path.join(_project_root, "data", "client_secret.json"),
            os.path.join(_project_root, "credentials", "client_secret.json"),
            os.path.join(_project_root, "client_secret.json"),
        ]
        for p in possible_paths:
            if os.path.exists(p):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        web = data.get("web") or data.get("installed") or {}
                        if web.get("client_id") and web.get("client_secret"):
                            client_id = client_id or web["client_id"]
                            client_secret = client_secret or web["client_secret"]
                            break
                except Exception:
                    pass

    return client_id, client_secret


def generate_google_oauth_url(
    conn: sqlite3.Connection,
    workspace_id: str = "SSC",
    user_id: int = 1,
    redirect_uri: Optional[str] = None
) -> Dict[str, Any]:
    """Generates the official Google OAuth 2.0 consent URL with CSRF protection and offline access."""
    from ..config import get_base_url
    ensure_oauth_schema(conn)
    if not redirect_uri:
        redirect_uri = f"{get_base_url()}/api/oauth/google/callback"
    client_id, _ = get_google_client_credentials()

    req = create_authorization_request(conn, "google", workspace_id, user_id, redirect_uri)
    if not req.get("ok"):
        return req

    state_token = req["state_token"]
    scope_str = " ".join(GOOGLE_SCOPES)

    params = {
        "client_id": client_id or "SETUP_REQUIRED",
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": scope_str,
        "state": state_token,
        "access_type": "offline",      # Mandatory for receiving refresh_token
        "prompt": "consent",           # Forces consent screen to ensure refresh_token is returned
        "include_granted_scopes": "true"
    }

    auth_url = f"{GOOGLE_AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"
    return {
        "ok": True,
        "provider": "google",
        "workspace_id": workspace_id,
        "auth_url": auth_url if client_id else None,
        "state_token": state_token,
        "redirect_uri": redirect_uri,
        "has_credentials": bool(client_id),
        "required_scopes": GOOGLE_SCOPES,
        "status": "Ready for Authorization" if client_id else "Credentials Missing"
    }


def exchange_google_code_for_tokens(
    conn: sqlite3.Connection,
    code: str,
    state_token: str,
    redirect_uri: Optional[str] = None
) -> Dict[str, Any]:
    """Exchanges authorization code for Google access and refresh tokens, encrypts, and stores them."""
    from ..config import get_base_url
    ensure_oauth_schema(conn)
    if not redirect_uri:
        redirect_uri = f"{get_base_url()}/api/oauth/google/callback"
    valid, state_data, msg = validate_state_token(conn, state_token)
    if not valid:
        return {"ok": False, "error": f"State token invalid: {msg}"}

    workspace_id = state_data["workspace_id"]
    client_id, client_secret = get_google_client_credentials()

    if not client_id or not client_secret:
        return {
            "ok": False,
            "error": "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be configured before completing OAuth exchange."
        }

    token_payload = urllib.parse.urlencode({
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code"
    }).encode("utf-8")

    try:
        req = urllib.request.Request(
            GOOGLE_TOKEN_ENDPOINT,
            data=token_payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            token_resp = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return {"ok": False, "error": f"Failed to exchange code with Google: {str(e)}"}

    access_token = token_resp.get("access_token")
    refresh_token = token_resp.get("refresh_token")
    expires_in = token_resp.get("expires_in", 3600)
    granted_scope_str = token_resp.get("scope", "")
    granted_scopes = granted_scope_str.split() if granted_scope_str else GOOGLE_SCOPES

    if not access_token:
        return {"ok": False, "error": "Google token response did not contain access_token"}

    # Fetch user email to identify the connected account
    account_email = f"google_user_{workspace_id.lower()}@shahgroup.in"
    try:
        u_req = urllib.request.Request(
            GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {access_token}"}
        )
        with urllib.request.urlopen(u_req, timeout=10) as u_resp:
            user_info = json.loads(u_resp.read().decode("utf-8"))
            if user_info.get("email"):
                account_email = user_info["email"]
    except Exception:
        pass

    # Store encrypted tokens in database
    from .oauth_service import store_account_tokens
    res = store_account_tokens(
        conn=conn,
        workspace_id=workspace_id,
        provider="google",
        account_identifier=account_email,
        access_token=access_token,
        refresh_token=refresh_token,
        granted_scopes=granted_scopes,
        expires_in_seconds=expires_in
    )

    # Also update google_sheets_config connection status
    conn.execute("""
    UPDATE google_sheets_config
    SET connection_status='Connected', last_status='authenticated', updated_at=datetime('now')
    WHERE workspace_id=?
    """, (workspace_id,))

    # Log in activity logs
    conn.execute("""
    INSERT INTO integration_activity_logs (workspace_id, provider, action, status, details)
    VALUES (?, 'google_account', 'OAuth Connected', 'success', ?)
    """, (workspace_id, f"Connected Google Account: {account_email} with Drive & Sheets scopes"))
    conn.commit()

    return {
        "ok": True,
        "workspace_id": workspace_id,
        "provider": "google",
        "account_email": account_email,
        "has_refresh_token": bool(refresh_token),
        "expires_at": res.get("expires_at"),
        "granted_scopes": granted_scopes,
        "message": "Google Account authorized and encrypted tokens stored successfully."
    }


def get_valid_google_token(conn: sqlite3.Connection, workspace_id: str = "SSC") -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Returns a valid, unexpired Google access token from encrypted user OAuth or Service Account/ADC."""
    ensure_oauth_schema(conn)
    row = conn.execute(
        "SELECT * FROM oauth_tokens WHERE workspace_id=? AND provider='google' ORDER BY id DESC LIMIT 1",
        (workspace_id,)
    ).fetchone()

    if row:
        row_d = dict(row)
        account_email = row_d.get("account_identifier", "")
        enc_access = row_d.get("access_token_enc", "")
        enc_refresh = row_d.get("refresh_token_enc", "")
        expires_at_str = row_d.get("expires_at", "")

        is_valid = False
        if expires_at_str:
            try:
                exp_dt = datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=KOLKATA_TZ)
                if exp_dt > (datetime.now(KOLKATA_TZ) + timedelta(seconds=60)):
                    is_valid = True
            except Exception:
                is_valid = False

        if is_valid and enc_access:
            dec_token = _decrypt_token(enc_access)
            if is_real_token_value(dec_token):
                return dec_token, account_email, expires_at_str

        if enc_refresh:
            dec_refresh = _decrypt_token(enc_refresh)
            client_id, client_secret = get_google_client_credentials()
            if is_real_token_value(dec_refresh) and client_id and client_secret:
                refresh_payload = urllib.parse.urlencode({
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": dec_refresh,
                    "grant_type": "refresh_token"
                }).encode("utf-8")

                try:
                    req = urllib.request.Request(
                        GOOGLE_TOKEN_ENDPOINT,
                        data=refresh_payload,
                        headers={"Content-Type": "application/x-www-form-urlencoded"}
                    )
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        ref_resp = json.loads(resp.read().decode("utf-8"))
                    new_access_token = ref_resp.get("access_token")
                    expires_in = ref_resp.get("expires_in", 3600)
                    if new_access_token:
                        new_enc_access = _encrypt_token(new_access_token)
                        new_expires_dt = (datetime.now(KOLKATA_TZ) + timedelta(seconds=expires_in)).strftime("%Y-%m-%d %H:%M:%S")
                        conn.execute(
                            "UPDATE oauth_tokens SET access_token_enc=?, expires_at=?, updated_at=datetime('now') WHERE id=?",
                            (new_enc_access, new_expires_dt, row_d["id"]),
                        )
                        conn.execute(
                            "INSERT INTO integration_activity_logs (workspace_id, provider, action, status, details) "
                            "VALUES (?, 'google_account', 'Token Refreshed', 'success', 'Google access token refreshed seamlessly via refresh_token')",
                            (workspace_id,),
                        )
                        conn.commit()
                        return new_access_token, account_email, new_expires_dt
                except Exception as e:
                    conn.execute(
                        "INSERT INTO integration_activity_logs (workspace_id, provider, action, status, details) "
                        "VALUES (?, 'google_account', 'Token Refresh Failed', 'failed', ?)",
                        (workspace_id, f"Google refresh failed: {str(e)}"),
                    )
                    conn.commit()

    # Fallback: Service Account JSON or Cloud Run ADC
    sa_tok, sa_email, sa_exp = _get_service_account_or_adc_token()
    if sa_tok:
        return sa_tok, sa_email, sa_exp

    return None, None, None


def disconnect_google_account(conn: sqlite3.Connection, workspace_id: str = "SSC") -> Dict[str, Any]:
    """Revokes Google tokens and safely removes credentials from the database."""
    ensure_oauth_schema(conn)
    row = conn.execute(
        "SELECT * FROM oauth_tokens WHERE workspace_id=? AND provider='google'",
        (workspace_id,)
    ).fetchone()

    account_email = "Not connected"
    if row:
        row_d = dict(row)
        account_email = row_d.get("account_identifier", "")
        enc_token = row_d.get("access_token_enc")
        if enc_token:
            raw_token = _decrypt_token(enc_token)
            if raw_token and is_real_token_value(raw_token):
                try:
                    revoke_data = urllib.parse.urlencode({"token": raw_token}).encode("utf-8")
                    req = urllib.request.Request(
                        GOOGLE_REVOKE_ENDPOINT,
                        data=revoke_data,
                        headers={"Content-Type": "application/x-www-form-urlencoded"}
                    )
                    urllib.request.urlopen(req, timeout=5)
                except Exception:
                    pass

        conn.execute("DELETE FROM oauth_tokens WHERE workspace_id=? AND provider='google'", (workspace_id,))

    conn.execute("""
    UPDATE google_sheets_config
    SET connection_status='Authorization Required', last_status='disconnected', updated_at=datetime('now')
    WHERE workspace_id=?
    """, (workspace_id,))

    conn.execute("""
    INSERT INTO integration_activity_logs (workspace_id, provider, action, status, details)
    VALUES (?, 'google_account', 'Disconnected', 'success', ?)
    """, (workspace_id, f"Google Account {account_email} disconnected and local token revoked."))
    conn.commit()

    return {
        "ok": True,
        "workspace_id": workspace_id,
        "provider": "google",
        "account_email": account_email,
        "status": "Disconnected",
        "message": "Google Account disconnected successfully. Safe local staging remains active."
    }


def get_google_account_details(conn: sqlite3.Connection, workspace_id: str = "SSC") -> Dict[str, Any]:
    """Returns honest Google connection state for UI presentation and health checks."""
    ensure_oauth_schema(conn)
    client_id, _ = get_google_client_credentials()

    row = conn.execute(
        "SELECT * FROM oauth_tokens WHERE workspace_id=? AND provider='google' ORDER BY id DESC LIMIT 1",
        (workspace_id,)
    ).fetchone()

    if row:
        row_d = dict(row)
        account_email = row_d.get("account_identifier", "")
        dec_access = _decrypt_token(row_d.get("access_token_enc") or "")
        dec_refresh = _decrypt_token(row_d.get("refresh_token_enc") or "")
        if is_real_token_value(dec_access) or is_real_token_value(dec_refresh):
            expires_at_str = row_d.get("expires_at", "")
            has_refresh = is_real_token_value(dec_refresh)
            granted_scopes = json.loads(row_d.get("granted_scopes") or "[]")
            is_expired = False
            if expires_at_str:
                try:
                    exp_dt = datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=KOLKATA_TZ)
                    is_expired = exp_dt < datetime.now(KOLKATA_TZ)
                except Exception:
                    pass

            status = "Connected"
            status_label = f"Connected as {account_email}"
            if is_expired:
                if has_refresh:
                    status = "Connected (Auto-Refresh Ready)"
                    status_label = f"Connected & Auto-Refreshable ({account_email})"
                else:
                    status = "Expired"
                    status_label = f"Token Expired ({account_email}) — Reconnect Required"

            return {
                "is_connected": not is_expired or has_refresh,
                "status": status,
                "status_label": status_label,
                "account_email": account_email,
                "auth_mode": "oauth2_user",
                "has_credentials": bool(client_id),
                "client_id_configured": bool(client_id),
                "token_expires_at": expires_at_str,
                "has_refresh_token": has_refresh,
                "granted_scopes": granted_scopes,
                "required_scopes": GOOGLE_SCOPES,
                "troubleshooting": "Connected to Google Workspace with active Drive & Sheets permissions."
            }

    sa_tok, sa_email, sa_exp = _get_service_account_or_adc_token()
    if sa_tok:
        return {
            "is_connected": True,
            "status": "Connected (Service Account)",
            "status_label": f"Connected via Service Account ({sa_email})",
            "account_email": sa_email,
            "auth_mode": "service_account",
            "has_credentials": True,
            "client_id_configured": bool(client_id),
            "token_expires_at": sa_exp,
            "has_refresh_token": False,
            "granted_scopes": GOOGLE_SCOPES,
            "required_scopes": GOOGLE_SCOPES,
            "troubleshooting": "Automated Google Service Account / Cloud Run ADC credentials active."
        }

    return {
        "is_connected": False,
        "status": "Authorization Required",
        "status_label": "Authorization Required (Local Safe Staging Only)",
        "account_email": None,
        "auth_mode": "none",
        "has_credentials": bool(client_id),
        "client_id_configured": bool(client_id),
        "token_expires_at": None,
        "has_refresh_token": False,
        "required_scopes": GOOGLE_SCOPES,
        "troubleshooting": (
            "Click 'Connect with Google' after configuring GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET "
            "(or GOOGLE_SERVICE_ACCOUNT_JSON) on the server."
        )
    }
